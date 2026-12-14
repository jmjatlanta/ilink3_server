#include "connection.h"

#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <iostream>
#include <sys/socket.h>

#include "crypto.h"
#include "exec_reports.h"

namespace ilink3 {

namespace {
std::string u64(uint64_t v) { return std::to_string(v); }

std::string describeField(std::string_view raw) {
    std::string out;
    for (char c : raw) {
        if (c == '\0') break;
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc >= 0x20 && uc <= 0x7E) {
            out += c;
        } else {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\x%02x", uc);
            out += buf;
        }
    }
    return out;
}

// Checks a required fixed-length char field. Returns an error text or empty when fine.
std::string checkRequiredString(std::string_view raw, const char* name) {
    if (isEmptyField(raw)) return std::string(name) + " is required but empty";
    if (!isPrintablePadded(raw))
        return std::string(name) + " contains non-printable characters ('" + describeField(raw) + "')";
    return {};
}
}  // namespace

Connection::Connection(int fd, std::string peer, uint64_t id, const ServerConfig& config, SessionStore& store,
                       ComplianceLog& log)
    : fd_(fd), peer_(std::move(peer)), id_(id), config_(config), store_(store), log_(log) {
    connectedAt_ = lastRecv_ = lastSend_ = SteadyClock::now();
    logInfo("connected");
}

Connection::~Connection() {
    if (fd_ >= 0) ::close(fd_);
}

// ============================================================================================ I/O

void Connection::onReadable(TimePoint now) {
    uint8_t buf[65536];
    while (state_ != State::Closed) {
        ssize_t n = ::recv(fd_, buf, sizeof buf, 0);
        if (n > 0) {
            onBytes(buf, static_cast<size_t>(n), now);
            continue;
        }
        if (n == 0) {
            onPeerClosed(now);
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            onPeerClosed(now);
        }
        break;
    }
}

void Connection::onWritable(TimePoint) {
    while (!out_.empty() && fd_ >= 0) {
        ssize_t n = ::send(fd_, out_.data(), out_.size(), 0);
        if (n > 0) {
            out_.erase(out_.begin(), out_.begin() + n);
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            return;
        } else {
            closeNow();
            return;
        }
    }
    if (out_.empty() && state_ == State::Closing) closeNow();
}

void Connection::onBytes(const uint8_t* data, size_t size, TimePoint now) {
    in_.insert(in_.end(), data, data + size);
    size_t pos = 0;
    while (state_ != State::Closed && in_.size() - pos >= kSofhSize) {
        const uint8_t* p = in_.data() + pos;
        uint16_t len = readLE<uint16_t>(p);
        uint16_t enc = readLE<uint16_t>(p + 2);
        if (enc != kSbeEncodingType || len < kFrameOverhead) {
            char buf[96];
            std::snprintf(buf, sizeof buf, "MessageLength=%u EncodingType=0x%04X (expected >= %zu and 0xCAFE)",
                          len, enc, kFrameOverhead);
            violation(Severity::Error, "INVALID_SOFH",
                      std::string("invalid Simple Open Framing Header: ") + buf + "; bytes=" +
                          hexDump(p, in_.size() - pos, 16));
            in_.clear();
            if (state_ != State::Closing) sendTerminate(term::InvalidSOFH, "InvalidSOFH", now, false);
            return;
        }
        if (in_.size() - pos < len) break;
        handleMessage(MessageView(p, len), now);
        pos += len;
    }
    if (state_ == State::Closed) {
        in_.clear();
    } else {
        in_.erase(in_.begin(), in_.begin() + static_cast<std::ptrdiff_t>(pos));
    }
}

void Connection::onPeerClosed(TimePoint) {
    if (state_ == State::Closed) return;
    if (state_ == State::Established && !sawClientTerminate_) {
        violation(Severity::Warning, "DISCONNECT_WITHOUT_TERMINATE",
                  "client closed the TCP connection of an established session without sending Terminate");
    } else if (state_ == State::TerminateSent) {
        violation(Severity::Warning, "NO_TERMINATE_RESPONSE",
                  "client closed the TCP connection instead of answering the server's Terminate with Terminate");
    }
    logInfo("peer closed connection");
    closeNow();
}

void Connection::send(const Bytes& bytes, TimePoint now) {
    if (state_ == State::Closed) return;
    if (config_.verbose) {
        MessageView m(bytes.data(), bytes.size());
        logInfo("OUT " + templateName(m.templateId()) + " len=" + std::to_string(bytes.size()));
    }
    out_.insert(out_.end(), bytes.begin(), bytes.end());
    lastSend_ = now;
    onWritable(now);
}

uint32_t Connection::sendApplication(const std::function<Bytes(const AppHeader&)>& build, TimePoint now, bool drop) {
    LoginState& ls = *loginState();
    uint32_t seq = ls.nextServerSeqNo++;
    Bytes b = build(AppHeader{seq, uuid_, nowNanos()});
    const MessageInfo* info = findMessageInfo(MessageView(b.data(), b.size()).templateId());
    ls.sent[seq] = StoredMessage{b, info ? info->possRetransOffset : -1};
    if (drop) {
        logInfo("withholding " + (info ? std::string(info->name) : std::string("message")) + " SeqNum=" +
                std::to_string(seq) + " to create a sequence gap");
    } else {
        send(b, now);
    }
    return seq;
}

void Connection::sendTerminate(uint16_t code, const std::string& reason, TimePoint now, bool waitForResponse) {
    send(encodeTerminate(reason, uuid_, nowNanos(), code), now);
    if (waitForResponse) {
        state_ = State::TerminateSent;
        Millis wait = keepAliveMs_ ? graced(1.0) : Millis(5000);
        terminateDeadline_ = now + std::max(wait, Millis(1000));
    } else {
        closeAfterFlush();
    }
}

void Connection::closeAfterFlush() {
    if (state_ == State::Closed) return;
    state_ = State::Closing;
    if (out_.empty()) closeNow();
}

void Connection::closeNow() {
    if (state_ == State::Closed) return;
    if (user_) {
        LoginState& ls = store_.get(user_->login());
        if (ls.activeConnection == id_) ls.activeConnection = 0;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    state_ = State::Closed;
    logInfo("closed");
}

// ============================================================================================ timers

void Connection::onTick(TimePoint now) {
    if (state_ == State::Closed) return;
    if (state_ == State::Closing) {
        if (out_.empty()) closeNow();
        return;
    }
    if (rejectCloseAt_ && now >= *rejectCloseAt_ && state_ != State::Established) {
        logInfo("closing connection after reject");
        closeAfterFlush();
        return;
    }
    if ((state_ == State::AwaitNegotiate || state_ == State::Negotiated) && !rejectCloseAt_ &&
        now - connectedAt_ > Millis(config_.logonTimeoutMs)) {
        violation(Severity::Warning, "LOGON_TIMEOUT",
                  "session not established within " + std::to_string(config_.logonTimeoutMs) + "ms of connecting");
        closeNow();
        return;
    }
    if (state_ == State::TerminateSent) {
        if (terminateDeadline_ && now >= *terminateDeadline_) {
            violation(Severity::Error, "NO_TERMINATE_RESPONSE",
                      "client did not answer the server's Terminate with a Terminate message in time");
            closeNow();
        }
        return;
    }
    if (state_ != State::Established) return;

    if (user_->scenario == Scenario::ServerTerminate && !serverTerminateSent_ &&
        now - establishedAt_ >= Millis(config_.serverTerminateDelayMs)) {
        serverTerminateSent_ = true;
        logInfo("scenario server_terminate: sending Terminate");
        sendTerminate(term::Finished, "test scenario server_terminate", now, true);
        return;
    }
    if (retransmitDeadline_ && now >= *retransmitDeadline_) {
        retransmitDeadline_.reset();
        violation(Severity::Error, "SEQUENCE_GAP_NOT_RECOVERED",
                  "server SeqNum " + std::to_string(*gapSeqNo_) +
                      " was never received by the client, but no RetransmitRequest covering it arrived within the "
                      "keep alive interval");
    }
    if (notAppliedDeadline_ && now >= *notAppliedDeadline_) {
        notAppliedDeadline_.reset();
        violation(Severity::Error, "NOT_APPLIED_NOT_HANDLED",
                  "client did not respond to NotApplied with a Sequence message or new application messages within "
                  "the keep alive interval");
    }

    if (silent_) {
        if (!silentLapseReceived_ && !silentLapseReported_ && now - establishedAt_ > graced(2.0)) {
            silentLapseReported_ = true;
            violation(Severity::Error, "NO_KEEPALIVE_LAPSE_SEQUENCE",
                      "server has been silent for over one KeepAliveInterval but the client did not send Sequence "
                      "with KeepAliveIntervalLapsed=1");
        }
        if (now - establishedAt_ > graced(3.0)) {
            violation(Severity::Error, "NO_TERMINATE_ON_SILENT_SERVER",
                      "server has been silent for three KeepAliveIntervals and the client still has not sent "
                      "Terminate; closing connection");
            closeNow();
        }
        return;
    }

    // Server heartbeat.
    if (now - lastSend_ >= keepAlive()) send(encodeSequence(uuid_, loginState()->nextServerSeqNo, false), now);

    // Client heartbeat enforcement.
    if (!clientLapseSignalled_ && now - lastRecv_ > graced(1.0)) {
        clientLapseSignalled_ = true;
        clientLapseAt_ = now;
        violation(Severity::Error, "KEEPALIVE_INTERVAL_LAPSED",
                  "no message received from client for " +
                      std::to_string(std::chrono::duration_cast<Millis>(now - lastRecv_).count()) +
                      "ms (KeepAliveInterval=" + std::to_string(keepAliveMs_) + "ms)");
        send(encodeSequence(uuid_, loginState()->nextServerSeqNo, true), now);
    } else if (clientLapseSignalled_ && now - clientLapseAt_ > keepAlive()) {
        violation(Severity::Error, "KEEPALIVE_TERMINATE",
                  "client did not respond to Sequence(KeepAliveIntervalLapsed=1) within KeepAliveInterval; "
                  "terminating session");
        sendTerminate(term::KeepAliveIntervalLapsed, "KeepAliveIntervalLapsed", now, false);
    }
}

// ============================================================================================ dispatch

void Connection::handleMessage(const MessageView& m, TimePoint now) {
    lastRecv_ = now;
    clientLapseSignalled_ = false;
    const uint16_t templateId = m.templateId();
    const std::string name = templateName(templateId);
    if (config_.verbose)
        logInfo("IN " + name + " len=" + std::to_string(m.size()) + " " + hexDump(m.data(), m.size(), 32));

    if (state_ == State::Closing) {
        if (sawClientTerminate_)
            violation(Severity::Error, "MESSAGE_AFTER_TERMINATE",
                      name + " received after the client sent Terminate");
        return;
    }

    if (m.schemaId() != kSchemaId) {
        violation(Severity::Error, "INVALID_SCHEMA_ID",
                  name + " has SchemaId=" + std::to_string(m.schemaId()) + ", expected " + std::to_string(kSchemaId));
        sendTerminate(term::DecodingError, "DecodingError: invalid SchemaId", now, false);
        return;
    }
    const MessageInfo* info = findMessageInfo(templateId);
    if (!info) {
        violation(Severity::Error, "UNKNOWN_TEMPLATE_ID",
                  "TemplateId " + std::to_string(templateId) + " is not defined in the iLink 3 schema");
        sendTerminate(term::DecodingError, "DecodingError: unknown TemplateId", now, false);
        return;
    }
    if (info->direction == Direction::ServerToClient) {
        violation(Severity::Error, "EXCHANGE_MESSAGE_FROM_CLIENT",
                  name + " may only be sent by the exchange, not by a client");
        sendTerminate(term::DecodingError, "DecodingError: exchange-only message", now, false);
        return;
    }
    if (m.blockLength() < info->blockLength) {
        violation(Severity::Error, "BLOCK_LENGTH_TOO_SHORT",
                  name + " BlockLength=" + std::to_string(m.blockLength()) + " is smaller than schema BlockLength " +
                      std::to_string(info->blockLength));
        sendTerminate(term::DecodingError, "DecodingError: BlockLength too short", now, false);
        return;
    }
    if (auto err = validateLayout(m, *info)) {
        violation(Severity::Error, "INVALID_MESSAGE_LENGTH", name + ": " + *err);
        sendTerminate(term::DecodingError, "DecodingError: message length", now, false);
        return;
    }

    if (state_ == State::TerminateSent && templateId != tid::Terminate) {
        violation(Severity::Error, "MESSAGE_AFTER_TERMINATE",
                  name + " received after the server sent Terminate (only Terminate is allowed)");
        return;
    }

    switch (templateId) {
        case tid::Negotiate: handleNegotiate(m, now); return;
        case tid::Establish: handleEstablish(m, now); return;
        case tid::Terminate: handleTerminate(m, now); return;
        default: break;
    }

    if (state_ == State::AwaitNegotiate) {
        violation(Severity::Error, "UNNEGOTIATED",
                  name + " received before the session was negotiated (Negotiate must be sent first)");
        sendTerminate(term::Unnegotiated, "Unnegotiated", now, false);
        return;
    }
    if (state_ == State::Negotiated) {
        violation(Severity::Error, "NOT_ESTABLISHED",
                  name + " received before the session was established (Establish must follow NegotiationResponse)");
        sendTerminate(term::NotEstablished, "NotEstablished", now, false);
        return;
    }

    if (templateId == tid::Sequence) {
        handleSequence(m, now);
    } else if (templateId == tid::RetransmitRequest) {
        handleRetransmitRequest(m, now);
    } else {
        handleApplication(m, *info, now);
    }
}

// ============================================================================================ session layer

void Connection::handleNegotiate(const MessageView& m, TimePoint now) {
    if (state_ == State::Negotiated || state_ == State::Established) {
        violation(Severity::Error, state_ == State::Negotiated ? "ALREADY_NEGOTIATED" : "NEGOTIATE_WHILE_ESTABLISHED",
                  "Negotiate received although NegotiationResponse was already sent on this connection");
        sendTerminate(term::AlreadyNegotiated, "AlreadyNegotiated", now, false);
        return;
    }
    const Negotiate n = Negotiate::decode(m);
    claimedLogin_ = describeField(n.rawSession) + "/" + describeField(n.rawFirm);
    claimedAccessKey_ = describeField(n.rawAccessKeyId);

    auto reject = [&](uint16_t code, const std::string& reason, const char* rule, const std::string& detail) {
        if (rule) violation(Severity::Error, rule, "Negotiate rejected: " + detail);
        send(encodeNegotiationReject(reason, n.uuid, n.requestTimestamp, code), now);
        rejectCloseAt_ = now + Millis(config_.rejectLingerMs);
    };

    if (isEmptyField(n.hmacSignature))
        return reject(rej::RequiredHMACSignatureMissing, "RequiredHMACSignatureMissing", "NEGOTIATE_MISSING_FIELD",
                      "HMACSignature is empty");
    if (auto e = checkRequiredString(n.rawAccessKeyId, "AccessKeyID"); !e.empty())
        return reject(isEmptyField(n.rawAccessKeyId) ? rej::RequiredAccessKeyIDMissing : rej::InvalidAccessKeyID,
                      "Invalid AccessKeyID", "NEGOTIATE_INVALID_FIELD", e);
    if (auto e = checkRequiredString(n.rawSession, "Session"); !e.empty())
        return reject(isEmptyField(n.rawSession) ? rej::RequiredSessionMissing : rej::InvalidSession,
                      "Invalid Session", "NEGOTIATE_INVALID_FIELD", e);
    if (auto e = checkRequiredString(n.rawFirm, "Firm"); !e.empty())
        return reject(isEmptyField(n.rawFirm) ? rej::RequiredFirmMissing : rej::InvalidFirm, "Invalid Firm",
                      "NEGOTIATE_INVALID_FIELD", e);
    if (n.uuid == 0 || n.uuid == kUInt64Null)
        return reject(rej::RequiredUUIDMissing, "RequiredUUIDMissing", "NEGOTIATE_MISSING_FIELD", "UUID is null");
    if (n.requestTimestamp == 0 || n.requestTimestamp == kUInt64Null)
        return reject(rej::RequiredRequestTimestampMissing, "RequiredRequestTimestampMissing",
                      "NEGOTIATE_MISSING_FIELD", "RequestTimestamp is null");

    const User* user = config_.findByAccessKey(n.accessKeyId);
    if (!user)
        return reject(rej::HMACNotAuthenticated, "HMACNotAuthenticated", "UNKNOWN_ACCESS_KEY",
                      "AccessKeyID '" + n.accessKeyId + "' is not configured on this server");
    auto key = base64UrlDecode(user->secretKey);
    auto expected = hmacSha256(*key, n.canonicalRequest());
    if (!secureEquals(n.hmacSignature, std::string_view(reinterpret_cast<const char*>(expected.data()), 32)))
        return reject(rej::HMACNotAuthenticated, "HMACNotAuthenticated", "HMAC_SIGNATURE_INVALID",
                      "HMACSignature does not match HMAC-SHA256 of canonical request \"" + n.canonicalRequest() +
                          "\" (fields joined by \\n: RequestTimestamp, UUID, Session, Firm)");
    if (n.session != user->session || n.firm != user->firm)
        return reject(rej::SessionBlocked, "SessionBlocked", "SESSION_FIRM_MISMATCH",
                      "Session/Firm " + n.session + "/" + n.firm + " is not registered for AccessKeyID " +
                          n.accessKeyId + " (expected " + user->login() + ")");
    user_ = user;

    LoginState& ls = store_.get(user->login());
    if (ls.activeConnection != 0 && ls.activeConnection != id_)
        return reject(rej::SessionBlocked, "Session already connected", "DUPLICATE_CONNECTION",
                      "login " + user->login() + " already has an active connection (conn " +
                          u64(ls.activeConnection) + ")");
    if (n.uuid <= ls.uuid)
        return reject(rej::InvalidUUID, "InvalidUUID", "UUID_NOT_INCREASING",
                      "UUID " + u64(n.uuid) + " is not greater than the previous UUID " + u64(ls.uuid));
    if (n.requestTimestamp <= ls.lastRequestTimestamp)
        return reject(rej::InvalidTimestamp, "InvalidTimestamp", "REQUEST_TIMESTAMP_NOT_INCREASING",
                      "RequestTimestamp " + u64(n.requestTimestamp) + " is not greater than the previous " +
                          u64(ls.lastRequestTimestamp));
    if (!checkTimestampSkew(n.requestTimestamp))
        return reject(rej::InvalidTimestamp, "InvalidTimestamp", "CLOCK_SKEW",
                      "RequestTimestamp " + u64(n.requestTimestamp) + " differs from server time " +
                          u64(nowNanos()) + " by more than " + std::to_string(config_.maxClockSkewMs) +
                          "ms (must be nanoseconds since the Unix epoch)");
    if (n.credentialsLength != 0)
        violation(Severity::Warning, "CREDENTIALS_NOT_EMPTY",
                  "Negotiate Credentials has length " + std::to_string(n.credentialsLength) + " (must be 0)");
    if (user->scenario == Scenario::RejectNegotiate) {
        logInfo("scenario reject_negotiate: rejecting Negotiate");
        ls.lastRequestTimestamp = n.requestTimestamp;
        return reject(rej::SessionBlocked, "test scenario reject_negotiate", nullptr, "");
    }

    ls.startNewUuid(n.uuid);
    ls.lastRequestTimestamp = n.requestTimestamp;
    ls.activeConnection = id_;
    uuid_ = n.uuid;
    state_ = State::Negotiated;
    rejectCloseAt_.reset();
    logInfo("negotiated UUID=" + u64(n.uuid));
    send(encodeNegotiationResponse(n.uuid, n.requestTimestamp, ls.previousLastSeqNo, ls.previousUuid), now);
}

void Connection::handleEstablish(const MessageView& m, TimePoint now) {
    if (state_ == State::Established) {
        violation(Severity::Error, "ALREADY_ESTABLISHED",
                  "Establish received although EstablishmentAck was already sent on this connection");
        sendTerminate(term::AlreadyEstablished, "AlreadyEstablished", now, false);
        return;
    }
    const Establish e = Establish::decode(m);
    claimedLogin_ = describeField(e.rawSession) + "/" + describeField(e.rawFirm);
    claimedAccessKey_ = describeField(e.rawAccessKeyId);

    auto reject = [&](uint16_t code, const std::string& reason, const char* rule, const std::string& detail) {
        if (rule) violation(Severity::Error, rule, "Establish rejected: " + detail);
        uint32_t next = user_ ? store_.get(user_->login()).nextClientSeqNo : 0;
        send(encodeEstablishmentReject(reason, e.uuid, e.requestTimestamp, next, code), now);
        rejectCloseAt_ = now + Millis(config_.rejectLingerMs);
    };
    auto checkStr = [&](std::string_view raw, const char* name, uint16_t missing, uint16_t invalid) -> bool {
        auto err = checkRequiredString(raw, name);
        if (err.empty()) return true;
        reject(isEmptyField(raw) ? missing : invalid, std::string("Invalid ") + name, "ESTABLISH_INVALID_FIELD", err);
        return false;
    };

    if (isEmptyField(e.hmacSignature))
        return reject(rej::RequiredHMACSignatureMissing, "RequiredHMACSignatureMissing", "ESTABLISH_MISSING_FIELD",
                      "HMACSignature is empty");
    if (!checkStr(e.rawAccessKeyId, "AccessKeyID", rej::RequiredAccessKeyIDMissing, rej::InvalidAccessKeyID)) return;
    if (!checkStr(e.rawTsName, "TradingSystemName", rej::RequiredTradingSystemNameMissing,
                  rej::InvalidTradingSystemName))
        return;
    if (!checkStr(e.rawTsVersion, "TradingSystemVersion", rej::RequiredTradingSystemVersionMissing,
                  rej::InvalidTradingSystemVersion))
        return;
    if (!checkStr(e.rawTsVendor, "TradingSystemVendor", rej::RequiredTradingSystemVendorMissing,
                  rej::InvalidTradingSystemVendor))
        return;
    if (!checkStr(e.rawSession, "Session", rej::RequiredSessionMissing, rej::InvalidSession)) return;
    if (!checkStr(e.rawFirm, "Firm", rej::RequiredFirmMissing, rej::InvalidFirm)) return;
    if (e.uuid == 0 || e.uuid == kUInt64Null)
        return reject(rej::RequiredUUIDMissing, "RequiredUUIDMissing", "ESTABLISH_MISSING_FIELD", "UUID is null");
    if (e.requestTimestamp == 0 || e.requestTimestamp == kUInt64Null)
        return reject(rej::RequiredRequestTimestampMissing, "RequiredRequestTimestampMissing",
                      "ESTABLISH_MISSING_FIELD", "RequestTimestamp is null");
    if (e.keepAliveInterval == 0 || e.keepAliveInterval == kUInt16Null)
        return reject(rej::RequiredKeepAliveIntervalMissing, "RequiredKeepAliveIntervalMissing",
                      "ESTABLISH_MISSING_FIELD", "KeepAliveInterval is null");
    if (e.nextSeqNo == 0 || e.nextSeqNo == kUInt32Null)
        return reject(rej::RequiredNextSeqNoMissing, "RequiredNextSeqNoMissing", "ESTABLISH_MISSING_FIELD",
                      "NextSeqNo is null or 0");

    const User* user = config_.findByAccessKey(e.accessKeyId);
    if (!user)
        return reject(rej::HMACNotAuthenticated, "HMACNotAuthenticated", "UNKNOWN_ACCESS_KEY",
                      "AccessKeyID '" + e.accessKeyId + "' is not configured on this server");
    auto key = base64UrlDecode(user->secretKey);
    auto expected = hmacSha256(*key, e.canonicalRequest());
    if (!secureEquals(e.hmacSignature, std::string_view(reinterpret_cast<const char*>(expected.data()), 32)))
        return reject(rej::HMACNotAuthenticated, "HMACNotAuthenticated", "HMAC_SIGNATURE_INVALID",
                      "HMACSignature does not match HMAC-SHA256 of canonical request \"" + e.canonicalRequest() +
                          "\" (fields joined by \\n: RequestTimestamp, UUID, Session, Firm, TradingSystemName, "
                          "TradingSystemVersion, TradingSystemVendor, NextSeqNo, KeepAliveInterval)");
    if (e.session != user->session || e.firm != user->firm)
        return reject(rej::SessionBlocked, "SessionBlocked", "SESSION_FIRM_MISMATCH",
                      "Session/Firm " + e.session + "/" + e.firm + " is not registered for AccessKeyID " +
                          e.accessKeyId + " (expected " + user->login() + ")");
    user_ = user;

    LoginState& ls = store_.get(user->login());
    if (e.keepAliveInterval < config_.minKeepAliveMs || e.keepAliveInterval > config_.maxKeepAliveMs)
        return reject(rej::InvalidKeepAliveInterval, "InvalidKeepAliveInterval", "KEEPALIVE_OUT_OF_RANGE",
                      "KeepAliveInterval " + std::to_string(e.keepAliveInterval) + "ms is outside [" +
                          std::to_string(config_.minKeepAliveMs) + ", " + std::to_string(config_.maxKeepAliveMs) +
                          "]");
    if (ls.uuid == 0)
        return reject(rej::InvalidUUID, "InvalidUUID", "ESTABLISH_WITHOUT_NEGOTIATE",
                      "UUID " + u64(e.uuid) + " was never negotiated (send Negotiate first)");
    if (e.uuid != ls.uuid)
        return reject(rej::InvalidUUID, "InvalidUUID", "ESTABLISH_UUID_MISMATCH",
                      "UUID " + u64(e.uuid) + " does not match the negotiated UUID " + u64(ls.uuid));
    if (ls.activeConnection != 0 && ls.activeConnection != id_)
        return reject(rej::SessionBlocked, "Session already connected", "DUPLICATE_CONNECTION",
                      "login " + user->login() + " already has an active connection (conn " +
                          u64(ls.activeConnection) + ")");
    if (e.requestTimestamp <= ls.lastRequestTimestamp)
        return reject(rej::InvalidTimestamp, "InvalidTimestamp", "REQUEST_TIMESTAMP_NOT_INCREASING",
                      "RequestTimestamp " + u64(e.requestTimestamp) + " is not greater than the previous " +
                          u64(ls.lastRequestTimestamp));
    if (!checkTimestampSkew(e.requestTimestamp))
        return reject(rej::InvalidTimestamp, "InvalidTimestamp", "CLOCK_SKEW",
                      "RequestTimestamp " + u64(e.requestTimestamp) + " differs from server time by more than " +
                          std::to_string(config_.maxClockSkewMs) + "ms");
    if (e.credentialsLength != 0)
        violation(Severity::Warning, "CREDENTIALS_NOT_EMPTY",
                  "Establish Credentials has length " + std::to_string(e.credentialsLength) + " (must be 0)");
    if (user->scenario == Scenario::RejectEstablish) {
        logInfo("scenario reject_establish: rejecting Establish");
        ls.lastRequestTimestamp = e.requestTimestamp;
        return reject(rej::SessionBlocked, "test scenario reject_establish", nullptr, "");
    }
    ls.lastRequestTimestamp = e.requestTimestamp;
    uuid_ = e.uuid;
    if (e.nextSeqNo < ls.nextClientSeqNo) {
        violation(Severity::Error, "NEXT_SEQ_NO_TOO_LOW",
                  "Establish NextSeqNo " + std::to_string(e.nextSeqNo) + " is lower than the next expected " +
                      std::to_string(ls.nextClientSeqNo) + " for UUID " + u64(e.uuid));
        sendTerminate(term::InvalidNextSeqNo, "InvalidNextSeqNo", now, false);
        return;
    }

    ls.activeConnection = id_;
    keepAliveMs_ = e.keepAliveInterval;
    state_ = State::Established;
    establishedAt_ = now;
    rejectCloseAt_.reset();
    silent_ = user->scenario == Scenario::SilentServer;
    logInfo("established UUID=" + u64(e.uuid) + " KeepAliveInterval=" + std::to_string(keepAliveMs_) +
            "ms scenario=" + scenarioName(user->scenario) + " client NextSeqNo=" + std::to_string(e.nextSeqNo) +
            " server NextSeqNo=" + std::to_string(ls.nextServerSeqNo));
    send(encodeEstablishmentAck(e.uuid, e.requestTimestamp, ls.nextServerSeqNo, ls.previousLastSeqNo,
                                ls.previousUuid, e.keepAliveInterval),
         now);
    if (e.nextSeqNo > ls.nextClientSeqNo) {
        if (!ls.everEstablished)
            violation(Severity::Warning, "FIRST_SEQ_NO_NOT_ONE",
                      "Establish of a newly negotiated UUID has NextSeqNo " + std::to_string(e.nextSeqNo) +
                          " (expected 1)");
        send(encodeNotApplied(uuid_, ls.nextClientSeqNo, e.nextSeqNo - ls.nextClientSeqNo), now);
        ls.nextClientSeqNo = e.nextSeqNo;
    }
    ls.everEstablished = true;
}

void Connection::handleSequence(const MessageView& m, TimePoint now) {
    const SequenceMsg s = SequenceMsg::decode(m);
    LoginState& ls = *loginState();
    if (s.uuid != uuid_) {
        violation(Severity::Error, "INVALID_UUID",
                  "Sequence UUID " + u64(s.uuid) + " does not match the established UUID " + u64(uuid_));
        sendTerminate(term::InvalidUUID, "InvalidUUID", now, false);
        return;
    }
    if (s.keepAliveIntervalLapsed > 1)
        violation(Severity::Error, "INVALID_FIELD_VALUE",
                  "Sequence KeepAliveIntervalLapsed=" + std::to_string(s.keepAliveIntervalLapsed) +
                      " (must be 0=NotLapsed or 1=Lapsed)");
    if (s.nextSeqNo < ls.nextClientSeqNo) {
        violation(Severity::Error, "NEXT_SEQ_NO_TOO_LOW",
                  "Sequence NextSeqNo " + std::to_string(s.nextSeqNo) + " is lower than the next expected " +
                      std::to_string(ls.nextClientSeqNo));
        sendTerminate(term::InvalidNextSeqNo, "InvalidNextSeqNo", now, false);
        return;
    }
    if (s.nextSeqNo > ls.nextClientSeqNo) {
        violation(Severity::Warning, "CLIENT_SEQUENCE_GAP",
                  "Sequence NextSeqNo " + std::to_string(s.nextSeqNo) + " skips SeqNum " +
                      std::to_string(ls.nextClientSeqNo) + ".." + std::to_string(s.nextSeqNo - 1));
        send(encodeNotApplied(uuid_, ls.nextClientSeqNo, s.nextSeqNo - ls.nextClientSeqNo), now);
        ls.nextClientSeqNo = s.nextSeqNo;
    }
    notAppliedDeadline_.reset();

    if (s.keepAliveIntervalLapsed == 1) {
        auto sinceServer = now - (silent_ ? establishedAt_ : lastSend_);
        if (silent_) {
            silentLapseReceived_ = true;
            if (sinceServer < graced(1.0) - Millis(static_cast<int64_t>(2 * config_.keepAliveGrace * keepAliveMs_)))
                violation(Severity::Error, "PREMATURE_KEEPALIVE_LAPSE",
                          "Sequence(KeepAliveIntervalLapsed=1) sent only " +
                              std::to_string(std::chrono::duration_cast<Millis>(sinceServer).count()) +
                              "ms after the last server message (KeepAliveInterval=" +
                              std::to_string(keepAliveMs_) + "ms)");
            else
                logInfo("scenario silent_server: client correctly signalled KeepAliveIntervalLapsed");
        } else {
            if (sinceServer < keepAlive() / 2)
                violation(Severity::Warning, "UNJUSTIFIED_KEEPALIVE_LAPSE",
                          "Sequence(KeepAliveIntervalLapsed=1) sent although the server sent a message " +
                              std::to_string(std::chrono::duration_cast<Millis>(sinceServer).count()) + "ms ago");
            send(encodeSequence(uuid_, ls.nextServerSeqNo, false), now);
        }
    }
}

void Connection::handleTerminate(const MessageView& m, TimePoint now) {
    const TerminateMsg t = TerminateMsg::decode(m);
    if (state_ == State::AwaitNegotiate) {
        violation(Severity::Error, "UNNEGOTIATED", "Terminate received before the session was negotiated");
        closeAfterFlush();
        return;
    }
    sawClientTerminate_ = true;
    if (t.uuid != uuid_)
        violation(Severity::Error, "INVALID_UUID",
                  "Terminate UUID " + u64(t.uuid) + " does not match the session UUID " + u64(uuid_));
    if (state_ == State::TerminateSent) {
        logInfo("client acknowledged Terminate");
        closeAfterFlush();
        return;
    }
    if (silent_ && !silentLapseReceived_)
        violation(Severity::Warning, "TERMINATE_WITHOUT_LAPSE_SEQUENCE",
                  "client terminated the silent session without first sending Sequence(KeepAliveIntervalLapsed=1)");
    logInfo("client sent Terminate ErrorCodes=" + std::to_string(t.errorCodes) + " Reason='" + t.reason + "'");
    send(encodeTerminate("", uuid_, nowNanos(), term::Finished), now);
    closeAfterFlush();
}

void Connection::handleRetransmitRequest(const MessageView& m, TimePoint now) {
    const RetransmitRequestMsg r = RetransmitRequestMsg::decode(m);
    LoginState& ls = *loginState();
    const bool sameUuid = r.lastUuid == kUInt64Null || r.lastUuid == 0;

    auto reject = [&](uint16_t code, const std::string& reason, const char* rule, const std::string& detail) {
        if (rule) violation(Severity::Error, rule, "RetransmitRequest rejected: " + detail);
        send(encodeRetransmitReject(reason, uuid_, r.lastUuid, r.requestTimestamp, code), now);
    };

    if (gapSeqNo_ && retransmitDeadline_ && sameUuid) {
        uint64_t end = static_cast<uint64_t>(r.fromSeqNo) + r.msgCount;
        if (r.fromSeqNo <= *gapSeqNo_ && *gapSeqNo_ < end) {
            retransmitDeadline_.reset();
            logInfo("client requested retransmission of the withheld message, as expected");
        } else {
            violation(Severity::Error, "RETRANSMIT_WRONG_RANGE",
                      "RetransmitRequest FromSeqNo=" + std::to_string(r.fromSeqNo) +
                          " MsgCount=" + std::to_string(r.msgCount) + " does not cover the missing SeqNum " +
                          std::to_string(*gapSeqNo_));
        }
    }

    if (r.uuid != uuid_)
        return reject(term::InvalidUUID, "InvalidUUID", "INVALID_UUID",
                      "UUID " + u64(r.uuid) + " does not match the established UUID " + u64(uuid_));
    if (r.requestTimestamp == 0 || r.requestTimestamp == kUInt64Null)
        return reject(term::RequiredRequestTimestampMissing, "RequiredRequestTimestampMissing", "RETRANSMIT_MISSING_FIELD",
                      "RequestTimestamp is null");
    const std::map<uint32_t, StoredMessage>* store = &ls.sent;
    uint32_t upper = ls.nextServerSeqNo - 1;
    if (!sameUuid) {
        if (ls.previousUuid == 0 || r.lastUuid != ls.previousUuid)
            return reject(term::InvalidUUID, "Invalid LastUUID", "INVALID_LAST_UUID",
                          "LastUUID " + u64(r.lastUuid) + " is not the previous UUID " + u64(ls.previousUuid));
        store = &ls.previousSent;
        upper = ls.previousLastSeqNo;
    }
    if (r.msgCount == 0)
        return reject(term::Other, "MsgCount must be > 0", "RETRANSMIT_INVALID_COUNT", "MsgCount is 0");
    if (r.msgCount > config_.maxRetransmitCount)
        return reject(term::Other, "MsgCount exceeds limit", "RETRANSMIT_COUNT_TOO_LARGE",
                      "MsgCount " + std::to_string(r.msgCount) + " exceeds the maximum " +
                          std::to_string(config_.maxRetransmitCount));
    if (r.fromSeqNo == 0 || static_cast<uint64_t>(r.fromSeqNo) + r.msgCount - 1 > upper)
        return reject(term::Other, "Requested range out of bounds", "RETRANSMIT_OUT_OF_RANGE",
                      "FromSeqNo=" + std::to_string(r.fromSeqNo) + " MsgCount=" + std::to_string(r.msgCount) +
                          " but only SeqNum 1.." + std::to_string(upper) + " have been sent");
    if (user_->scenario == Scenario::RetransmitReject) {
        logInfo("scenario retransmit_reject: rejecting RetransmitRequest");
        return reject(term::Other, "test scenario retransmit_reject", nullptr, "");
    }

    send(encodeRetransmission(uuid_, r.lastUuid, r.requestTimestamp, r.fromSeqNo, r.msgCount), now);
    for (uint32_t seq = r.fromSeqNo; seq < r.fromSeqNo + r.msgCount; ++seq) {
        auto it = store->find(seq);
        if (it == store->end()) continue;
        Bytes copy = it->second.bytes;
        if (it->second.possRetransOffset >= 0)
            copy[kFrameOverhead + static_cast<size_t>(it->second.possRetransOffset)] = 1;
        send(copy, now);
    }
}

// ============================================================================================ application layer

void Connection::handleApplication(const MessageView& m, const MessageInfo& info, TimePoint now) {
    LoginState& ls = *loginState();
    const uint32_t seq = m.get<uint32_t>(static_cast<size_t>(info.seqNumOffset));
    if (seq < ls.nextClientSeqNo) {
        violation(Severity::Error, "SEQ_NUM_TOO_LOW",
                  std::string(info.name) + " SeqNum " + std::to_string(seq) + " is lower than the expected " +
                      std::to_string(ls.nextClientSeqNo) + " (sequence numbers must never be reused)");
        sendTerminate(term::InvalidMsgSeqNo, "InvalidMsgSeqNo", now, false);
        return;
    }
    if (seq > ls.nextClientSeqNo) {
        violation(Severity::Error, "CLIENT_SEQUENCE_GAP",
                  std::string(info.name) + " SeqNum " + std::to_string(seq) + " skips expected SeqNum " +
                      std::to_string(ls.nextClientSeqNo) + ".." + std::to_string(seq - 1));
        send(encodeNotApplied(uuid_, ls.nextClientSeqNo, seq - ls.nextClientSeqNo), now);
    }
    ls.nextClientSeqNo = seq + 1;
    ++appMessagesReceived_;
    notAppliedDeadline_.reset();

    if (info.sendingTimeOffset >= 0) {
        uint64_t sending = m.get<uint64_t>(static_cast<size_t>(info.sendingTimeOffset));
        if (sending != 0 && !checkTimestampSkew(sending))
            violation(Severity::Warning, "CLOCK_SKEW",
                      std::string(info.name) + " SendingTimeEpoch " + u64(sending) + " differs from server time by "
                      "more than " + std::to_string(config_.maxClockSkewMs) + "ms");
    }

    if (silent_) return;

    if (user_->scenario == Scenario::NotApplied && appMessagesReceived_ == 2) {
        logInfo("scenario not_applied: reporting SeqNum " + std::to_string(seq) + " as NotApplied");
        send(encodeNotApplied(uuid_, seq, 1), now);
        notAppliedDeadline_ = now + graced(1.0);
        return;
    }
    if (user_->scenario == Scenario::BusinessReject) {
        sendApplication(
            [&](const AppHeader& h) {
                return encodeBusinessReject(h, seq, fixMsgType(info.templateId), 0, "test scenario business_reject",
                                            "", "", kUInt64Null, kUInt64Null);
            },
            now);
        return;
    }

    switch (info.templateId) {
        case tid::NewOrderSingle: handleNewOrder(m, now); break;
        case tid::OrderCancelReplaceRequest: handleCancelReplace(m, now); break;
        case tid::OrderCancelRequest: handleCancel(m, now); break;
        case tid::PartyDetailsDefinitionRequest: handlePartyDetails(m, now); break;
        default:
            sendApplication(
                [&](const AppHeader& h) {
                    return encodeBusinessReject(h, seq, fixMsgType(info.templateId), 3,
                                                std::string(info.name) + " is not supported by the test server", "",
                                                "", kUInt64Null, kUInt64Null);
                },
                now);
    }
}

std::optional<Connection::FieldError> Connection::validateCommonAppFields(std::string_view rawSenderId,
                                                                          std::string_view rawClOrdId,
                                                                          std::string_view rawLocation,
                                                                          uint64_t partyId, uint64_t sendingTime,
                                                                          uint8_t manualOrderIndicator) {
    if (auto e = checkRequiredString(rawSenderId, "SenderID"); !e.empty()) return FieldError{5392, e};
    if (auto e = checkRequiredString(rawClOrdId, "ClOrdID"); !e.empty()) return FieldError{11, e};
    if (auto e = checkRequiredString(rawLocation, "Location"); !e.empty()) return FieldError{9537, e};
    if (partyId == 0 || partyId == kUInt64Null)
        return FieldError{1505, "PartyDetailsListReqID is required"};
    if (sendingTime == 0 || sendingTime == kUInt64Null) return FieldError{5297, "SendingTimeEpoch is required"};
    if (manualOrderIndicator > 1)
        return FieldError{1028, "ManualOrderIndicator=" + std::to_string(manualOrderIndicator) +
                                    " (must be 0=Automated or 1=Manual)"};
    return std::nullopt;
}

std::optional<Connection::FieldError> Connection::validateOrderFields(char ordType, uint8_t side, uint32_t qty,
                                                                      uint8_t tif, int64_t price, int64_t stopPx,
                                                                      uint16_t expireDate, uint32_t minQty,
                                                                      uint32_t displayQty) {
    if (side != 1 && side != 2) return FieldError{54, "Side=" + std::to_string(side) + " (must be 1=Buy or 2=Sell)"};
    if (qty == 0 || qty == kUInt32Null) return FieldError{38, "OrderQty must be greater than 0"};
    if (ordType != '1' && ordType != '2' && ordType != '3' && ordType != '4' && ordType != 'K')
        return FieldError{40, "OrdType=" + std::to_string(static_cast<int>(static_cast<unsigned char>(ordType))) +
                                  " is not one of '1','2','3','4','K'"};
    if (tif != 0 && tif != 1 && tif != 3 && tif != 4 && tif != 6)
        return FieldError{59, "TimeInForce=" + std::to_string(tif) + " is not one of 0,1,3,4,6"};
    if ((ordType == '2' || ordType == '4') && price == kPriceNull)
        return FieldError{44, "Price is required for limit and stop-limit orders"};
    if ((ordType == '3' || ordType == '4') && stopPx == kPriceNull)
        return FieldError{99, "StopPx is required for stop orders"};
    if (tif == 6 && expireDate == kUInt16Null)
        return FieldError{432, "ExpireDate is required when TimeInForce=GoodTillDate"};
    if (minQty != kUInt32Null && minQty > qty) return FieldError{110, "MinQty is greater than OrderQty"};
    if (displayQty != kUInt32Null && displayQty > qty) return FieldError{1138, "DisplayQty is greater than OrderQty"};
    return std::nullopt;
}

void Connection::handleNewOrder(const MessageView& m, TimePoint now) {
    const NewOrderSingle o = NewOrderSingle::decode(m);
    LoginState& ls = *loginState();
    auto err = validateCommonAppFields(o.rawSenderId, o.rawClOrdId, o.rawLocation, o.partyDetailsListReqId,
                                       o.sendingTimeEpoch, o.manualOrderIndicator);
    if (!err)
        err = validateOrderFields(o.ordType, o.side, o.orderQty, o.timeInForce, o.price, o.stopPx, o.expireDate,
                                  o.minQty, o.displayQty);
    if (err) {
        violation(Severity::Error, "INVALID_FIELD",
                  "NewOrderSingle SeqNum " + std::to_string(o.seqNum) + " tag " + std::to_string(err->tag) + ": " +
                      err->what);
        sendApplication(
            [&](const AppHeader& h) {
                return encodeBusinessReject(h, o.seqNum, "D", 5, err->what, o.senderId, o.location,
                                            o.partyDetailsListReqId, o.orderRequestId, err->tag);
            },
            now);
        return;
    }
    if (user_->scenario == Scenario::OrderReject) {
        sendApplication(
            [&](const AppHeader& h) {
                return encodeExecutionReportReject(h, o, nextExecId(), 0, "test scenario order_reject");
            },
            now);
        return;
    }
    Order order = Order::fromNewOrder(o, ls.nextOrderId++);
    const bool createGap = (user_->scenario == Scenario::SequenceGap ||
                            user_->scenario == Scenario::RetransmitReject) && !gapSeqNo_;
    uint32_t seq = sendApplication(
        [&](const AppHeader& h) { return encodeExecutionReportNew(h, order, nextExecId()); }, now, createGap);
    if (createGap) {
        gapSeqNo_ = seq;
        retransmitDeadline_ = now + graced(1.0);
        // Announce the next SeqNum so the client can detect the gap without waiting for more traffic.
        send(encodeSequence(uuid_, ls.nextServerSeqNo, false), now);
    }
    if (user_->scenario == Scenario::Fill) {
        uint32_t lastQty = order.orderQty;
        order.cumQty = order.orderQty;
        order.live = false;
        uint32_t tradeId = ls.nextTradeId++;
        sendApplication(
            [&](const AppHeader& h) {
                return encodeExecutionReportTradeOutright(h, order, nextExecId(), order.price, lastQty, tradeId);
            },
            now);
    }
    ls.orders[order.orderId] = order;
}

void Connection::handleCancelReplace(const MessageView& m, TimePoint now) {
    const OrderCancelReplaceRequest o = OrderCancelReplaceRequest::decode(m);
    LoginState& ls = *loginState();
    auto err = validateCommonAppFields(o.rawSenderId, o.rawClOrdId, o.rawLocation, o.partyDetailsListReqId,
                                       o.sendingTimeEpoch, o.manualOrderIndicator);
    if (!err && (o.orderId == 0 || o.orderId == kUInt64Null)) err = FieldError{37, "OrderID is required"};
    if (!err)
        err = validateOrderFields(o.ordType, o.side, o.orderQty, o.timeInForce, o.price, o.stopPx, o.expireDate,
                                  o.minQty, o.displayQty);
    if (!err && o.ofmOverride > 1) err = FieldError{9768, "OFMOverride must be 0 or 1"};
    if (err) {
        violation(Severity::Error, "INVALID_FIELD",
                  "OrderCancelReplaceRequest SeqNum " + std::to_string(o.seqNum) + " tag " +
                      std::to_string(err->tag) + ": " + err->what);
        sendApplication(
            [&](const AppHeader& h) {
                return encodeBusinessReject(h, o.seqNum, "G", 5, err->what, o.senderId, o.location,
                                            o.partyDetailsListReqId, o.orderRequestId, err->tag);
            },
            now);
        return;
    }
    auto it = ls.orders.find(o.orderId);
    std::string rejectText;
    if (it == ls.orders.end() || !it->second.live)
        rejectText = "Unknown or inactive OrderID " + u64(o.orderId);
    else if (it->second.side != o.side || it->second.securityId != o.securityId)
        rejectText = "Side and SecurityID cannot be modified";
    if (!rejectText.empty()) {
        sendApplication(
            [&](const AppHeader& h) {
                return encodeCancelReject(tid::OrderCancelReplaceReject, h, o.clOrdId, o.senderId, o.location,
                                          o.partyDetailsListReqId, o.orderId, o.orderRequestId,
                                          o.manualOrderIndicator, nextExecId(), 1, rejectText);
            },
            now);
        return;
    }
    Order& order = it->second;
    order.clOrdId = o.clOrdId;
    order.senderId = o.senderId;
    order.location = o.location;
    order.orderRequestId = o.orderRequestId;
    order.price = o.price == kPriceNull ? 0 : o.price;
    order.stopPx = o.stopPx;
    order.orderQty = o.orderQty;
    order.minQty = o.minQty;
    order.displayQty = o.displayQty;
    order.expireDate = o.expireDate;
    order.ordType = o.ordType;
    order.timeInForce = o.timeInForce;
    order.manualOrderIndicator = o.manualOrderIndicator;
    order.execInst = o.execInst;
    sendApplication([&](const AppHeader& h) { return encodeExecutionReportModify(h, order, nextExecId()); }, now);
}

void Connection::handleCancel(const MessageView& m, TimePoint now) {
    const OrderCancelRequest o = OrderCancelRequest::decode(m);
    LoginState& ls = *loginState();
    auto err = validateCommonAppFields(o.rawSenderId, o.rawClOrdId, o.rawLocation, o.partyDetailsListReqId,
                                       o.sendingTimeEpoch, o.manualOrderIndicator);
    if (!err && (o.orderId == 0 || o.orderId == kUInt64Null)) err = FieldError{37, "OrderID is required"};
    if (!err && o.side != 1 && o.side != 2) err = FieldError{54, "Side must be 1=Buy or 2=Sell"};
    if (err) {
        violation(Severity::Error, "INVALID_FIELD",
                  "OrderCancelRequest SeqNum " + std::to_string(o.seqNum) + " tag " + std::to_string(err->tag) +
                      ": " + err->what);
        sendApplication(
            [&](const AppHeader& h) {
                return encodeBusinessReject(h, o.seqNum, "F", 5, err->what, o.senderId, o.location,
                                            o.partyDetailsListReqId, o.orderRequestId, err->tag);
            },
            now);
        return;
    }
    auto it = ls.orders.find(o.orderId);
    if (it == ls.orders.end() || !it->second.live) {
        sendApplication(
            [&](const AppHeader& h) {
                return encodeCancelReject(tid::OrderCancelReject, h, o.clOrdId, o.senderId, o.location,
                                          o.partyDetailsListReqId, o.orderId, o.orderRequestId,
                                          o.manualOrderIndicator, nextExecId(), 1,
                                          "Unknown or inactive OrderID " + u64(o.orderId));
            },
            now);
        return;
    }
    Order& order = it->second;
    order.live = false;
    order.clOrdId = o.clOrdId;
    order.orderRequestId = o.orderRequestId;
    sendApplication([&](const AppHeader& h) { return encodeExecutionReportCancel(h, order, nextExecId()); }, now);
}

void Connection::handlePartyDetails(const MessageView& m, TimePoint now) {
    const PartyDetailsDefinitionRequest p = PartyDetailsDefinitionRequest::decode(m);
    std::optional<FieldError> err;
    if (p.partyDetailsListReqId == 0 || p.partyDetailsListReqId == kUInt64Null)
        err = FieldError{1505, "PartyDetailsListReqID is required"};
    else if (p.sendingTimeEpoch == 0 || p.sendingTimeEpoch == kUInt64Null)
        err = FieldError{5297, "SendingTimeEpoch is required"};
    else if (p.listUpdateAction != 'A' && p.listUpdateAction != 'D')
        err = FieldError{1324, "ListUpdateAction must be 'A' or 'D'"};
    else if (p.partyDetailsGroup.size() < kGroupSizeEncodingLength ||
             static_cast<uint8_t>(p.partyDetailsGroup[2]) == 0)
        err = FieldError{1671, "NoPartyDetails group must contain at least one entry"};
    if (err) {
        violation(Severity::Error, "INVALID_FIELD",
                  "PartyDetailsDefinitionRequest SeqNum " + std::to_string(p.seqNum) + " tag " +
                      std::to_string(err->tag) + ": " + err->what);
        sendApplication(
            [&](const AppHeader& h) {
                return encodeBusinessReject(h, p.seqNum, "CX", 5, err->what, "", "", p.partyDetailsListReqId,
                                            p.partyDetailsListReqId, err->tag);
            },
            now);
        return;
    }
    sendApplication([&](const AppHeader& h) { return encodePartyDetailsDefinitionRequestAck(h, p); }, now);
}

// ============================================================================================ helpers

bool Connection::checkTimestampSkew(uint64_t nanos) const {
    if (config_.maxClockSkewMs == 0) return true;
    uint64_t now = nowNanos();
    uint64_t diff = now > nanos ? now - nanos : nanos - now;
    return diff <= config_.maxClockSkewMs * 1'000'000ull;
}

void Connection::violation(Severity sev, const std::string& rule, const std::string& detail) {
    Violation v;
    v.time = std::chrono::system_clock::now();
    v.severity = sev;
    v.rule = rule;
    v.login = user_ ? user_->login() : claimedLogin_;
    v.accessKeyId = user_ ? user_->accessKeyId : claimedAccessKey_;
    v.peer = peer_;
    v.connectionId = id_;
    v.scenario = user_ ? scenarioName(user_->scenario) : "";
    v.detail = detail;
    log_.record(std::move(v));
}

void Connection::logInfo(const std::string& text) const {
    if (config_.quiet) return;
    std::string login = user_ ? user_->login() : (claimedLogin_.empty() ? "-" : claimedLogin_);
    std::cout << formatUtc(std::chrono::system_clock::now()) << " INFO conn=" << id_ << " peer=" << peer_
              << " login=" << login << " " << text << std::endl;
}

LoginState* Connection::loginState() { return user_ ? &store_.get(user_->login()) : nullptr; }

uint64_t Connection::currentUuid() { return uuid_; }

uint64_t Connection::nowNanos() const {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

std::string Connection::nextExecId() { return "X" + std::to_string(loginState()->nextExecId++); }

Millis Connection::graced(double multiple) const {
    return Millis(static_cast<int64_t>(keepAliveMs_ * multiple * (1.0 + config_.keepAliveGrace)));
}

}  // namespace ilink3
