// One client TCP connection: FIXP session state machine, scenario behaviour and compliance checks.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "compliance_log.h"
#include "config.h"
#include "messages.h"
#include "schema.h"
#include "session_store.h"

namespace ilink3 {

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;
using Millis = std::chrono::milliseconds;

// CME iLink 3 Terminate error codes.
namespace term {
constexpr uint16_t Finished = 0;
constexpr uint16_t Unnegotiated = 2;
constexpr uint16_t NotEstablished = 3;
constexpr uint16_t AlreadyNegotiated = 4;
constexpr uint16_t AlreadyEstablished = 6;
constexpr uint16_t InvalidNextSeqNo = 10;
constexpr uint16_t InvalidMsgSeqNo = 11;
constexpr uint16_t InvalidUUID = 13;
constexpr uint16_t InvalidTimestamp = 14;
constexpr uint16_t RequiredUUIDMissing = 15;
constexpr uint16_t RequiredRequestTimestampMissing = 16;
constexpr uint16_t InvalidSOFH = 18;
constexpr uint16_t DecodingError = 19;
constexpr uint16_t KeepAliveIntervalLapsed = 20;
constexpr uint16_t Other = 25;
}  // namespace term

// CME iLink 3 NegotiationReject / EstablishmentReject error codes.
namespace rej {
constexpr uint16_t HMACNotAuthenticated = 0;
constexpr uint16_t InvalidUUID = 2;
constexpr uint16_t InvalidTimestamp = 3;
constexpr uint16_t RequiredHMACSignatureMissing = 4;
constexpr uint16_t RequiredAccessKeyIDMissing = 5;
constexpr uint16_t RequiredSessionMissing = 6;
constexpr uint16_t RequiredFirmMissing = 7;
constexpr uint16_t RequiredUUIDMissing = 8;
constexpr uint16_t RequiredRequestTimestampMissing = 9;
constexpr uint16_t SessionBlocked = 10;
constexpr uint16_t InvalidKeepAliveInterval = 11;
constexpr uint16_t InvalidAccessKeyID = 12;
constexpr uint16_t InvalidSession = 13;
constexpr uint16_t InvalidFirm = 14;
constexpr uint16_t RequiredTradingSystemNameMissing = 18;
constexpr uint16_t RequiredTradingSystemVersionMissing = 19;
constexpr uint16_t RequiredTradingSystemVendorMissing = 20;
constexpr uint16_t RequiredKeepAliveIntervalMissing = 21;
constexpr uint16_t RequiredNextSeqNoMissing = 22;
constexpr uint16_t InvalidTradingSystemName = 23;
constexpr uint16_t InvalidTradingSystemVersion = 24;
constexpr uint16_t InvalidTradingSystemVendor = 25;
}  // namespace rej

class Connection {
public:
    enum class State {
        AwaitNegotiate,   // TCP connected, nothing (accepted) yet
        Negotiated,       // NegotiationResponse sent, waiting for Establish
        Established,      // EstablishmentAck sent
        TerminateSent,    // server sent Terminate, waiting for the client's Terminate
        Closing,          // flushing output, then close
        Closed,
    };

    Connection(int fd, std::string peer, uint64_t id, const ServerConfig& config, SessionStore& store,
               ComplianceLog& log);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    int fd() const { return fd_; }
    uint64_t id() const { return id_; }
    State state() const { return state_; }
    bool wantsWrite() const { return !out_.empty(); }
    bool closed() const { return state_ == State::Closed; }

    void onReadable(TimePoint now);
    void onWritable(TimePoint now);
    void onTick(TimePoint now);
    // Feeds raw bytes as if read from the socket (used by onReadable and by unit tests).
    void onBytes(const uint8_t* data, size_t size, TimePoint now);
    void onPeerClosed(TimePoint now);

private:
    // ---- framing / dispatch
    void handleMessage(const MessageView& m, TimePoint now);
    void handleNegotiate(const MessageView& m, TimePoint now);
    void handleEstablish(const MessageView& m, TimePoint now);
    void handleSequence(const MessageView& m, TimePoint now);
    void handleTerminate(const MessageView& m, TimePoint now);
    void handleRetransmitRequest(const MessageView& m, TimePoint now);
    void handleApplication(const MessageView& m, const MessageInfo& info, TimePoint now);
    void handleNewOrder(const MessageView& m, TimePoint now);
    void handleCancelReplace(const MessageView& m, TimePoint now);
    void handleCancel(const MessageView& m, TimePoint now);
    void handlePartyDetails(const MessageView& m, TimePoint now);

    // ---- validation helpers. Each returns false (and records a violation) on failure.
    struct FieldError {
        uint16_t tag;
        std::string what;
    };
    std::optional<FieldError> validateCommonAppFields(std::string_view rawSenderId, std::string_view rawClOrdId,
                                                      std::string_view rawLocation, uint64_t partyId,
                                                      uint64_t sendingTime, uint8_t manualOrderIndicator);
    std::optional<FieldError> validateOrderFields(char ordType, uint8_t side, uint32_t qty, uint8_t tif,
                                                  int64_t price, int64_t stopPx, uint16_t expireDate,
                                                  uint32_t minQty, uint32_t displayQty);
    bool checkTimestampSkew(uint64_t nanos) const;

    // ---- output
    void send(const Bytes& bytes, TimePoint now);
    // Assigns the next server SeqNum, stores the message for retransmission and sends it (unless dropped).
    uint32_t sendApplication(const std::function<Bytes(const AppHeader&)>& build, TimePoint now, bool drop = false);
    void sendTerminate(uint16_t code, const std::string& reason, TimePoint now, bool waitForResponse);
    void closeAfterFlush();
    void closeNow();

    // ---- compliance
    void violation(Severity sev, const std::string& rule, const std::string& detail);
    void logInfo(const std::string& text) const;
    LoginState* loginState();
    uint64_t currentUuid();
    uint64_t nowNanos() const;
    std::string nextExecId();
    Millis keepAlive() const { return Millis(keepAliveMs_); }
    Millis graced(double multiple) const;

    int fd_;
    std::string peer_;
    uint64_t id_;
    const ServerConfig& config_;
    SessionStore& store_;
    ComplianceLog& log_;

    State state_ = State::AwaitNegotiate;
    std::vector<uint8_t> in_;
    std::vector<uint8_t> out_;

    // Identity: claimed until authenticated, then the configured user.
    std::string claimedLogin_;
    std::string claimedAccessKey_;
    const User* user_ = nullptr;
    uint64_t uuid_ = 0;  // UUID in use on this connection once negotiated/established

    TimePoint connectedAt_;
    TimePoint lastRecv_;
    TimePoint lastSend_;
    TimePoint establishedAt_;
    uint32_t keepAliveMs_ = 0;
    bool clientLapseSignalled_ = false;  // server sent Sequence(lapsed) because the client went quiet
    TimePoint clientLapseAt_;
    std::optional<TimePoint> rejectCloseAt_;  // close the connection after a Negotiate/Establish reject
    std::optional<TimePoint> terminateDeadline_;
    bool sawClientTerminate_ = false;

    // ---- scenario state
    uint32_t appMessagesReceived_ = 0;
    // SequenceGap / RetransmitReject: the withheld SeqNum and the deadline for the RetransmitRequest.
    std::optional<uint32_t> gapSeqNo_;
    std::optional<TimePoint> retransmitDeadline_;
    // NotApplied: deadline for the client to recover (Sequence or new application message).
    std::optional<TimePoint> notAppliedDeadline_;
    // SilentServer
    bool silent_ = false;
    bool silentLapseReceived_ = false;
    bool silentLapseReported_ = false;
    // ServerTerminate
    bool serverTerminateSent_ = false;
};

}  // namespace ilink3
