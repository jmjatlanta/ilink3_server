#include "test_client.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>

#include "crypto.h"
#include "schema.h"

namespace ilink3 {

TestClient::~TestClient() { close(); }

bool TestClient::connect(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return false;
    fd_ = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    bool ok = fd_ >= 0 && ::connect(fd_, res->ai_addr, res->ai_addrlen) == 0;
    freeaddrinfo(res);
    if (!ok) {
        close();
        return false;
    }
    int one = 1;
    setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    peerClosed_ = false;
    in_.clear();
    return true;
}

void TestClient::close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
}

void TestClient::sendRaw(const Bytes& bytes) {
    size_t off = 0;
    while (fd_ >= 0 && off < bytes.size()) {
        ssize_t n = ::send(fd_, bytes.data() + off, bytes.size() - off, 0);
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

std::optional<Bytes> TestClient::receive(int timeoutMs) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
        if (in_.size() >= kSofhSize) {
            uint16_t len = readLE<uint16_t>(in_.data());
            if (len >= kFrameOverhead && in_.size() >= len) {
                Bytes msg(in_.begin(), in_.begin() + len);
                in_.erase(in_.begin(), in_.begin() + len);
                return msg;
            }
        }
        if (fd_ < 0) return std::nullopt;
        auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return std::nullopt;
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(remaining)) <= 0) continue;
        uint8_t buf[65536];
        ssize_t n = ::recv(fd_, buf, sizeof buf, 0);
        if (n <= 0) {
            peerClosed_ = true;
            close();
            continue;
        }
        in_.insert(in_.end(), buf, buf + n);
    }
}

std::optional<Bytes> TestClient::receiveUntil(uint16_t templateId, int timeoutMs) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
        auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return std::nullopt;
        auto m = receive(static_cast<int>(remaining));
        if (!m) return std::nullopt;
        if (MessageView(m->data(), m->size()).templateId() == templateId) return m;
    }
}

uint64_t TestClient::nowNanos() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

std::string TestClient::sign(const std::string& secretKey, const std::string& canonical) {
    auto key = base64UrlDecode(secretKey);
    auto d = hmacSha256(key ? *key : std::string(), canonical);
    return std::string(reinterpret_cast<const char*>(d.data()), d.size());
}

void TestClient::sendNegotiate(const ClientCredentials& c, uint64_t uuid, uint64_t ts) {
    std::string sig = sign(c.secretKey, negotiateCanonical(ts, uuid, c.session, c.firm));
    sendRaw(encodeNegotiate(sig, c.accessKeyId, uuid, ts, c.session, c.firm));
}

void TestClient::sendEstablish(const ClientCredentials& c, uint64_t uuid, uint64_t ts, uint32_t nextSeqNo,
                               uint16_t keepAliveMs) {
    const std::string name = "ComplianceTester", version = "1.0", vendor = "Example";
    std::string sig = sign(c.secretKey, establishCanonical(ts, uuid, c.session, c.firm, name, version, vendor,
                                                           nextSeqNo, keepAliveMs));
    sendRaw(encodeEstablish(sig, c.accessKeyId, name, version, vendor, uuid, ts, nextSeqNo, c.session, c.firm,
                            keepAliveMs));
}

void TestClient::sendSequence(uint64_t uuid, uint32_t nextSeqNo, bool lapsed) {
    sendRaw(encodeClientSequence(uuid, nextSeqNo, lapsed));
}

void TestClient::sendTerminate(uint64_t uuid, uint16_t errorCodes) {
    sendRaw(encodeTerminate("", uuid, nowNanos(), errorCodes));
}

bool TestClient::logon(const ClientCredentials& c, uint64_t uuid, uint16_t keepAliveMs, uint32_t nextSeqNo) {
    sendNegotiate(c, uuid, nowNanos());
    auto r = receive(2000);
    if (!r || MessageView(r->data(), r->size()).templateId() != tid::NegotiationResponse) return false;
    sendEstablish(c, uuid, nowNanos(), nextSeqNo, keepAliveMs);
    r = receive(2000);
    if (!r) return false;
    MessageView m(r->data(), r->size());
    if (m.templateId() != tid::EstablishmentAck) return false;
    lastEstablishNextSeqNo = m.get<uint32_t>(16);
    return true;
}

NewOrderSingle TestClient::makeOrder(uint32_t seqNum, const std::string& clOrdId) {
    NewOrderSingle o;
    o.price = 4'500'250'000'000ll;  // 4500.25 with exponent -9
    o.orderQty = 2;
    o.securityId = 12345;
    o.side = 1;
    o.seqNum = seqNum;
    o.senderId = "TRADER1";
    o.clOrdId = clOrdId;
    o.partyDetailsListReqId = 1001;
    o.orderRequestId = seqNum;
    o.sendingTimeEpoch = nowNanos();
    o.location = "US,IL";
    o.ordType = '2';
    o.timeInForce = 0;
    o.manualOrderIndicator = 0;
    return o;
}

}  // namespace ilink3
