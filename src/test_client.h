// Minimal blocking iLink 3 client used by the integration tests and the example client.
// It deliberately exposes raw sends so tests can also misbehave on purpose.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "messages.h"
#include "sbe.h"

namespace ilink3 {

struct ClientCredentials {
    std::string session;
    std::string firm;
    std::string accessKeyId;
    std::string secretKey;  // base64url
};

class TestClient {
public:
    TestClient() = default;
    ~TestClient();
    TestClient(const TestClient&) = delete;
    TestClient& operator=(const TestClient&) = delete;

    bool connect(const std::string& host, uint16_t port);
    void close();
    bool isOpen() const { return fd_ >= 0; }

    void sendRaw(const Bytes& bytes);
    // Waits up to timeoutMs for one complete framed message. Returns nothing on timeout or disconnect.
    std::optional<Bytes> receive(int timeoutMs);
    // Receives until a message with the given template arrives (other messages are discarded).
    std::optional<Bytes> receiveUntil(uint16_t templateId, int timeoutMs);
    // True when the server closed the connection (observed during receive).
    bool peerClosed() const { return peerClosed_; }

    // Session helpers. They sign with HMAC-SHA256 using the credentials' secret key.
    void sendNegotiate(const ClientCredentials& c, uint64_t uuid, uint64_t requestTimestamp);
    void sendEstablish(const ClientCredentials& c, uint64_t uuid, uint64_t requestTimestamp, uint32_t nextSeqNo,
                       uint16_t keepAliveMs);
    void sendSequence(uint64_t uuid, uint32_t nextSeqNo, bool lapsed = false);
    void sendTerminate(uint64_t uuid, uint16_t errorCodes = 0);
    // Negotiate + Establish; returns true when EstablishmentAck was received.
    bool logon(const ClientCredentials& c, uint64_t uuid, uint16_t keepAliveMs, uint32_t nextSeqNo = 1);

    // Builds a valid limit order with the given SeqNum.
    static NewOrderSingle makeOrder(uint32_t seqNum, const std::string& clOrdId);

    static uint64_t nowNanos();
    static std::string sign(const std::string& secretKey, const std::string& canonical);

    uint32_t lastEstablishNextSeqNo = 0;  // server NextSeqNo from the last EstablishmentAck

private:
    int fd_ = -1;
    bool peerClosed_ = false;
    std::vector<uint8_t> in_;
};

}  // namespace ilink3
