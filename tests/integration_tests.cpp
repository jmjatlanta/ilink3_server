// End-to-end tests: a real server on an ephemeral port, driven over TCP by compliant and
// deliberately non-compliant clients. Each test checks which violations were (or were not) logged.
#include <chrono>
#include <memory>
#include <thread>

#include "compliance_log.h"
#include "config.h"
#include "schema.h"
#include "server.h"
#include "test_client.h"
#include "test_framework.h"

using namespace ilink3;
using namespace std::chrono_literals;

namespace {

const char* kUsers = R"(
NRM  TEST1  NRMACCESSKEY00000001  bm9ybWFsLXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ  normal
RJN  TEST1  RJNACCESSKEY00000001  cmVqZWN0LW5lZ290aWF0ZS1zY2VuYXJpby1zZWNyZXQta2V5LTAwMDE  reject_negotiate
ORJ  TEST1  ORJACCESSKEY00000001  b3JkZXItcmVqZWN0LXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ  order_reject
BRJ  TEST1  BRJACCESSKEY00000001  YnVzaW5lc3MtcmVqZWN0LXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ  business_reject
FIL  TEST1  FILACCESSKEY00000001  ZmlsbC1zY2VuYXJpby1zZWNyZXQta2V5LTAwMDE  fill
GAP  TEST1  GAPACCESSKEY00000001  c2VxdWVuY2UtZ2FwLXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ  sequence_gap
RTR  TEST1  RTRACCESSKEY00000001  cmV0cmFuc21pdC1yZWplY3Qtc2NlbmFyaW8tc2VjcmV0LWtleS0wMDAx  retransmit_reject
NAP  TEST1  NAPACCESSKEY00000001  bm90LWFwcGxpZWQtc2NlbmFyaW8tc2VjcmV0LWtleS0wMDAx  not_applied
SIL  TEST1  SILACCESSKEY00000001  c2lsZW50LXNlcnZlci1zY2VuYXJpby1zZWNyZXQta2V5LTAwMDE  silent_server
TRM  TEST1  TRMACCESSKEY00000001  c2VydmVyLXRlcm1pbmF0ZS1zY2VuYXJpby1zZWNyZXQta2V5LTAwMDE  server_terminate
)";

constexpr uint16_t kKeepAlive = 300;

struct Harness {
    ComplianceLog log{"", false};
    ServerConfig cfg;
    std::unique_ptr<Server> server;
    std::thread thread;

    Harness() {
        cfg.bindAddress = "127.0.0.1";
        cfg.port = 0;
        cfg.quiet = true;
        cfg.minKeepAliveMs = 100;
        cfg.serverTerminateDelayMs = 200;
        cfg.rejectLingerMs = 300;
        cfg.users = parseUsers(kUsers);
        server = std::make_unique<Server>(cfg, log);
        server->start();
        thread = std::thread([this] { server->run(); });
    }
    ~Harness() {
        server->stop();
        thread.join();
    }

    ClientCredentials creds(const std::string& session) const {
        for (const auto& u : cfg.users)
            if (u.session == session) return {u.session, u.firm, u.accessKeyId, u.secretKey};
        throw std::runtime_error("no user " + session);
    }
    bool connect(TestClient& c) { return c.connect("127.0.0.1", server->port()); }

    size_t count(const std::string& rule) const {
        size_t n = 0;
        for (const auto& v : log.snapshot())
            if (v.rule == rule) ++n;
        return n;
    }
    bool waitFor(const std::string& rule, std::chrono::milliseconds timeout = 3000ms) const {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (count(rule) > 0) return true;
            std::this_thread::sleep_for(10ms);
        }
        return false;
    }
    std::string dump() const {
        std::string s;
        for (const auto& v : log.snapshot()) s += "\n    " + formatViolation(v);
        return s;
    }
    void expectNoViolations() const {
        if (log.count() != 0) throw testing::Failure{"unexpected violations:" + dump()};
    }
};

uint16_t templateOf(const std::optional<Bytes>& m) {
    return m ? MessageView(m->data(), m->size()).templateId() : 0;
}

uint64_t newUuid() {
    static uint64_t last = 0;
    uint64_t u = TestClient::nowNanos() / 1000;
    if (u <= last) u = last + 1;
    return last = u;
}

// Sends Sequence heartbeats for the given duration while discarding incoming messages.
void heartbeatFor(TestClient& c, uint64_t uuid, uint32_t nextSeqNo, std::chrono::milliseconds d) {
    auto end = std::chrono::steady_clock::now() + d;
    while (std::chrono::steady_clock::now() < end) {
        c.sendSequence(uuid, nextSeqNo);
        c.receive(100);
    }
}

}  // namespace

// ------------------------------------------------------------------------------------------- compliant flows

TEST(normal_session_without_violations) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
    EXPECT_EQ(c.lastEstablishNextSeqNo, 1u);

    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "A1")));
    auto ack = c.receiveUntil(tid::ExecutionReportNew, 1000);
    EXPECT_TRUE(ack.has_value());
    MessageView am(ack->data(), ack->size());
    EXPECT_EQ(am.get<uint32_t>(0), 1u);    // SeqNum
    EXPECT_EQ(am.get<uint64_t>(4), uuid);  // UUID
    EXPECT_EQ(am.str(72, 20), std::string("A1"));
    uint64_t orderId = am.get<uint64_t>(100);

    OrderCancelReplaceRequest r;
    r.price = 4'501'000'000'000ll;
    r.orderQty = 3;
    r.securityId = 12345;
    r.side = 1;
    r.seqNum = 2;
    r.senderId = "TRADER1";
    r.clOrdId = "A2";
    r.partyDetailsListReqId = 1001;
    r.orderId = orderId;
    r.orderRequestId = 2;
    r.sendingTimeEpoch = TestClient::nowNanos();
    r.location = "US,IL";
    r.ordType = '2';
    c.sendRaw(encodeOrderCancelReplaceRequest(r));
    auto mod = c.receiveUntil(tid::ExecutionReportModify, 1000);
    EXPECT_TRUE(mod.has_value());
    EXPECT_EQ(MessageView(mod->data(), mod->size()).get<uint32_t>(173), 3u);

    OrderCancelRequest x;
    x.orderId = orderId;
    x.partyDetailsListReqId = 1001;
    x.seqNum = 3;
    x.senderId = "TRADER1";
    x.clOrdId = "A3";
    x.sendingTimeEpoch = TestClient::nowNanos();
    x.location = "US,IL";
    x.securityId = 12345;
    x.side = 1;
    c.sendRaw(encodeOrderCancelRequest(x));
    EXPECT_TRUE(c.receiveUntil(tid::ExecutionReportCancel, 1000).has_value());

    // Cancelling again is a business-level reject, not a protocol violation.
    x.seqNum = 4;
    x.clOrdId = "A4";
    c.sendRaw(encodeOrderCancelRequest(x));
    EXPECT_TRUE(c.receiveUntil(tid::OrderCancelReject, 1000).has_value());

    c.sendTerminate(uuid);
    EXPECT_EQ(templateOf(c.receiveUntil(tid::Terminate, 1000)), tid::Terminate);
    std::this_thread::sleep_for(100ms);
    h.expectNoViolations();
}

TEST(heartbeats_are_exchanged) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
    // Keep the session alive for several intervals; the server must send Sequence heartbeats.
    int serverHeartbeats = 0;
    auto end = std::chrono::steady_clock::now() + 1000ms;
    auto nextBeat = std::chrono::steady_clock::now() + 200ms;
    while (std::chrono::steady_clock::now() < end) {
        if (std::chrono::steady_clock::now() >= nextBeat) {
            c.sendSequence(uuid, 1);
            nextBeat += 200ms;
        }
        if (templateOf(c.receive(20)) == tid::Sequence) ++serverHeartbeats;
    }
    EXPECT_TRUE(serverHeartbeats >= 2);
    c.sendTerminate(uuid);
    c.receiveUntil(tid::Terminate, 1000);
    h.expectNoViolations();
}

TEST(reestablish_same_uuid_after_reconnect) {
    Harness h;
    uint64_t uuid = newUuid();
    {
        TestClient c;
        EXPECT_TRUE(h.connect(c));
        EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
        c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "R1")));
        EXPECT_TRUE(c.receiveUntil(tid::ExecutionReportNew, 1000).has_value());
        c.sendTerminate(uuid);
        c.receiveUntil(tid::Terminate, 1000);
    }
    std::this_thread::sleep_for(50ms);
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendEstablish(h.creds("NRM"), uuid, TestClient::nowNanos(), 2, kKeepAlive);
    auto ack = c.receive(1000);
    EXPECT_EQ(templateOf(ack), tid::EstablishmentAck);
    EXPECT_EQ(MessageView(ack->data(), ack->size()).get<uint32_t>(16), 2u);  // server NextSeqNo
    c.sendTerminate(uuid);
    c.receiveUntil(tid::Terminate, 1000);
    h.expectNoViolations();
}

TEST(sequence_gap_scenario_compliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("GAP"), uuid, kKeepAlive));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "G1")));
    // The ack (SeqNum 1) is withheld; a Sequence announcing NextSeqNo=2 arrives instead.
    auto seq = c.receiveUntil(tid::Sequence, 1000);
    EXPECT_TRUE(seq.has_value());
    EXPECT_EQ(MessageView(seq->data(), seq->size()).get<uint32_t>(8), 2u);
    c.sendRaw(encodeRetransmitRequest(uuid, kUInt64Null, TestClient::nowNanos(), 1, 1));
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Retransmission);
    auto ack = c.receive(1000);
    EXPECT_EQ(templateOf(ack), tid::ExecutionReportNew);
    MessageView am(ack->data(), ack->size());
    EXPECT_EQ(am.get<uint32_t>(0), 1u);
    EXPECT_EQ(am.get<uint8_t>(193), 1);  // PossRetransFlag
    heartbeatFor(c, uuid, 2, 500ms);
    c.sendTerminate(uuid);
    c.receiveUntil(tid::Terminate, 1000);
    h.expectNoViolations();
}

TEST(silent_server_scenario_compliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("SIL"), uuid, kKeepAlive));
    EXPECT_TRUE(!c.receive(kKeepAlive + 20).has_value());  // nothing for one interval
    c.sendSequence(uuid, 1, true);
    EXPECT_TRUE(!c.receive(kKeepAlive).has_value());  // still nothing
    c.sendTerminate(uuid, 20);
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Terminate);
    std::this_thread::sleep_for(100ms);
    h.expectNoViolations();
}

TEST(server_terminate_scenario_compliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("TRM"), uuid, kKeepAlive));
    EXPECT_EQ(templateOf(c.receiveUntil(tid::Terminate, 2000)), tid::Terminate);
    c.sendTerminate(uuid);
    c.receive(500);
    EXPECT_TRUE(c.peerClosed());
    h.expectNoViolations();
}

TEST(not_applied_scenario_compliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NAP"), uuid, kKeepAlive));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "N1")));
    EXPECT_TRUE(c.receiveUntil(tid::ExecutionReportNew, 1000).has_value());
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(2, "N2")));
    auto na = c.receiveUntil(tid::NotApplied, 1000);
    EXPECT_TRUE(na.has_value());
    MessageView nm(na->data(), na->size());
    EXPECT_EQ(nm.get<uint32_t>(8), 2u);
    EXPECT_EQ(nm.get<uint32_t>(12), 1u);
    // Resend the order with a new sequence number.
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(3, "N2")));
    EXPECT_TRUE(c.receiveUntil(tid::ExecutionReportNew, 1000).has_value());
    heartbeatFor(c, uuid, 4, 500ms);
    c.sendTerminate(uuid);
    c.receiveUntil(tid::Terminate, 1000);
    h.expectNoViolations();
}

TEST(reject_and_fill_scenarios) {
    Harness h;
    {
        TestClient c;
        EXPECT_TRUE(h.connect(c));
        c.sendNegotiate(h.creds("RJN"), newUuid(), TestClient::nowNanos());
        EXPECT_EQ(templateOf(c.receive(1000)), tid::NegotiationReject);
        c.receive(1000);
        EXPECT_TRUE(c.peerClosed());  // server closes after the linger period
    }
    for (const char* s : {"ORJ", "BRJ", "FIL"}) {
        TestClient c;
        EXPECT_TRUE(h.connect(c));
        uint64_t uuid = newUuid();
        EXPECT_TRUE(c.logon(h.creds(s), uuid, kKeepAlive));
        c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "F1")));
        uint16_t expected = std::string(s) == "ORJ"   ? tid::ExecutionReportReject
                            : std::string(s) == "BRJ" ? tid::BusinessReject
                                                      : tid::ExecutionReportTradeOutright;
        auto m = c.receiveUntil(expected, 1000);
        EXPECT_TRUE(m.has_value());
        MessageView mv(m->data(), m->size());
        auto err = validateLayout(mv, *findMessageInfo(expected));
        EXPECT_TRUE(!err.has_value());
        c.sendTerminate(uuid);
        c.receiveUntil(tid::Terminate, 1000);
    }
    h.expectNoViolations();
}

// ------------------------------------------------------------------------------------------- violations

TEST(invalid_hmac_is_logged_with_login) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    ClientCredentials bad = h.creds("NRM");
    bad.secretKey = "d3Jvbmcta2V5";
    c.sendNegotiate(bad, newUuid(), TestClient::nowNanos());
    auto r = c.receive(1000);
    EXPECT_EQ(templateOf(r), tid::NegotiationReject);
    EXPECT_EQ(MessageView(r->data(), r->size()).get<uint16_t>(64), 0);  // HMACNotAuthenticated
    EXPECT_TRUE(h.waitFor("HMAC_SIGNATURE_INVALID"));
    auto v = h.log.snapshot().front();
    EXPECT_EQ(v.login, std::string("NRM/TEST1"));
    EXPECT_EQ(v.accessKeyId, std::string("NRMACCESSKEY00000001"));
    std::string line = formatViolation(v);
    EXPECT_TRUE(line.find("login=NRM/TEST1") != std::string::npos);
    EXPECT_TRUE(line.find("rule=HMAC_SIGNATURE_INVALID") != std::string::npos);
    EXPECT_TRUE(line[4] == '-' && line.find('T') == 10 && line.find("Z ") != std::string::npos);
}

TEST(application_message_before_negotiate) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "X")));
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Terminate);
    EXPECT_TRUE(h.waitFor("UNNEGOTIATED"));
}

TEST(application_message_before_establish) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendNegotiate(h.creds("NRM"), newUuid(), TestClient::nowNanos());
    EXPECT_EQ(templateOf(c.receive(1000)), tid::NegotiationResponse);
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "X")));
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Terminate);
    EXPECT_TRUE(h.waitFor("NOT_ESTABLISHED"));
}

TEST(invalid_framing_header) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    Bytes b = encodeNegotiate("x", "y", 1, 2, "S", "F");
    b[2] = 0xEF;  // big-endian encoding type
    b[3] = 0xBE;
    c.sendRaw(b);
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Terminate);
    EXPECT_TRUE(h.waitFor("INVALID_SOFH"));
}

TEST(wrong_message_length) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    Bytes b = encodeSequence(1, 1, false);
    b.push_back(0);  // one trailing byte
    writeLE<uint16_t>(b.data(), static_cast<uint16_t>(b.size()));
    c.sendRaw(b);
    EXPECT_TRUE(h.waitFor("INVALID_MESSAGE_LENGTH"));
}

TEST(sequence_number_errors) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "S1")));
    c.receiveUntil(tid::ExecutionReportNew, 1000);
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(5, "S5")));  // gap 2..4
    auto na = c.receiveUntil(tid::NotApplied, 1000);
    EXPECT_TRUE(na.has_value());
    EXPECT_EQ(MessageView(na->data(), na->size()).get<uint32_t>(8), 2u);
    EXPECT_EQ(MessageView(na->data(), na->size()).get<uint32_t>(12), 3u);
    EXPECT_TRUE(h.waitFor("CLIENT_SEQUENCE_GAP"));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(3, "S3")));  // reused / too low
    EXPECT_EQ(templateOf(c.receiveUntil(tid::Terminate, 1000)), tid::Terminate);
    EXPECT_TRUE(h.waitFor("SEQ_NUM_TOO_LOW"));
}

TEST(invalid_order_fields) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
    NewOrderSingle o = TestClient::makeOrder(1, "");  // missing ClOrdID
    c.sendRaw(encodeNewOrderSingle(o));
    auto br = c.receiveUntil(tid::BusinessReject, 1000);
    EXPECT_TRUE(br.has_value());
    EXPECT_EQ(MessageView(br->data(), br->size()).get<uint16_t>(321), 11);  // RefTagID = ClOrdID
    EXPECT_TRUE(h.waitFor("INVALID_FIELD"));
}

TEST(keepalive_lapse_and_terminate) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, 150));
    // Client stays silent: server reports the lapse, then terminates with code 20.
    auto lapsed = c.receiveUntil(tid::Sequence, 1000);
    bool sawLapsed = false;
    while (lapsed) {
        if (MessageView(lapsed->data(), lapsed->size()).get<uint8_t>(13) == 1) {
            sawLapsed = true;
            break;
        }
        lapsed = c.receiveUntil(tid::Sequence, 1000);
    }
    EXPECT_TRUE(sawLapsed);
    auto t = c.receiveUntil(tid::Terminate, 1000);
    EXPECT_TRUE(t.has_value());
    EXPECT_EQ(MessageView(t->data(), t->size()).get<uint16_t>(64), term::KeepAliveIntervalLapsed);
    EXPECT_TRUE(h.waitFor("KEEPALIVE_INTERVAL_LAPSED"));
    EXPECT_TRUE(h.waitFor("KEEPALIVE_TERMINATE"));
}

TEST(sequence_gap_not_recovered) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("GAP"), uuid, kKeepAlive));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "G1")));
    heartbeatFor(c, uuid, 2, 600ms);  // ignore the gap
    EXPECT_TRUE(h.waitFor("SEQUENCE_GAP_NOT_RECOVERED"));
    EXPECT_EQ(h.count("KEEPALIVE_INTERVAL_LAPSED"), 0u);
}

TEST(retransmit_request_errors) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
    c.sendRaw(encodeRetransmitRequest(uuid, kUInt64Null, TestClient::nowNanos(), 1, 10));
    EXPECT_EQ(templateOf(c.receiveUntil(tid::RetransmitReject, 1000)), tid::RetransmitReject);
    EXPECT_TRUE(h.waitFor("RETRANSMIT_OUT_OF_RANGE"));
    c.sendRaw(encodeRetransmitRequest(uuid + 1, kUInt64Null, TestClient::nowNanos(), 1, 1));
    EXPECT_EQ(templateOf(c.receiveUntil(tid::RetransmitReject, 1000)), tid::RetransmitReject);
    EXPECT_TRUE(h.waitFor("INVALID_UUID"));
}

TEST(retransmit_reject_scenario) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("RTR"), uuid, kKeepAlive));
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "T1")));
    EXPECT_TRUE(c.receiveUntil(tid::Sequence, 1000).has_value());
    c.sendRaw(encodeRetransmitRequest(uuid, kUInt64Null, TestClient::nowNanos(), 1, 1));
    EXPECT_EQ(templateOf(c.receiveUntil(tid::RetransmitReject, 1000)), tid::RetransmitReject);
    c.sendTerminate(uuid);
    c.receiveUntil(tid::Terminate, 1000);
    h.expectNoViolations();
}

TEST(silent_server_noncompliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("SIL"), uuid, 150));
    heartbeatFor(c, uuid, 1, 700ms);  // never signals the lapse, never terminates
    EXPECT_TRUE(h.waitFor("NO_KEEPALIVE_LAPSE_SEQUENCE"));
    EXPECT_TRUE(h.waitFor("NO_TERMINATE_ON_SILENT_SERVER"));
}

TEST(server_terminate_noncompliant_client) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    uint64_t uuid = newUuid();
    EXPECT_TRUE(c.logon(h.creds("TRM"), uuid, kKeepAlive));
    EXPECT_EQ(templateOf(c.receiveUntil(tid::Terminate, 2000)), tid::Terminate);
    c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "Z1")));  // not allowed after Terminate
    EXPECT_TRUE(h.waitFor("MESSAGE_AFTER_TERMINATE"));
    EXPECT_TRUE(h.waitFor("NO_TERMINATE_RESPONSE"));
}

TEST(negotiate_rules) {
    Harness h;
    uint64_t uuid = newUuid();
    {
        TestClient c;
        EXPECT_TRUE(h.connect(c));
        EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
        c.sendTerminate(uuid);
        c.receiveUntil(tid::Terminate, 1000);
    }
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendNegotiate(h.creds("NRM"), uuid - 5, TestClient::nowNanos());  // UUID must increase
    EXPECT_EQ(templateOf(c.receive(1000)), tid::NegotiationReject);
    EXPECT_TRUE(h.waitFor("UUID_NOT_INCREASING"));
    c.sendNegotiate(h.creds("NRM"), newUuid(), 1'000'000);  // RequestTimestamp not in nanoseconds since epoch
    EXPECT_EQ(templateOf(c.receive(1000)), tid::NegotiationReject);
    EXPECT_TRUE(h.waitFor("REQUEST_TIMESTAMP_NOT_INCREASING") || h.waitFor("CLOCK_SKEW"));
}

TEST(establish_rules) {
    Harness h;
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendEstablish(h.creds("NRM"), newUuid(), TestClient::nowNanos(), 1, kKeepAlive);  // no Negotiate
    EXPECT_EQ(templateOf(c.receive(1000)), tid::EstablishmentReject);
    EXPECT_TRUE(h.waitFor("ESTABLISH_WITHOUT_NEGOTIATE"));

    TestClient d;
    EXPECT_TRUE(h.connect(d));
    uint64_t uuid = newUuid();
    d.sendNegotiate(h.creds("NRM"), uuid, TestClient::nowNanos());
    EXPECT_EQ(templateOf(d.receive(1000)), tid::NegotiationResponse);
    d.sendEstablish(h.creds("NRM"), uuid, TestClient::nowNanos(), 1, 50);  // below minimum keep alive
    EXPECT_EQ(templateOf(d.receive(1000)), tid::EstablishmentReject);
    EXPECT_TRUE(h.waitFor("KEEPALIVE_OUT_OF_RANGE"));
}

TEST(disconnect_without_terminate_and_reestablish_with_low_seq) {
    Harness h;
    uint64_t uuid = newUuid();
    {
        TestClient c;
        EXPECT_TRUE(h.connect(c));
        EXPECT_TRUE(c.logon(h.creds("NRM"), uuid, kKeepAlive));
        c.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "D1")));
        c.receiveUntil(tid::ExecutionReportNew, 1000);
    }  // TCP closed without Terminate
    EXPECT_TRUE(h.waitFor("DISCONNECT_WITHOUT_TERMINATE"));
    TestClient c;
    EXPECT_TRUE(h.connect(c));
    c.sendEstablish(h.creds("NRM"), uuid, TestClient::nowNanos(), 1, kKeepAlive);  // SeqNum 1 already used
    EXPECT_EQ(templateOf(c.receive(1000)), tid::Terminate);
    EXPECT_TRUE(h.waitFor("NEXT_SEQ_NO_TOO_LOW"));
}
