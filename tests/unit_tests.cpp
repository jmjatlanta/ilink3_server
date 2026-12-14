#include <string>

#include "config.h"
#include "crypto.h"
#include "exec_reports.h"
#include "messages.h"
#include "schema.h"
#include "test_framework.h"

using namespace ilink3;

namespace {
std::string hex(const Sha256Digest& d) {
    static const char* x = "0123456789abcdef";
    std::string out;
    for (uint8_t b : d) {
        out += x[b >> 4];
        out += x[b & 15];
    }
    return out;
}
}  // namespace

TEST(sha256_known_vectors) {
    EXPECT_EQ(hex(sha256("")), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    EXPECT_EQ(hex(sha256("abc")), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    EXPECT_EQ(hex(sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
              std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST(hmac_sha256_rfc4231) {
    // RFC 4231 test case 2
    EXPECT_EQ(hex(hmacSha256("Jefe", "what do ya want for nothing?")),
              std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    // RFC 4231 test case 6 (key longer than block size)
    EXPECT_EQ(hex(hmacSha256(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First")),
              std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
}

TEST(base64url_roundtrip) {
    auto d = base64UrlDecode("bm9ybWFsLXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ");
    EXPECT_TRUE(d.has_value());
    EXPECT_EQ(*d, std::string("normal-scenario-secret-key-0001"));
    std::string bin("\xfb\xff\x00\x01", 4);
    EXPECT_EQ(*base64UrlDecode(base64UrlEncode(bin)), bin);
    EXPECT_EQ(base64UrlEncode(bin), std::string("-_8AAQ"));
    EXPECT_TRUE(!base64UrlDecode("ab$c").has_value());
}

TEST(schema_table_block_lengths) {
    EXPECT_EQ(findMessageInfo(500)->blockLength, 76);
    EXPECT_EQ(findMessageInfo(503)->blockLength, 132);
    EXPECT_EQ(findMessageInfo(514)->blockLength, 116);
    EXPECT_EQ(findMessageInfo(514)->seqNumOffset, 17);
    EXPECT_EQ(findMessageInfo(522)->possRetransOffset, 193);
    EXPECT_TRUE(findMessageInfo(511) == nullptr);
}

TEST(encoded_messages_match_schema_layout) {
    // Every server encoder must produce a message whose length matches the schema's block + var structure.
    AppHeader h{1, 2, 3};
    Order o;
    NewOrderSingle nos;
    PartyDetailsDefinitionRequest pd;
    std::vector<Bytes> all = {
        encodeNegotiationResponse(1, 2, 0, 0),
        encodeNegotiationReject("x", 1, 2, 0),
        encodeEstablishmentAck(1, 2, 1, 0, 0, 5000),
        encodeEstablishmentReject("x", 1, 2, 1, 0),
        encodeSequence(1, 1, false),
        encodeTerminate("x", 1, 2, 0),
        encodeRetransmission(1, kUInt64Null, 2, 1, 1),
        encodeRetransmitReject("x", 1, kUInt64Null, 2, 0),
        encodeNotApplied(1, 1, 1),
        encodeExecutionReportNew(h, o, "E"),
        encodeExecutionReportReject(h, nos, "E", 0, "t"),
        encodeExecutionReportModify(h, o, "E"),
        encodeExecutionReportCancel(h, o, "E"),
        encodeExecutionReportTradeOutright(h, o, "E", 1, 1, 1),
        encodeCancelReject(tid::OrderCancelReject, h, "c", "s", "l", 1, 1, 1, 0, "E", 1, "t"),
        encodeCancelReject(tid::OrderCancelReplaceReject, h, "c", "s", "l", 1, 1, 1, 0, "E", 1, "t"),
        encodeBusinessReject(h, 1, "D", 0, "t", "", "", 0, 0),
        encodePartyDetailsDefinitionRequestAck(h, pd),
        encodeNegotiate("s", "a", 1, 2, "S", "F"),
        encodeEstablish("s", "a", "n", "v", "v", 1, 2, 1, "S", "F", 5000),
        encodeRetransmitRequest(1, kUInt64Null, 2, 1, 1),
        encodeNewOrderSingle(nos),
        encodeOrderCancelRequest(OrderCancelRequest{}),
        encodeOrderCancelReplaceRequest(OrderCancelReplaceRequest{}),
    };
    for (const auto& b : all) {
        MessageView m(b.data(), b.size());
        const MessageInfo* info = findMessageInfo(m.templateId());
        EXPECT_TRUE(info != nullptr);
        EXPECT_EQ(m.blockLength(), info->blockLength);
        EXPECT_EQ(m.sofhLength(), b.size());
        EXPECT_EQ(m.encodingType(), kSbeEncodingType);
        EXPECT_EQ(m.schemaId(), kSchemaId);
        auto err = validateLayout(m, *info);
        if (err) throw testing::Failure{std::string(info->name) + ": " + *err};
    }
}

TEST(new_order_roundtrip) {
    NewOrderSingle o;
    o.price = 123'000'000'000;
    o.orderQty = 7;
    o.securityId = 42;
    o.side = 2;
    o.seqNum = 99;
    o.senderId = "SENDER";
    o.clOrdId = "CL1";
    o.partyDetailsListReqId = 55;
    o.sendingTimeEpoch = 1234;
    o.location = "US,IL";
    o.ordType = '2';
    Bytes b = encodeNewOrderSingle(o);
    NewOrderSingle d = NewOrderSingle::decode(MessageView(b.data(), b.size()));
    EXPECT_EQ(d.price, o.price);
    EXPECT_EQ(d.orderQty, 7u);
    EXPECT_EQ(d.securityId, 42);
    EXPECT_EQ(d.side, 2);
    EXPECT_EQ(d.seqNum, 99u);
    EXPECT_EQ(d.senderId, std::string("SENDER"));
    EXPECT_EQ(d.clOrdId, std::string("CL1"));
    EXPECT_EQ(d.location, std::string("US,IL"));
    EXPECT_EQ(d.ordType, '2');
}

TEST(negotiate_canonical_request) {
    EXPECT_EQ(negotiateCanonical(1700000000000000000ull, 42, "ABC", "FIRM1"),
              std::string("1700000000000000000\n42\nABC\nFIRM1"));
    EXPECT_EQ(establishCanonical(1, 2, "S", "F", "N", "V", "X", 3, 5000), std::string("1\n2\nS\nF\nN\nV\nX\n3\n5000"));
}

TEST(users_file_parsing) {
    auto users = parseUsers(
        "# comment\n"
        "NRM TEST1 KEY1 bm9ybWFs normal\n"
        "GAP TEST1 KEY2 bm9ybWFs sequence_gap  # trailing comment\n");
    EXPECT_EQ(users.size(), 2u);
    EXPECT_TRUE(users[1].scenario == Scenario::SequenceGap);
    EXPECT_EQ(users[0].login(), std::string("NRM/TEST1"));
    bool threw = false;
    try {
        parseUsers("NR TEST1 KEY1 bm9ybWFs normal\n");
    } catch (const std::exception&) {
        threw = true;
    }
    EXPECT_TRUE(threw);
    threw = false;
    try {
        parseUsers("NRM TEST1 KEY1 bm9ybWFs nonsense\n");
    } catch (const std::exception&) {
        threw = true;
    }
    EXPECT_TRUE(threw);
}
