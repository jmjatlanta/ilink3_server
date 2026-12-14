#include "messages.h"

#include "schema.h"

namespace ilink3 {

namespace {
// Reads the length of the DATA field that immediately follows the root block (0 when absent).
uint16_t trailingDataLength(const MessageView& m) {
    size_t pos = kFrameOverhead + m.blockLength();
    if (pos + kVarDataLengthSize > m.size()) return 0;
    return readLE<uint16_t>(m.data() + pos);
}

// Returns the raw bytes (header + entries) of the repeating group starting at 'pos' and advances 'pos'.
std::string rawGroup(const MessageView& m, size_t& pos) {
    if (pos + kGroupSizeEncodingLength > m.size()) return {};
    uint16_t len = readLE<uint16_t>(m.data() + pos);
    uint8_t n = m.data()[pos + 2];
    size_t total = kGroupSizeEncodingLength + static_cast<size_t>(len) * n;
    if (pos + total > m.size()) return {};
    std::string out(reinterpret_cast<const char*>(m.data() + pos), total);
    pos += total;
    return out;
}
}  // namespace

std::string negotiateCanonical(uint64_t requestTimestamp, uint64_t uuid, const std::string& session,
                               const std::string& firm) {
    return std::to_string(requestTimestamp) + "\n" + std::to_string(uuid) + "\n" + session + "\n" + firm;
}

std::string establishCanonical(uint64_t requestTimestamp, uint64_t uuid, const std::string& session,
                               const std::string& firm, const std::string& tsName, const std::string& tsVersion,
                               const std::string& tsVendor, uint32_t nextSeqNo, uint16_t keepAliveInterval) {
    return negotiateCanonical(requestTimestamp, uuid, session, firm) + "\n" + tsName + "\n" + tsVersion + "\n" +
           tsVendor + "\n" + std::to_string(nextSeqNo) + "\n" + std::to_string(keepAliveInterval);
}

// ---------------------------------------------------------------- decoders

Negotiate Negotiate::decode(const MessageView& m) {
    Negotiate n;
    n.hmacSignature = std::string(m.raw(0, 32));
    n.rawAccessKeyId = m.raw(32, 20);
    n.accessKeyId = m.str(32, 20);
    n.uuid = m.get<uint64_t>(52);
    n.requestTimestamp = m.get<uint64_t>(60);
    n.rawSession = m.raw(68, 3);
    n.session = m.str(68, 3);
    n.rawFirm = m.raw(71, 5);
    n.firm = m.str(71, 5);
    n.credentialsLength = trailingDataLength(m);
    return n;
}

std::string Negotiate::canonicalRequest() const { return negotiateCanonical(requestTimestamp, uuid, session, firm); }

Establish Establish::decode(const MessageView& m) {
    Establish e;
    e.hmacSignature = std::string(m.raw(0, 32));
    e.rawAccessKeyId = m.raw(32, 20);
    e.accessKeyId = m.str(32, 20);
    e.rawTsName = m.raw(52, 30);
    e.tradingSystemName = m.str(52, 30);
    e.rawTsVersion = m.raw(82, 10);
    e.tradingSystemVersion = m.str(82, 10);
    e.rawTsVendor = m.raw(92, 10);
    e.tradingSystemVendor = m.str(92, 10);
    e.uuid = m.get<uint64_t>(102);
    e.requestTimestamp = m.get<uint64_t>(110);
    e.nextSeqNo = m.get<uint32_t>(118);
    e.rawSession = m.raw(122, 3);
    e.session = m.str(122, 3);
    e.rawFirm = m.raw(125, 5);
    e.firm = m.str(125, 5);
    e.keepAliveInterval = m.get<uint16_t>(130);
    e.credentialsLength = trailingDataLength(m);
    return e;
}

std::string Establish::canonicalRequest() const {
    return establishCanonical(requestTimestamp, uuid, session, firm, tradingSystemName, tradingSystemVersion,
                              tradingSystemVendor, nextSeqNo, keepAliveInterval);
}

SequenceMsg SequenceMsg::decode(const MessageView& m) {
    return {m.get<uint64_t>(0), m.get<uint32_t>(8), m.get<uint8_t>(12), m.get<uint8_t>(13)};
}

TerminateMsg TerminateMsg::decode(const MessageView& m) {
    return {m.str(0, 48), m.get<uint64_t>(48), m.get<uint64_t>(56), m.get<uint16_t>(64)};
}

RetransmitRequestMsg RetransmitRequestMsg::decode(const MessageView& m) {
    return {m.get<uint64_t>(0), m.get<uint64_t>(8), m.get<uint64_t>(16), m.get<uint32_t>(24), m.get<uint16_t>(28)};
}

NewOrderSingle NewOrderSingle::decode(const MessageView& m) {
    NewOrderSingle o;
    o.price = m.get<int64_t>(0);
    o.orderQty = m.get<uint32_t>(8);
    o.securityId = m.get<int32_t>(12);
    o.side = m.get<uint8_t>(16);
    o.seqNum = m.get<uint32_t>(17);
    o.rawSenderId = m.raw(21, 20);
    o.senderId = m.str(21, 20);
    o.rawClOrdId = m.raw(41, 20);
    o.clOrdId = m.str(41, 20);
    o.partyDetailsListReqId = m.get<uint64_t>(61);
    o.orderRequestId = m.get<uint64_t>(69);
    o.sendingTimeEpoch = m.get<uint64_t>(77);
    o.stopPx = m.get<int64_t>(85);
    o.rawLocation = m.raw(93, 5);
    o.location = m.str(93, 5);
    o.minQty = m.get<uint32_t>(98);
    o.displayQty = m.get<uint32_t>(102);
    o.expireDate = m.get<uint16_t>(106);
    o.ordType = static_cast<char>(m.get<uint8_t>(108));
    o.timeInForce = m.get<uint8_t>(109);
    o.manualOrderIndicator = m.get<uint8_t>(110);
    o.execInst = m.get<uint8_t>(111);
    o.executionMode = static_cast<char>(m.get<uint8_t>(112));
    o.liquidityFlag = m.get<uint8_t>(113);
    o.managedOrder = m.get<uint8_t>(114);
    o.shortSaleType = m.get<uint8_t>(115);
    return o;
}

OrderCancelReplaceRequest OrderCancelReplaceRequest::decode(const MessageView& m) {
    OrderCancelReplaceRequest o;
    o.price = m.get<int64_t>(0);
    o.orderQty = m.get<uint32_t>(8);
    o.securityId = m.get<int32_t>(12);
    o.side = m.get<uint8_t>(16);
    o.seqNum = m.get<uint32_t>(17);
    o.rawSenderId = m.raw(21, 20);
    o.senderId = m.str(21, 20);
    o.rawClOrdId = m.raw(41, 20);
    o.clOrdId = m.str(41, 20);
    o.partyDetailsListReqId = m.get<uint64_t>(61);
    o.orderId = m.get<uint64_t>(69);
    o.stopPx = m.get<int64_t>(77);
    o.orderRequestId = m.get<uint64_t>(85);
    o.sendingTimeEpoch = m.get<uint64_t>(93);
    o.rawLocation = m.raw(101, 5);
    o.location = m.str(101, 5);
    o.minQty = m.get<uint32_t>(106);
    o.displayQty = m.get<uint32_t>(110);
    o.expireDate = m.get<uint16_t>(114);
    o.ordType = static_cast<char>(m.get<uint8_t>(116));
    o.timeInForce = m.get<uint8_t>(117);
    o.manualOrderIndicator = m.get<uint8_t>(118);
    o.ofmOverride = m.get<uint8_t>(119);
    o.execInst = m.get<uint8_t>(120);
    return o;
}

OrderCancelRequest OrderCancelRequest::decode(const MessageView& m) {
    OrderCancelRequest o;
    o.orderId = m.get<uint64_t>(0);
    o.partyDetailsListReqId = m.get<uint64_t>(8);
    o.manualOrderIndicator = m.get<uint8_t>(16);
    o.seqNum = m.get<uint32_t>(17);
    o.rawSenderId = m.raw(21, 20);
    o.senderId = m.str(21, 20);
    o.rawClOrdId = m.raw(41, 20);
    o.clOrdId = m.str(41, 20);
    o.orderRequestId = m.get<uint64_t>(61);
    o.sendingTimeEpoch = m.get<uint64_t>(69);
    o.rawLocation = m.raw(77, 5);
    o.location = m.str(77, 5);
    o.securityId = m.get<int32_t>(82);
    o.side = m.get<uint8_t>(86);
    return o;
}

PartyDetailsDefinitionRequest PartyDetailsDefinitionRequest::decode(const MessageView& m) {
    PartyDetailsDefinitionRequest p;
    p.partyDetailsListReqId = m.get<uint64_t>(0);
    p.sendingTimeEpoch = m.get<uint64_t>(8);
    p.listUpdateAction = static_cast<char>(m.get<uint8_t>(16));
    p.seqNum = m.get<uint32_t>(17);
    p.memo = m.str(21, 75);
    p.avgPxGroupId = m.str(96, 20);
    p.selfMatchPreventionId = m.get<uint64_t>(116);
    p.cmtaGiveupCd = m.get<uint8_t>(124);
    p.custOrderCapacity = m.get<uint8_t>(125);
    p.clearingAccountType = m.get<uint8_t>(126);
    p.selfMatchPreventionInstruction = m.get<uint8_t>(127);
    p.avgPxIndicator = m.get<uint8_t>(128);
    p.clearingTradePriceType = m.get<uint8_t>(129);
    p.custOrderHandlingInst = m.get<uint8_t>(130);
    p.executor = m.get<uint64_t>(131);
    p.idmShortCode = m.get<uint64_t>(139);
    size_t pos = kFrameOverhead + m.blockLength();
    p.partyDetailsGroup = rawGroup(m, pos);
    p.trdRegGroup = rawGroup(m, pos);
    return p;
}

// ---------------------------------------------------------------- session encoders (server -> client)

Bytes encodeNegotiationResponse(uint64_t uuid, uint64_t requestTimestamp, uint32_t previousSeqNo,
                                uint64_t previousUuid) {
    MessageBuilder b(tid::NegotiationResponse, 32);
    b.put<uint64_t>(0, uuid)
        .put<uint64_t>(8, requestTimestamp)
        .put<uint16_t>(16, kUInt16Null)  // SecretKeySecureIDExpiration
        .put<uint8_t>(18, 1)             // FaultToleranceIndicator = Primary
        .put<uint8_t>(19, kUInt8Null)    // SplitMsg
        .put<uint32_t>(20, previousSeqNo)
        .put<uint64_t>(24, previousUuid);
    b.appendData({});  // Credentials, unused
    return b.finish();
}

Bytes encodeNegotiationReject(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp,
                              uint16_t errorCodes) {
    MessageBuilder b(tid::NegotiationReject, 68);
    b.putStr(0, 48, reason)
        .put<uint64_t>(48, uuid)
        .put<uint64_t>(56, requestTimestamp)
        .put<uint16_t>(64, errorCodes)
        .put<uint8_t>(66, 1)
        .put<uint8_t>(67, kUInt8Null);
    return b.finish();
}

Bytes encodeEstablishmentAck(uint64_t uuid, uint64_t requestTimestamp, uint32_t nextSeqNo, uint32_t previousSeqNo,
                             uint64_t previousUuid, uint16_t keepAliveInterval) {
    MessageBuilder b(tid::EstablishmentAck, 38);
    b.put<uint64_t>(0, uuid)
        .put<uint64_t>(8, requestTimestamp)
        .put<uint32_t>(16, nextSeqNo)
        .put<uint32_t>(20, previousSeqNo)
        .put<uint64_t>(24, previousUuid)
        .put<uint16_t>(32, keepAliveInterval)
        .put<uint16_t>(34, kUInt16Null)
        .put<uint8_t>(36, 1)
        .put<uint8_t>(37, kUInt8Null);
    return b.finish();
}

Bytes encodeEstablishmentReject(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp,
                                uint32_t nextSeqNo, uint16_t errorCodes) {
    MessageBuilder b(tid::EstablishmentReject, 72);
    b.putStr(0, 48, reason)
        .put<uint64_t>(48, uuid)
        .put<uint64_t>(56, requestTimestamp)
        .put<uint32_t>(64, nextSeqNo)
        .put<uint16_t>(68, errorCodes)
        .put<uint8_t>(70, 1)
        .put<uint8_t>(71, kUInt8Null);
    return b.finish();
}

Bytes encodeSequence(uint64_t uuid, uint32_t nextSeqNo, bool keepAliveLapsed) {
    MessageBuilder b(tid::Sequence, 14);
    b.put<uint64_t>(0, uuid).put<uint32_t>(8, nextSeqNo).put<uint8_t>(12, 1).put<uint8_t>(13, keepAliveLapsed ? 1 : 0);
    return b.finish();
}

Bytes encodeClientSequence(uint64_t uuid, uint32_t nextSeqNo, bool lapsed) {
    MessageBuilder b(tid::Sequence, 14);
    b.put<uint64_t>(0, uuid).put<uint32_t>(8, nextSeqNo).put<uint8_t>(12, kUInt8Null).put<uint8_t>(13, lapsed ? 1 : 0);
    return b.finish();
}

Bytes encodeTerminate(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp, uint16_t errorCodes) {
    MessageBuilder b(tid::Terminate, 67);
    b.putStr(0, 48, reason)
        .put<uint64_t>(48, uuid)
        .put<uint64_t>(56, requestTimestamp)
        .put<uint16_t>(64, errorCodes)
        .put<uint8_t>(66, kUInt8Null);
    return b.finish();
}

Bytes encodeRetransmission(uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp, uint32_t fromSeqNo,
                           uint16_t msgCount) {
    MessageBuilder b(tid::Retransmission, 31);
    b.put<uint64_t>(0, uuid)
        .put<uint64_t>(8, lastUuid)
        .put<uint64_t>(16, requestTimestamp)
        .put<uint32_t>(24, fromSeqNo)
        .put<uint16_t>(28, msgCount)
        .put<uint8_t>(30, kUInt8Null);
    return b.finish();
}

Bytes encodeRetransmitReject(const std::string& reason, uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp,
                             uint16_t errorCodes) {
    MessageBuilder b(tid::RetransmitReject, 75);
    b.putStr(0, 48, reason)
        .put<uint64_t>(48, uuid)
        .put<uint64_t>(56, lastUuid)
        .put<uint64_t>(64, requestTimestamp)
        .put<uint16_t>(72, errorCodes)
        .put<uint8_t>(74, kUInt8Null);
    return b.finish();
}

Bytes encodeNotApplied(uint64_t uuid, uint32_t fromSeqNo, uint32_t msgCount) {
    MessageBuilder b(tid::NotApplied, 17);
    b.put<uint64_t>(0, uuid).put<uint32_t>(8, fromSeqNo).put<uint32_t>(12, msgCount).put<uint8_t>(16, kUInt8Null);
    return b.finish();
}

// ---------------------------------------------------------------- client encoders

Bytes encodeNegotiate(const std::string& hmacSignature, const std::string& accessKeyId, uint64_t uuid,
                      uint64_t requestTimestamp, const std::string& session, const std::string& firm) {
    MessageBuilder b(tid::Negotiate, 76);
    b.putStr(0, 32, hmacSignature)
        .putStr(32, 20, accessKeyId)
        .put<uint64_t>(52, uuid)
        .put<uint64_t>(60, requestTimestamp)
        .putStr(68, 3, session)
        .putStr(71, 5, firm);
    b.appendData({});
    return b.finish();
}

Bytes encodeEstablish(const std::string& hmacSignature, const std::string& accessKeyId,
                      const std::string& tsName, const std::string& tsVersion, const std::string& tsVendor,
                      uint64_t uuid, uint64_t requestTimestamp, uint32_t nextSeqNo, const std::string& session,
                      const std::string& firm, uint16_t keepAliveInterval) {
    MessageBuilder b(tid::Establish, 132);
    b.putStr(0, 32, hmacSignature)
        .putStr(32, 20, accessKeyId)
        .putStr(52, 30, tsName)
        .putStr(82, 10, tsVersion)
        .putStr(92, 10, tsVendor)
        .put<uint64_t>(102, uuid)
        .put<uint64_t>(110, requestTimestamp)
        .put<uint32_t>(118, nextSeqNo)
        .putStr(122, 3, session)
        .putStr(125, 5, firm)
        .put<uint16_t>(130, keepAliveInterval);
    b.appendData({});
    return b.finish();
}

Bytes encodeRetransmitRequest(uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp, uint32_t fromSeqNo,
                              uint16_t msgCount) {
    MessageBuilder b(tid::RetransmitRequest, 30);
    b.put<uint64_t>(0, uuid)
        .put<uint64_t>(8, lastUuid)
        .put<uint64_t>(16, requestTimestamp)
        .put<uint32_t>(24, fromSeqNo)
        .put<uint16_t>(28, msgCount);
    return b.finish();
}

Bytes encodeNewOrderSingle(const NewOrderSingle& o) {
    MessageBuilder b(tid::NewOrderSingle, 116);
    b.put<int64_t>(0, o.price)
        .put<uint32_t>(8, o.orderQty)
        .put<int32_t>(12, o.securityId)
        .put<uint8_t>(16, o.side)
        .put<uint32_t>(17, o.seqNum)
        .putStr(21, 20, o.senderId)
        .putStr(41, 20, o.clOrdId)
        .put<uint64_t>(61, o.partyDetailsListReqId)
        .put<uint64_t>(69, o.orderRequestId)
        .put<uint64_t>(77, o.sendingTimeEpoch)
        .put<int64_t>(85, o.stopPx)
        .putStr(93, 5, o.location)
        .put<uint32_t>(98, o.minQty)
        .put<uint32_t>(102, o.displayQty)
        .put<uint16_t>(106, o.expireDate)
        .put<uint8_t>(108, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(109, o.timeInForce)
        .put<uint8_t>(110, o.manualOrderIndicator)
        .put<uint8_t>(111, o.execInst)
        .put<uint8_t>(112, static_cast<uint8_t>(o.executionMode))
        .put<uint8_t>(113, o.liquidityFlag)
        .put<uint8_t>(114, o.managedOrder)
        .put<uint8_t>(115, o.shortSaleType);
    return b.finish();
}

Bytes encodeOrderCancelRequest(const OrderCancelRequest& o) {
    MessageBuilder b(tid::OrderCancelRequest, 88);
    b.put<uint64_t>(0, o.orderId)
        .put<uint64_t>(8, o.partyDetailsListReqId)
        .put<uint8_t>(16, o.manualOrderIndicator)
        .put<uint32_t>(17, o.seqNum)
        .putStr(21, 20, o.senderId)
        .putStr(41, 20, o.clOrdId)
        .put<uint64_t>(61, o.orderRequestId)
        .put<uint64_t>(69, o.sendingTimeEpoch)
        .putStr(77, 5, o.location)
        .put<int32_t>(82, o.securityId)
        .put<uint8_t>(86, o.side)
        .put<uint8_t>(87, kUInt8Null);
    return b.finish();
}

Bytes encodeOrderCancelReplaceRequest(const OrderCancelReplaceRequest& o) {
    MessageBuilder b(tid::OrderCancelReplaceRequest, 125);
    b.put<int64_t>(0, o.price)
        .put<uint32_t>(8, o.orderQty)
        .put<int32_t>(12, o.securityId)
        .put<uint8_t>(16, o.side)
        .put<uint32_t>(17, o.seqNum)
        .putStr(21, 20, o.senderId)
        .putStr(41, 20, o.clOrdId)
        .put<uint64_t>(61, o.partyDetailsListReqId)
        .put<uint64_t>(69, o.orderId)
        .put<int64_t>(77, o.stopPx)
        .put<uint64_t>(85, o.orderRequestId)
        .put<uint64_t>(93, o.sendingTimeEpoch)
        .putStr(101, 5, o.location)
        .put<uint32_t>(106, o.minQty)
        .put<uint32_t>(110, o.displayQty)
        .put<uint16_t>(114, o.expireDate)
        .put<uint8_t>(116, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(117, o.timeInForce)
        .put<uint8_t>(118, o.manualOrderIndicator)
        .put<uint8_t>(119, o.ofmOverride)
        .put<uint8_t>(120, o.execInst)
        .put<uint8_t>(121, 0)
        .put<uint8_t>(122, kUInt8Null)
        .put<uint8_t>(123, kUInt8Null)
        .put<uint8_t>(124, kUInt8Null);
    return b.finish();
}

}  // namespace ilink3
