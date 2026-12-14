#include "exec_reports.h"

#include "schema.h"

namespace ilink3 {

namespace {
// LocalMktDate: days since the Unix epoch.
uint16_t tradeDate(uint64_t nowNanos) { return static_cast<uint16_t>(nowNanos / 86'400'000'000'000ull); }
}  // namespace

Order Order::fromNewOrder(const NewOrderSingle& o, uint64_t orderId) {
    Order r;
    r.orderId = orderId;
    r.clOrdId = o.clOrdId;
    r.senderId = o.senderId;
    r.location = o.location;
    r.partyDetailsListReqId = o.partyDetailsListReqId;
    r.orderRequestId = o.orderRequestId;
    r.price = o.price == kPriceNull ? 0 : o.price;
    r.stopPx = o.stopPx;
    r.securityId = o.securityId;
    r.orderQty = o.orderQty;
    r.minQty = o.minQty;
    r.displayQty = o.displayQty;
    r.expireDate = o.expireDate;
    r.ordType = o.ordType;
    r.side = o.side;
    r.timeInForce = o.timeInForce;
    r.manualOrderIndicator = o.manualOrderIndicator;
    r.execInst = o.execInst;
    return r;
}

Bytes encodeExecutionReportNew(const AppHeader& h, const Order& o, const std::string& execId) {
    MessageBuilder b(tid::ExecutionReportNew, 209);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 40, execId)
        .putStr(52, 20, o.senderId)
        .putStr(72, 20, o.clOrdId)
        .put<uint64_t>(92, o.partyDetailsListReqId)
        .put<uint64_t>(100, o.orderId)
        .put<int64_t>(108, o.price)
        .put<int64_t>(116, o.stopPx)
        .put<uint64_t>(124, h.nowNanos)
        .put<uint64_t>(132, h.nowNanos)
        .put<uint64_t>(140, o.orderRequestId)
        .put<uint64_t>(148, kUInt64Null)
        .put<uint64_t>(156, kUInt64Null)
        .putStr(164, 5, o.location)
        .put<int32_t>(169, o.securityId)
        .put<uint32_t>(173, o.orderQty)
        .put<uint32_t>(177, o.minQty)
        .put<uint32_t>(181, o.displayQty)
        .put<uint16_t>(185, o.expireDate)
        .put<uint16_t>(187, kUInt16Null)
        .put<uint8_t>(189, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(190, o.side)
        .put<uint8_t>(191, o.timeInForce)
        .put<uint8_t>(192, o.manualOrderIndicator)
        .put<uint8_t>(193, 0)
        .put<uint8_t>(194, kUInt8Null)
        .put<uint8_t>(195, kUInt8Null)
        .put<uint8_t>(196, o.execInst)
        .put<uint8_t>(197, 0)
        .put<uint8_t>(198, kUInt8Null)
        .put<uint8_t>(199, kUInt8Null)
        .put<uint8_t>(200, kUInt8Null)
        .put<uint64_t>(201, kUInt64Null);
    return b.finish();
}

Bytes encodeExecutionReportReject(const AppHeader& h, const NewOrderSingle& o, const std::string& execId,
                                  uint16_t ordRejReason, const std::string& text) {
    MessageBuilder b(tid::ExecutionReportReject, 467);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 256, text)
        .putStr(268, 40, execId)
        .putStr(308, 20, o.senderId)
        .putStr(328, 20, o.clOrdId)
        .put<uint64_t>(348, o.partyDetailsListReqId)
        .put<uint64_t>(356, 0)
        .put<int64_t>(364, o.price)
        .put<int64_t>(372, o.stopPx)
        .put<uint64_t>(380, h.nowNanos)
        .put<uint64_t>(388, h.nowNanos)
        .put<uint64_t>(396, o.orderRequestId)
        .put<uint64_t>(404, kUInt64Null)
        .put<uint64_t>(412, kUInt64Null)
        .putStr(420, 5, o.location)
        .put<int32_t>(425, o.securityId)
        .put<uint32_t>(429, o.orderQty)
        .put<uint32_t>(433, o.minQty)
        .put<uint32_t>(437, o.displayQty)
        .put<uint16_t>(441, ordRejReason)
        .put<uint16_t>(443, o.expireDate)
        .put<uint16_t>(445, kUInt16Null)
        .put<uint8_t>(447, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(448, o.side)
        .put<uint8_t>(449, o.timeInForce)
        .put<uint8_t>(450, o.manualOrderIndicator)
        .put<uint8_t>(451, 0)
        .put<uint8_t>(452, kUInt8Null)
        .put<uint8_t>(453, kUInt8Null)
        .put<uint8_t>(454, o.execInst)
        .put<uint8_t>(455, 0)
        .put<uint8_t>(456, kUInt8Null)
        .put<uint8_t>(457, kUInt8Null)
        .put<uint8_t>(458, kUInt8Null)
        .put<uint64_t>(459, kUInt64Null);
    return b.finish();
}

Bytes encodeExecutionReportModify(const AppHeader& h, const Order& o, const std::string& execId) {
    MessageBuilder b(tid::ExecutionReportModify, 217);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 40, execId)
        .putStr(52, 20, o.senderId)
        .putStr(72, 20, o.clOrdId)
        .put<uint64_t>(92, o.partyDetailsListReqId)
        .put<uint64_t>(100, o.orderId)
        .put<int64_t>(108, o.price)
        .put<int64_t>(116, o.stopPx)
        .put<uint64_t>(124, h.nowNanos)
        .put<uint64_t>(132, h.nowNanos)
        .put<uint64_t>(140, o.orderRequestId)
        .put<uint64_t>(148, kUInt64Null)
        .put<uint64_t>(156, kUInt64Null)
        .putStr(164, 5, o.location)
        .put<int32_t>(169, o.securityId)
        .put<uint32_t>(173, o.orderQty)
        .put<uint32_t>(177, o.cumQty)
        .put<uint32_t>(181, o.orderQty - o.cumQty)
        .put<uint32_t>(185, o.minQty)
        .put<uint32_t>(189, o.displayQty)
        .put<uint16_t>(193, o.expireDate)
        .put<uint16_t>(195, kUInt16Null)
        .put<uint8_t>(197, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(198, o.side)
        .put<uint8_t>(199, o.timeInForce)
        .put<uint8_t>(200, o.manualOrderIndicator)
        .put<uint8_t>(201, 0)
        .put<uint8_t>(202, kUInt8Null)
        .put<uint8_t>(203, kUInt8Null)
        .put<uint8_t>(204, o.execInst)
        .put<uint8_t>(205, 0)
        .put<uint8_t>(206, kUInt8Null)
        .put<uint8_t>(207, kUInt8Null)
        .put<uint8_t>(208, kUInt8Null)
        .put<uint64_t>(209, kUInt64Null);
    return b.finish();
}

Bytes encodeExecutionReportCancel(const AppHeader& h, const Order& o, const std::string& execId) {
    MessageBuilder b(tid::ExecutionReportCancel, 214);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 40, execId)
        .putStr(52, 20, o.senderId)
        .putStr(72, 20, o.clOrdId)
        .put<uint64_t>(92, o.partyDetailsListReqId)
        .put<uint64_t>(100, o.orderId)
        .put<int64_t>(108, o.price)
        .put<int64_t>(116, o.stopPx)
        .put<uint64_t>(124, h.nowNanos)
        .put<uint64_t>(132, h.nowNanos)
        .put<uint64_t>(140, o.orderRequestId)
        .put<uint64_t>(148, kUInt64Null)
        .put<uint64_t>(156, kUInt64Null)
        .putStr(164, 5, o.location)
        .put<int32_t>(169, o.securityId)
        .put<uint32_t>(173, o.orderQty)
        .put<uint32_t>(177, o.cumQty)
        .put<uint32_t>(181, o.minQty)
        .put<uint32_t>(185, o.displayQty)
        .put<uint16_t>(189, o.expireDate)
        .put<uint16_t>(191, kUInt16Null)
        .put<uint8_t>(193, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(194, o.side)
        .put<uint8_t>(195, o.timeInForce)
        .put<uint8_t>(196, o.manualOrderIndicator)
        .put<uint8_t>(197, 0)
        .put<uint8_t>(198, kUInt8Null)
        .put<uint8_t>(199, kUInt8Null)
        .put<uint8_t>(200, kUInt8Null)
        .put<uint8_t>(201, o.execInst)
        .put<uint8_t>(202, 0)
        .put<uint8_t>(203, kUInt8Null)
        .put<uint8_t>(204, kUInt8Null)
        .put<uint8_t>(205, kUInt8Null)
        .put<uint64_t>(206, kUInt64Null);
    return b.finish();
}

Bytes encodeExecutionReportTradeOutright(const AppHeader& h, const Order& o, const std::string& execId,
                                         int64_t lastPx, uint32_t lastQty, uint32_t tradeId) {
    MessageBuilder b(tid::ExecutionReportTradeOutright, 235);
    const uint32_t leaves = o.orderQty - o.cumQty;
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 40, execId)
        .putStr(52, 20, o.senderId)
        .putStr(72, 20, o.clOrdId)
        .put<uint64_t>(92, o.partyDetailsListReqId)
        .put<int64_t>(100, lastPx)
        .put<uint64_t>(108, o.orderId)
        .put<int64_t>(116, o.price)
        .put<int64_t>(124, o.stopPx)
        .put<uint64_t>(132, h.nowNanos)
        .put<uint64_t>(140, h.nowNanos)
        .put<uint64_t>(148, o.orderRequestId)
        .put<uint64_t>(156, tradeId)  // SecExecID
        .put<uint64_t>(164, kUInt64Null)
        .put<uint64_t>(172, kUInt64Null)
        .putStr(180, 5, o.location)
        .put<int32_t>(185, o.securityId)
        .put<uint32_t>(189, o.orderQty)
        .put<uint32_t>(193, lastQty)
        .put<uint32_t>(197, o.cumQty)
        .put<uint32_t>(201, tradeId)  // MDTradeEntryID
        .put<uint32_t>(205, tradeId)  // SideTradeID
        .put<uint32_t>(209, kUInt32Null)
        .put<uint32_t>(213, leaves)
        .put<uint16_t>(217, tradeDate(h.nowNanos))
        .put<uint16_t>(219, o.expireDate)
        .put<uint8_t>(221, leaves == 0 ? 2 : 1)  // OrdStatus Filled / PartiallyFilled
        .put<uint8_t>(222, static_cast<uint8_t>(o.ordType))
        .put<uint8_t>(223, o.side)
        .put<uint8_t>(224, o.timeInForce)
        .put<uint8_t>(225, o.manualOrderIndicator)
        .put<uint8_t>(226, 0)
        .put<uint8_t>(227, 1)  // AggressorIndicator
        .put<uint8_t>(228, kUInt8Null)
        .put<uint8_t>(229, o.execInst)
        .put<uint8_t>(230, 0)
        .put<uint8_t>(231, kUInt8Null)
        .put<uint8_t>(232, kUInt8Null)
        .put<uint8_t>(233, kUInt8Null)
        .put<uint8_t>(234, 0);  // Ownership
    size_t fill = b.appendGroup(15, 1);
    b.putAt<int64_t>(fill, lastPx);
    b.putAt<uint32_t>(fill + 8, lastQty);
    b.putStrAt(fill + 12, 2, "1");
    b.putAt<uint8_t>(fill + 14, 0);
    b.appendGroup(23, 0);  // NoOrderEvents
    return b.finish();
}

Bytes encodeCancelReject(uint16_t templateId, const AppHeader& h, const std::string& clOrdId,
                         const std::string& senderId, const std::string& location, uint64_t partyId,
                         uint64_t orderId, uint64_t orderRequestId, uint8_t manualOrderIndicator,
                         const std::string& execId, uint16_t cxlRejReason, const std::string& text) {
    MessageBuilder b(templateId, 409);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 256, text)
        .putStr(268, 40, execId)
        .putStr(308, 20, senderId)
        .putStr(328, 20, clOrdId)
        .put<uint64_t>(348, partyId)
        .put<uint64_t>(356, orderId)
        .put<uint64_t>(364, h.nowNanos)
        .put<uint64_t>(372, h.nowNanos)
        .put<uint64_t>(380, orderRequestId)
        .putStr(388, 5, location)
        .put<uint16_t>(393, cxlRejReason)
        .put<uint16_t>(395, kUInt16Null)
        .put<uint8_t>(397, manualOrderIndicator)
        .put<uint8_t>(398, 0)
        .put<uint8_t>(399, kUInt8Null)
        .put<uint8_t>(400, kUInt8Null)
        .put<uint64_t>(401, kUInt64Null);
    return b.finish();
}

Bytes encodeBusinessReject(const AppHeader& h, uint32_t refSeqNum, const std::string& refMsgType,
                           uint16_t businessRejectReason, const std::string& text, const std::string& senderId,
                           const std::string& location, uint64_t partyId, uint64_t businessRejectRefId,
                           uint16_t refTagId) {
    MessageBuilder b(tid::BusinessReject, 330);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 256, text)
        .putStr(268, 20, senderId)
        .put<uint64_t>(288, partyId)
        .put<uint64_t>(296, h.nowNanos)
        .put<uint64_t>(304, businessRejectRefId)
        .putStr(312, 5, location)
        .put<uint32_t>(317, refSeqNum)
        .put<uint16_t>(321, refTagId)
        .put<uint16_t>(323, businessRejectReason)
        .putStr(325, 2, refMsgType)
        .put<uint8_t>(327, 0)
        .put<uint8_t>(328, kUInt8Null)
        .put<uint8_t>(329, kUInt8Null);
    return b.finish();
}

Bytes encodePartyDetailsDefinitionRequestAck(const AppHeader& h, const PartyDetailsDefinitionRequest& r) {
    MessageBuilder b(tid::PartyDetailsDefinitionRequestAck, 159);
    b.put<uint32_t>(0, h.seqNum)
        .put<uint64_t>(4, h.uuid)
        .putStr(12, 75, r.memo)
        .putStr(87, 20, r.avgPxGroupId)
        .put<uint64_t>(107, r.partyDetailsListReqId)
        .put<uint64_t>(115, h.nowNanos)
        .put<uint64_t>(123, r.selfMatchPreventionId)
        .put<uint8_t>(131, 0)  // PartyDetailRequestStatus: accepted
        .put<uint8_t>(132, r.custOrderCapacity)
        .put<uint8_t>(133, r.clearingAccountType)
        .put<uint8_t>(134, r.selfMatchPreventionInstruction)
        .put<uint8_t>(135, r.avgPxIndicator)
        .put<uint8_t>(136, r.clearingTradePriceType)
        .put<uint8_t>(137, r.cmtaGiveupCd)
        .put<uint8_t>(138, r.custOrderHandlingInst)
        .put<uint8_t>(139, static_cast<uint8_t>(r.listUpdateAction))
        .put<uint8_t>(140, 0)  // PartyDetailDefinitionStatus: accepted
        .put<uint64_t>(141, r.executor)
        .put<uint64_t>(149, r.idmShortCode)
        .put<uint8_t>(157, 0)
        .put<uint8_t>(158, kUInt8Null);
    Bytes out = b.finish();
    auto appendRawGroup = [&](const std::string& raw, uint16_t entryLen) {
        if (raw.empty()) {
            uint8_t hdr[3];
            writeLE<uint16_t>(hdr, entryLen);
            hdr[2] = 0;
            out.insert(out.end(), hdr, hdr + 3);
        } else {
            out.insert(out.end(), raw.begin(), raw.end());
        }
    };
    appendRawGroup(r.partyDetailsGroup, 22);
    appendRawGroup(r.trdRegGroup, 2);
    writeLE<uint16_t>(out.data(), static_cast<uint16_t>(out.size()));
    return out;
}

std::string fixMsgType(uint16_t templateId) {
    switch (templateId) {
        case 514: return "D";
        case 515: return "G";
        case 516: return "F";
        case 517: return "i";
        case 518: return "CX";
        case 528: return "Z";
        case 529: return "CA";
        case 530: return "AF";
        case 533: return "H";
        case 537: return "CF";
        case 539: return "BN";
        case 543: return "R";
        case 544: return "s";
        case 560: return "c";
        default: return "";
    }
}

}  // namespace ilink3
