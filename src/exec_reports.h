// Encoders for the exchange-originated application messages the test server emits.
#pragma once

#include <cstdint>
#include <string>

#include "messages.h"

namespace ilink3 {

struct Order {
    uint64_t orderId = 0;
    std::string clOrdId;
    std::string senderId;
    std::string location;
    uint64_t partyDetailsListReqId = 0;
    uint64_t orderRequestId = 0;
    int64_t price = 0;
    int64_t stopPx = kPriceNull;
    int32_t securityId = 0;
    uint32_t orderQty = 0;
    uint32_t cumQty = 0;
    uint32_t minQty = kUInt32Null;
    uint32_t displayQty = kUInt32Null;
    uint16_t expireDate = kUInt16Null;
    char ordType = '2';
    uint8_t side = 1;
    uint8_t timeInForce = 0;
    uint8_t manualOrderIndicator = 0;
    uint8_t execInst = 0;
    bool live = true;

    static Order fromNewOrder(const NewOrderSingle& o, uint64_t orderId);
};

// Common header values for every exchange-originated application message.
struct AppHeader {
    uint32_t seqNum;
    uint64_t uuid;
    uint64_t nowNanos;  // TransactTime / SendingTimeEpoch
};

Bytes encodeExecutionReportNew(const AppHeader& h, const Order& o, const std::string& execId);
Bytes encodeExecutionReportReject(const AppHeader& h, const NewOrderSingle& o, const std::string& execId,
                                  uint16_t ordRejReason, const std::string& text);
Bytes encodeExecutionReportModify(const AppHeader& h, const Order& o, const std::string& execId);
Bytes encodeExecutionReportCancel(const AppHeader& h, const Order& o, const std::string& execId);
Bytes encodeExecutionReportTradeOutright(const AppHeader& h, const Order& o, const std::string& execId,
                                         int64_t lastPx, uint32_t lastQty, uint32_t tradeId);
// Used for both OrderCancelReject (535) and OrderCancelReplaceReject (536).
Bytes encodeCancelReject(uint16_t templateId, const AppHeader& h, const std::string& clOrdId,
                         const std::string& senderId, const std::string& location, uint64_t partyId,
                         uint64_t orderId, uint64_t orderRequestId, uint8_t manualOrderIndicator,
                         const std::string& execId, uint16_t cxlRejReason, const std::string& text);
Bytes encodeBusinessReject(const AppHeader& h, uint32_t refSeqNum, const std::string& refMsgType,
                           uint16_t businessRejectReason, const std::string& text, const std::string& senderId,
                           const std::string& location, uint64_t partyId, uint64_t businessRejectRefId,
                           uint16_t refTagId = kUInt16Null);
Bytes encodePartyDetailsDefinitionRequestAck(const AppHeader& h, const PartyDetailsDefinitionRequest& req);

// FIX MsgType values for the client-originated templates (used in BusinessReject.RefMsgType).
std::string fixMsgType(uint16_t templateId);

}  // namespace ilink3
