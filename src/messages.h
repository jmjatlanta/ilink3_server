// Typed encoders/decoders for the iLink 3 messages the server handles.
// Field offsets come from ilinkbinary.xml (schema id 8, version 5).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "sbe.h"

namespace ilink3 {

using Bytes = std::vector<uint8_t>;

// ---------------------------------------------------------------- session layer, client -> server

struct Negotiate {
    std::string hmacSignature;  // raw 32 bytes
    std::string accessKeyId;
    uint64_t uuid = 0;
    uint64_t requestTimestamp = 0;
    std::string session;
    std::string firm;
    uint16_t credentialsLength = 0;
    // Raw fields, for printable-character checks.
    std::string_view rawAccessKeyId, rawSession, rawFirm;

    static Negotiate decode(const MessageView& m);
    std::string canonicalRequest() const;
};

struct Establish {
    std::string hmacSignature;
    std::string accessKeyId;
    std::string tradingSystemName;
    std::string tradingSystemVersion;
    std::string tradingSystemVendor;
    uint64_t uuid = 0;
    uint64_t requestTimestamp = 0;
    uint32_t nextSeqNo = 0;
    std::string session;
    std::string firm;
    uint16_t keepAliveInterval = 0;
    uint16_t credentialsLength = 0;
    std::string_view rawAccessKeyId, rawSession, rawFirm, rawTsName, rawTsVersion, rawTsVendor;

    static Establish decode(const MessageView& m);
    std::string canonicalRequest() const;
};

struct SequenceMsg {
    uint64_t uuid = 0;
    uint32_t nextSeqNo = 0;
    uint8_t faultToleranceIndicator = kUInt8Null;
    uint8_t keepAliveIntervalLapsed = 0;

    static SequenceMsg decode(const MessageView& m);
};

struct TerminateMsg {
    std::string reason;
    uint64_t uuid = 0;
    uint64_t requestTimestamp = 0;
    uint16_t errorCodes = 0;

    static TerminateMsg decode(const MessageView& m);
};

struct RetransmitRequestMsg {
    uint64_t uuid = 0;
    uint64_t lastUuid = kUInt64Null;
    uint64_t requestTimestamp = 0;
    uint32_t fromSeqNo = 0;
    uint16_t msgCount = 0;

    static RetransmitRequestMsg decode(const MessageView& m);
};

// ---------------------------------------------------------------- application layer, client -> server

struct NewOrderSingle {
    int64_t price = kPriceNull;
    uint32_t orderQty = 0;
    int32_t securityId = 0;
    uint8_t side = 0;
    uint32_t seqNum = 0;
    std::string senderId;
    std::string clOrdId;
    uint64_t partyDetailsListReqId = 0;
    uint64_t orderRequestId = 0;
    uint64_t sendingTimeEpoch = 0;
    int64_t stopPx = kPriceNull;
    std::string location;
    uint32_t minQty = kUInt32Null;
    uint32_t displayQty = kUInt32Null;
    uint16_t expireDate = kUInt16Null;
    char ordType = 0;
    uint8_t timeInForce = 0;
    uint8_t manualOrderIndicator = 0;
    uint8_t execInst = 0;
    char executionMode = 0;
    uint8_t liquidityFlag = kUInt8Null;
    uint8_t managedOrder = kUInt8Null;
    uint8_t shortSaleType = kUInt8Null;
    std::string_view rawSenderId, rawClOrdId, rawLocation;

    static NewOrderSingle decode(const MessageView& m);
};

struct OrderCancelReplaceRequest {
    int64_t price = kPriceNull;
    uint32_t orderQty = 0;
    int32_t securityId = 0;
    uint8_t side = 0;
    uint32_t seqNum = 0;
    std::string senderId;
    std::string clOrdId;
    uint64_t partyDetailsListReqId = 0;
    uint64_t orderId = 0;
    int64_t stopPx = kPriceNull;
    uint64_t orderRequestId = 0;
    uint64_t sendingTimeEpoch = 0;
    std::string location;
    uint32_t minQty = kUInt32Null;
    uint32_t displayQty = kUInt32Null;
    uint16_t expireDate = kUInt16Null;
    char ordType = 0;
    uint8_t timeInForce = 0;
    uint8_t manualOrderIndicator = 0;
    uint8_t ofmOverride = 0;
    uint8_t execInst = 0;
    std::string_view rawSenderId, rawClOrdId, rawLocation;

    static OrderCancelReplaceRequest decode(const MessageView& m);
};

struct OrderCancelRequest {
    uint64_t orderId = 0;
    uint64_t partyDetailsListReqId = 0;
    uint8_t manualOrderIndicator = 0;
    uint32_t seqNum = 0;
    std::string senderId;
    std::string clOrdId;
    uint64_t orderRequestId = 0;
    uint64_t sendingTimeEpoch = 0;
    std::string location;
    int32_t securityId = 0;
    uint8_t side = 0;
    std::string_view rawSenderId, rawClOrdId, rawLocation;

    static OrderCancelRequest decode(const MessageView& m);
};

struct PartyDetailsDefinitionRequest {
    uint64_t partyDetailsListReqId = 0;
    uint64_t sendingTimeEpoch = 0;
    char listUpdateAction = 0;
    uint32_t seqNum = 0;
    // Raw root-block bytes and groups, echoed back in the ack.
    std::string memo, avgPxGroupId;
    uint64_t selfMatchPreventionId = kUInt64Null;
    uint8_t cmtaGiveupCd = 0, custOrderCapacity = kUInt8Null, clearingAccountType = kUInt8Null,
            selfMatchPreventionInstruction = 0, avgPxIndicator = kUInt8Null, clearingTradePriceType = kUInt8Null,
            custOrderHandlingInst = 0;
    uint64_t executor = kUInt64Null, idmShortCode = kUInt64Null;
    std::string partyDetailsGroup;  // NoPartyDetails group (header + entries), raw
    std::string trdRegGroup;        // NoTrdRegPublications group (header + entries), raw

    static PartyDetailsDefinitionRequest decode(const MessageView& m);
};

// ---------------------------------------------------------------- server -> client encoders

Bytes encodeNegotiationResponse(uint64_t uuid, uint64_t requestTimestamp, uint32_t previousSeqNo,
                                uint64_t previousUuid);
Bytes encodeNegotiationReject(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp,
                              uint16_t errorCodes);
Bytes encodeEstablishmentAck(uint64_t uuid, uint64_t requestTimestamp, uint32_t nextSeqNo, uint32_t previousSeqNo,
                             uint64_t previousUuid, uint16_t keepAliveInterval);
Bytes encodeEstablishmentReject(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp,
                                uint32_t nextSeqNo, uint16_t errorCodes);
Bytes encodeSequence(uint64_t uuid, uint32_t nextSeqNo, bool keepAliveLapsed);
Bytes encodeTerminate(const std::string& reason, uint64_t uuid, uint64_t requestTimestamp, uint16_t errorCodes);
Bytes encodeRetransmission(uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp, uint32_t fromSeqNo,
                           uint16_t msgCount);
Bytes encodeRetransmitReject(const std::string& reason, uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp,
                             uint16_t errorCodes);
Bytes encodeNotApplied(uint64_t uuid, uint32_t fromSeqNo, uint32_t msgCount);

// Client side encoders (used by the bundled test client and the integration tests).
Bytes encodeNegotiate(const std::string& hmacSignature, const std::string& accessKeyId, uint64_t uuid,
                      uint64_t requestTimestamp, const std::string& session, const std::string& firm);
Bytes encodeEstablish(const std::string& hmacSignature, const std::string& accessKeyId,
                      const std::string& tsName, const std::string& tsVersion, const std::string& tsVendor,
                      uint64_t uuid, uint64_t requestTimestamp, uint32_t nextSeqNo, const std::string& session,
                      const std::string& firm, uint16_t keepAliveInterval);
Bytes encodeClientSequence(uint64_t uuid, uint32_t nextSeqNo, bool lapsed);
Bytes encodeRetransmitRequest(uint64_t uuid, uint64_t lastUuid, uint64_t requestTimestamp, uint32_t fromSeqNo,
                              uint16_t msgCount);
Bytes encodeNewOrderSingle(const NewOrderSingle& o);
Bytes encodeOrderCancelRequest(const OrderCancelRequest& o);
Bytes encodeOrderCancelReplaceRequest(const OrderCancelReplaceRequest& o);

// Canonical request strings used for the HMAC signature (CME-1-SHA-256).
std::string negotiateCanonical(uint64_t requestTimestamp, uint64_t uuid, const std::string& session,
                               const std::string& firm);
std::string establishCanonical(uint64_t requestTimestamp, uint64_t uuid, const std::string& session,
                               const std::string& firm, const std::string& tsName, const std::string& tsVersion,
                               const std::string& tsVendor, uint32_t nextSeqNo, uint16_t keepAliveInterval);

}  // namespace ilink3
