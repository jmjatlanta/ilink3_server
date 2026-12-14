// Static description of every iLink 3 message, generated from the CME SBE schema.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "sbe.h"

namespace ilink3 {

enum class Direction { ClientToServer, ServerToClient, Both };

struct MessageInfo {
    uint16_t templateId;
    const char* name;
    uint16_t blockLength;
    Direction direction;
    int seqNumOffset;            // -1 when the message has no SeqNum field
    int sendingTimeOffset;       // -1 when the message has no SendingTimeEpoch field
    int possRetransOffset;       // -1 when the message has no PossRetransFlag field
    const char* varParts;        // 'G' = repeating group, 'D' = var data, in wire order
};

const MessageInfo* findMessageInfo(uint16_t templateId);
std::string templateName(uint16_t templateId);

// Validates that a message's actual length matches the length implied by its block length,
// repeating group headers and var data headers. Returns an error description, or nothing when valid.
std::optional<std::string> validateLayout(const MessageView& msg, const MessageInfo& info);

// Template ids used throughout the server.
namespace tid {
constexpr uint16_t Negotiate = 500;
constexpr uint16_t NegotiationResponse = 501;
constexpr uint16_t NegotiationReject = 502;
constexpr uint16_t Establish = 503;
constexpr uint16_t EstablishmentAck = 504;
constexpr uint16_t EstablishmentReject = 505;
constexpr uint16_t Sequence = 506;
constexpr uint16_t Terminate = 507;
constexpr uint16_t RetransmitRequest = 508;
constexpr uint16_t Retransmission = 509;
constexpr uint16_t RetransmitReject = 510;
constexpr uint16_t NotApplied = 513;
constexpr uint16_t NewOrderSingle = 514;
constexpr uint16_t OrderCancelReplaceRequest = 515;
constexpr uint16_t OrderCancelRequest = 516;
constexpr uint16_t PartyDetailsDefinitionRequest = 518;
constexpr uint16_t PartyDetailsDefinitionRequestAck = 519;
constexpr uint16_t BusinessReject = 521;
constexpr uint16_t ExecutionReportNew = 522;
constexpr uint16_t ExecutionReportReject = 523;
constexpr uint16_t ExecutionReportTradeOutright = 525;
constexpr uint16_t ExecutionReportModify = 531;
constexpr uint16_t ExecutionReportCancel = 534;
constexpr uint16_t OrderCancelReject = 535;
constexpr uint16_t OrderCancelReplaceReject = 536;
}  // namespace tid

}  // namespace ilink3
