// Per-login protocol state that survives TCP reconnects (a FIXP session is identified by its UUID,
// not by the TCP connection, so a client may re-Establish the same UUID on a new connection).
#pragma once

#include <cstdint>
#include <map>
#include <string>

#include "exec_reports.h"
#include "messages.h"

namespace ilink3 {

struct StoredMessage {
    Bytes bytes;
    int possRetransOffset = -1;  // offset within the root block, -1 if the message has none
};

struct LoginState {
    uint64_t uuid = 0;                   // current (last negotiated) UUID, 0 = never negotiated
    uint64_t lastRequestTimestamp = 0;   // last RequestTimestamp accepted in Negotiate/Establish
    uint32_t nextClientSeqNo = 1;        // next SeqNum expected from the client
    uint32_t nextServerSeqNo = 1;        // next SeqNum the server will assign
    bool everEstablished = false;        // current UUID has been established at least once
    uint64_t previousUuid = 0;
    uint32_t previousLastSeqNo = 0;
    std::map<uint32_t, StoredMessage> sent;          // by SeqNum, current UUID
    std::map<uint32_t, StoredMessage> previousSent;  // by SeqNum, previous UUID
    uint64_t activeConnection = 0;       // connection id currently established/negotiated, 0 = none

    std::map<uint64_t, Order> orders;
    uint64_t nextOrderId = 1'000'000'001ull;
    uint64_t nextExecId = 1;
    uint32_t nextTradeId = 1;

    void startNewUuid(uint64_t newUuid) {
        if (uuid != 0) {
            previousUuid = uuid;
            previousLastSeqNo = nextServerSeqNo - 1;
            previousSent = std::move(sent);
        }
        sent.clear();
        uuid = newUuid;
        nextClientSeqNo = 1;
        nextServerSeqNo = 1;
        everEstablished = false;
    }
};

class SessionStore {
public:
    LoginState& get(const std::string& login) { return states_[login]; }

private:
    std::map<std::string, LoginState> states_;
};

}  // namespace ilink3
