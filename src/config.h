// Server configuration: listening options, protocol limits and the test users.
//
// Each test user is one iLink 3 login (Session + Firm + AccessKeyID + secret key). The scenario
// attached to the user decides how the server behaves once that user connects, which is how a
// client chooses which compliance test to run.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ilink3 {

enum class Scenario {
    Normal,             // Accept and acknowledge everything.
    RejectNegotiate,    // Every Negotiate is answered with NegotiationReject.
    RejectEstablish,    // Negotiate succeeds, every Establish is answered with EstablishmentReject.
    OrderReject,        // Every NewOrderSingle is answered with ExecutionReportReject.
    BusinessReject,     // Every application message is answered with BusinessReject.
    Fill,               // Every NewOrderSingle is acknowledged and then completely filled.
    SequenceGap,        // The ack for the first order is withheld, creating a gap; expects RetransmitRequest.
    RetransmitReject,   // As SequenceGap, but every RetransmitRequest is rejected.
    NotApplied,         // The second application message is reported as NotApplied; expects recovery.
    SilentServer,       // After EstablishmentAck nothing is sent; expects lapsed Sequence then Terminate.
    ServerTerminate,    // Shortly after establishment the server sends Terminate; expects Terminate back.
};

const char* scenarioName(Scenario s);
std::optional<Scenario> parseScenario(const std::string& name);
std::vector<std::string> allScenarioNames();

struct User {
    std::string session;      // 3 chars
    std::string firm;         // up to 5 chars
    std::string accessKeyId;  // up to 20 chars
    std::string secretKey;    // base64url encoded, as issued by CME
    Scenario scenario = Scenario::Normal;

    std::string login() const { return session + "/" + firm; }
};

struct ServerConfig {
    std::string bindAddress = "0.0.0.0";
    uint16_t port = 10000;
    std::string complianceLogPath = "ilink3_compliance.log";
    bool verbose = false;
    bool quiet = false;  // suppress informational logging (violations are still recorded)

    // KeepAliveInterval accepted in Establish, in milliseconds.
    uint32_t minKeepAliveMs = 5000;
    uint32_t maxKeepAliveMs = 60000;
    // Fraction of the keep alive interval tolerated before a missed heartbeat is reported.
    double keepAliveGrace = 0.10;
    // Maximum difference between client supplied timestamps and server clock (0 disables the check).
    uint64_t maxClockSkewMs = 60000;
    // Maximum MsgCount accepted in a RetransmitRequest.
    uint32_t maxRetransmitCount = 2500;
    // Delay between EstablishmentAck and the server initiated Terminate in the ServerTerminate scenario.
    uint32_t serverTerminateDelayMs = 1000;
    // Time allowed between TCP connect and a successful Establish.
    uint32_t logonTimeoutMs = 30000;
    // After a NegotiationReject / EstablishmentReject the connection is closed after this delay.
    uint32_t rejectLingerMs = 2000;

    std::vector<User> users;

    const User* findByAccessKey(const std::string& accessKeyId) const;
};

// Parses a users file. Format (whitespace separated, '#' starts a comment):
//   <session> <firm> <access_key_id> <secret_key_base64url> <scenario>
// Throws std::runtime_error with a line number on a malformed file.
std::vector<User> loadUsers(const std::string& path);
std::vector<User> parseUsers(const std::string& text, const std::string& sourceName = "<string>");

}  // namespace ilink3
