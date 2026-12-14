// Records every protocol violation committed by a client, with the time and the login used.
//
// Each violation is written as one line to the compliance log file (and echoed to stderr):
//   2026-12-14T15:04:05.123456Z ERROR rule=SEQ_NUM_TOO_LOW login=NRM/TEST1 access_key=... peer=... conn=3
//       scenario=normal detail="..."
// (one line in the file). When the login is not yet known (e.g. a malformed first message), "login=-".
#pragma once

#include <chrono>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace ilink3 {

enum class Severity { Warning, Error };

struct Violation {
    std::chrono::system_clock::time_point time;
    Severity severity;
    std::string rule;
    std::string login;
    std::string accessKeyId;
    std::string peer;
    uint64_t connectionId;
    std::string scenario;
    std::string detail;
};

std::string formatUtc(std::chrono::system_clock::time_point tp);
std::string formatViolation(const Violation& v);

class ComplianceLog {
public:
    // An empty path keeps violations in memory only.
    explicit ComplianceLog(const std::string& path, bool echoToStderr = true);

    void record(Violation v);
    std::vector<Violation> snapshot() const;
    size_t count() const;

private:
    mutable std::mutex mutex_;
    std::ofstream file_;
    bool echo_;
    std::vector<Violation> violations_;
};

}  // namespace ilink3
