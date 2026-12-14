#include "compliance_log.h"

#include <cstdio>
#include <ctime>
#include <iostream>
#include <stdexcept>

namespace ilink3 {

std::string formatUtc(std::chrono::system_clock::time_point tp) {
    using namespace std::chrono;
    auto secs = time_point_cast<seconds>(tp);
    auto micros = duration_cast<microseconds>(tp - secs).count();
    std::time_t t = system_clock::to_time_t(secs);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%06lldZ", tm.tm_year + 1900, tm.tm_mon + 1,
                  tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<long long>(micros));
    return buf;
}

namespace {
std::string quote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        if (c == '\n') { out += "\\n"; continue; }
        out += c;
    }
    return out + "\"";
}
std::string orDash(const std::string& s) { return s.empty() ? "-" : s; }
}  // namespace

std::string formatViolation(const Violation& v) {
    return formatUtc(v.time) + (v.severity == Severity::Error ? " ERROR" : " WARNING") + " rule=" + v.rule +
           " login=" + orDash(v.login) + " access_key=" + orDash(v.accessKeyId) + " peer=" + orDash(v.peer) +
           " conn=" + std::to_string(v.connectionId) + " scenario=" + orDash(v.scenario) +
           " detail=" + quote(v.detail);
}

ComplianceLog::ComplianceLog(const std::string& path, bool echoToStderr) : echo_(echoToStderr) {
    if (!path.empty()) {
        file_.open(path, std::ios::app);
        if (!file_) throw std::runtime_error("cannot open compliance log " + path);
    }
}

void ComplianceLog::record(Violation v) {
    std::string line = formatViolation(v);
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_ << line << '\n';
        file_.flush();
    }
    if (echo_) std::cerr << "[VIOLATION] " << line << std::endl;
    violations_.push_back(std::move(v));
}

std::vector<Violation> ComplianceLog::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return violations_;
}

size_t ComplianceLog::count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return violations_.size();
}

}  // namespace ilink3
