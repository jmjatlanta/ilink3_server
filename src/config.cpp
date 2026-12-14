#include "config.h"

#include <fstream>
#include <sstream>
#include <stdexcept>

#include "crypto.h"

namespace ilink3 {

namespace {
struct ScenarioEntry {
    Scenario scenario;
    const char* name;
};
constexpr ScenarioEntry kScenarios[] = {
    {Scenario::Normal, "normal"},
    {Scenario::RejectNegotiate, "reject_negotiate"},
    {Scenario::RejectEstablish, "reject_establish"},
    {Scenario::OrderReject, "order_reject"},
    {Scenario::BusinessReject, "business_reject"},
    {Scenario::Fill, "fill"},
    {Scenario::SequenceGap, "sequence_gap"},
    {Scenario::RetransmitReject, "retransmit_reject"},
    {Scenario::NotApplied, "not_applied"},
    {Scenario::SilentServer, "silent_server"},
    {Scenario::ServerTerminate, "server_terminate"},
};
}  // namespace

const char* scenarioName(Scenario s) {
    for (const auto& e : kScenarios)
        if (e.scenario == s) return e.name;
    return "unknown";
}

std::optional<Scenario> parseScenario(const std::string& name) {
    for (const auto& e : kScenarios)
        if (name == e.name) return e.scenario;
    return std::nullopt;
}

std::vector<std::string> allScenarioNames() {
    std::vector<std::string> out;
    for (const auto& e : kScenarios) out.emplace_back(e.name);
    return out;
}

const User* ServerConfig::findByAccessKey(const std::string& accessKeyId) const {
    for (const auto& u : users)
        if (u.accessKeyId == accessKeyId) return &u;
    return nullptr;
}

std::vector<User> parseUsers(const std::string& text, const std::string& sourceName) {
    std::vector<User> users;
    std::istringstream in(text);
    std::string line;
    int lineNo = 0;
    auto fail = [&](const std::string& why) {
        throw std::runtime_error(sourceName + ":" + std::to_string(lineNo) + ": " + why);
    };
    while (std::getline(in, line)) {
        ++lineNo;
        if (auto hash = line.find('#'); hash != std::string::npos) line.erase(hash);
        std::istringstream fields(line);
        std::vector<std::string> f;
        for (std::string s; fields >> s;) f.push_back(s);
        if (f.empty()) continue;
        if (f.size() != 5) fail("expected 5 fields: session firm access_key_id secret_key scenario");
        User u{f[0], f[1], f[2], f[3], Scenario::Normal};
        if (u.session.size() != 3) fail("session must be exactly 3 characters");
        if (u.firm.empty() || u.firm.size() > 5) fail("firm must be 1-5 characters");
        if (u.accessKeyId.empty() || u.accessKeyId.size() > 20) fail("access_key_id must be 1-20 characters");
        auto key = base64UrlDecode(u.secretKey);
        if (!key || key->empty()) fail("secret_key is not valid base64url");
        auto sc = parseScenario(f[4]);
        if (!sc) fail("unknown scenario '" + f[4] + "'");
        u.scenario = *sc;
        for (const auto& other : users) {
            if (other.accessKeyId == u.accessKeyId) fail("duplicate access_key_id " + u.accessKeyId);
            if (other.session == u.session && other.firm == u.firm) fail("duplicate login " + u.login());
        }
        users.push_back(u);
    }
    return users;
}

std::vector<User> loadUsers(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw std::runtime_error("cannot open users file " + path);
    std::stringstream ss;
    ss << f.rdbuf();
    return parseUsers(ss.str(), path);
}

}  // namespace ilink3
