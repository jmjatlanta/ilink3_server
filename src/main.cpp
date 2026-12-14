#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include "compliance_log.h"
#include "config.h"
#include "server.h"

namespace {
ilink3::Server* gServer = nullptr;

void onSignal(int) {
    if (gServer) gServer->stop();
}

void usage(const char* argv0) {
    std::cout
        << "Usage: " << argv0 << " [options]\n"
        << "CME iLink 3 compliance test server.\n\n"
        << "  --users FILE              users/scenarios file (default config/users.conf)\n"
        << "  --bind ADDR               bind address (default 0.0.0.0)\n"
        << "  --port N                  listen port (default 10000)\n"
        << "  --log FILE                compliance violation log (default ilink3_compliance.log)\n"
        << "  --min-keepalive MS        minimum KeepAliveInterval accepted (default 5000)\n"
        << "  --max-keepalive MS        maximum KeepAliveInterval accepted (default 60000)\n"
        << "  --keepalive-grace FRAC    tolerated lateness of heartbeats, fraction of interval (default 0.10)\n"
        << "  --max-clock-skew MS       max client/server timestamp difference, 0 disables (default 60000)\n"
        << "  --max-retransmit N        max MsgCount in RetransmitRequest (default 2500)\n"
        << "  --terminate-delay MS      delay before Terminate in server_terminate scenario (default 1000)\n"
        << "  --logon-timeout MS        time allowed from connect to Establish (default 30000)\n"
        << "  --verbose                 log every message in and out\n"
        << "  --list-scenarios          print the available scenarios and exit\n";
}
}  // namespace

int main(int argc, char** argv) {
    ilink3::ServerConfig config;
    std::string usersPath = "config/users.conf";
    try {
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto next = [&]() -> std::string {
                if (i + 1 >= argc) throw std::runtime_error("missing value for " + a);
                return argv[++i];
            };
            if (a == "--users") usersPath = next();
            else if (a == "--bind") config.bindAddress = next();
            else if (a == "--port") config.port = static_cast<uint16_t>(std::stoul(next()));
            else if (a == "--log") config.complianceLogPath = next();
            else if (a == "--min-keepalive") config.minKeepAliveMs = static_cast<uint32_t>(std::stoul(next()));
            else if (a == "--max-keepalive") config.maxKeepAliveMs = static_cast<uint32_t>(std::stoul(next()));
            else if (a == "--keepalive-grace") config.keepAliveGrace = std::stod(next());
            else if (a == "--max-clock-skew") config.maxClockSkewMs = std::stoull(next());
            else if (a == "--max-retransmit") config.maxRetransmitCount = static_cast<uint32_t>(std::stoul(next()));
            else if (a == "--terminate-delay") config.serverTerminateDelayMs = static_cast<uint32_t>(std::stoul(next()));
            else if (a == "--logon-timeout") config.logonTimeoutMs = static_cast<uint32_t>(std::stoul(next()));
            else if (a == "--verbose") config.verbose = true;
            else if (a == "--list-scenarios") {
                for (const auto& s : ilink3::allScenarioNames()) std::cout << s << "\n";
                return 0;
            } else if (a == "--help" || a == "-h") {
                usage(argv[0]);
                return 0;
            } else {
                throw std::runtime_error("unknown option " + a);
            }
        }
        config.users = ilink3::loadUsers(usersPath);
        if (config.users.empty()) throw std::runtime_error("no users configured in " + usersPath);

        ilink3::ComplianceLog log(config.complianceLogPath);
        ilink3::Server server(config, log);
        server.start();
        gServer = &server;
        std::signal(SIGINT, onSignal);
        std::signal(SIGTERM, onSignal);
        std::signal(SIGPIPE, SIG_IGN);

        std::cout << "iLink 3 compliance test server listening on " << config.bindAddress << ":" << server.port()
                  << "\nCompliance violations are logged to " << config.complianceLogPath << "\nTest logins:\n";
        for (const auto& u : config.users)
            std::cout << "  " << u.login() << "  AccessKeyID=" << u.accessKeyId
                      << "  scenario=" << ilink3::scenarioName(u.scenario) << "\n";
        std::cout.flush();
        server.run();
        std::cout << "shutting down; " << log.count() << " violation(s) recorded" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
