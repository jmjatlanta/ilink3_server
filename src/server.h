// Single-threaded, poll() based TCP acceptor hosting the iLink 3 test sessions.
#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>

#include "compliance_log.h"
#include "config.h"
#include "connection.h"
#include "session_store.h"

namespace ilink3 {

class Server {
public:
    Server(ServerConfig config, ComplianceLog& log);
    ~Server();

    // Binds and listens. Throws std::runtime_error on failure. Port 0 picks an ephemeral port.
    void start();
    uint16_t port() const { return boundPort_; }
    // Runs the event loop until stop() is called (from any thread).
    void run();
    void stop() { running_ = false; }

private:
    void acceptAll();

    ServerConfig config_;
    ComplianceLog& log_;
    SessionStore store_;
    int listenFd_ = -1;
    uint16_t boundPort_ = 0;
    std::atomic<bool> running_{false};
    uint64_t nextConnectionId_ = 1;
    std::map<uint64_t, std::unique_ptr<Connection>> connections_;
};

}  // namespace ilink3
