#include "server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace ilink3 {

namespace {
void setNonBlocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
}  // namespace

Server::Server(ServerConfig config, ComplianceLog& log) : config_(std::move(config)), log_(log) {}

Server::~Server() {
    connections_.clear();
    if (listenFd_ >= 0) ::close(listenFd_);
}

void Server::start() {
    listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd_ < 0) throw std::runtime_error(std::string("socket: ") + std::strerror(errno));
    int one = 1;
    setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.port);
    if (inet_pton(AF_INET, config_.bindAddress.c_str(), &addr.sin_addr) != 1)
        throw std::runtime_error("invalid bind address " + config_.bindAddress);
    if (::bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0)
        throw std::runtime_error("bind " + config_.bindAddress + ":" + std::to_string(config_.port) + ": " +
                                 std::strerror(errno));
    if (::listen(listenFd_, 64) < 0) throw std::runtime_error(std::string("listen: ") + std::strerror(errno));
    setNonBlocking(listenFd_);
    socklen_t len = sizeof addr;
    getsockname(listenFd_, reinterpret_cast<sockaddr*>(&addr), &len);
    boundPort_ = ntohs(addr.sin_port);
    running_ = true;
}

void Server::acceptAll() {
    for (;;) {
        sockaddr_in peer{};
        socklen_t len = sizeof peer;
        int fd = ::accept(listenFd_, reinterpret_cast<sockaddr*>(&peer), &len);
        if (fd < 0) return;
        setNonBlocking(fd);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        char ip[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);
        std::string peerName = std::string(ip) + ":" + std::to_string(ntohs(peer.sin_port));
        uint64_t id = nextConnectionId_++;
        connections_[id] = std::make_unique<Connection>(fd, peerName, id, config_, store_, log_);
    }
}

void Server::run() {
    std::vector<pollfd> fds;
    std::vector<uint64_t> ids;
    while (running_) {
        fds.clear();
        ids.clear();
        fds.push_back({listenFd_, POLLIN, 0});
        ids.push_back(0);
        for (auto& [id, c] : connections_) {
            short events = POLLIN;
            if (c->wantsWrite()) events |= POLLOUT;
            fds.push_back({c->fd(), events, 0});
            ids.push_back(id);
        }
        int rc = ::poll(fds.data(), fds.size(), 10);
        if (rc < 0 && errno != EINTR) throw std::runtime_error(std::string("poll: ") + std::strerror(errno));
        TimePoint now = SteadyClock::now();
        if (rc > 0) {
            if (fds[0].revents & POLLIN) acceptAll();
            for (size_t i = 1; i < fds.size(); ++i) {
                auto it = connections_.find(ids[i]);
                if (it == connections_.end()) continue;
                Connection& c = *it->second;
                if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) c.onReadable(now);
                if (!c.closed() && (fds[i].revents & POLLOUT)) c.onWritable(now);
            }
        }
        for (auto it = connections_.begin(); it != connections_.end();) {
            it->second->onTick(now);
            if (it->second->closed())
                it = connections_.erase(it);
            else
                ++it;
        }
    }
}

}  // namespace ilink3
