#pragma once

#include "peers.hpp"
#include <optional>
#include <poll.h>
#include <unistd.h>

namespace demo {

// Each wait is bounded. TCPCom verifies the actual connect result separately.
inline void wait_for(int fd, short events) {

    pollfd descriptor{fd, events, 0};
    const int ready = poll(&descriptor, 1, 2000);
    check(ready == 1 && (descriptor.revents & events), "TCP readiness");
}

// Small RAII holder for the two server descriptors in this fixture.
struct Socket {
    int fd;

    explicit Socket(int value) : fd(value) { check(fd >= 0, "server socket"); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { close(fd); }
};

// Kernel TCP listener on an ephemeral loopback port. Its peer has no access
// to the proxy, its buffers or the client-side packet fixture.
class Server {
public:
    Server() {

        address_.sin_family = AF_INET;
        address_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* address = reinterpret_cast<sockaddr*>(&address_);
        socklen_t size = sizeof(address_);

        check(bind(listener_.fd, address, size) == 0, "server bind");
        check(getsockname(listener_.fd, address, &size) == 0, "server port");
    }

    void start() {

        check(listen(listener_.fd, 1) == 0, "server listen");
    }

    uint16_t port() const { return ntohs(address_.sin_port); }

    bool idle() const {

        pollfd descriptor{listener_.fd, POLLIN, 0};
        return poll(&descriptor, 1, 0) == 0;
    }

    void accept_client() {

        wait_for(listener_.fd, POLLIN);
        peer_.emplace(accept4(listener_.fd, nullptr, nullptr, SOCK_CLOEXEC));
    }

    int stream_fd() const { return peer_.value().fd; }

    // Verify one complete block at the destination.
    void verify_block(std::string_view expected) {

        char data[1500];
        check(expected.size() <= sizeof(data), "server block size");

        while(!expected.empty()) {
            wait_for(peer_->fd, POLLIN);
            auto count = recv(peer_->fd, data, expected.size(), 0);
            check(count > 0, "server recv");
            check(expected.substr(0, count) == std::string_view(data, count), "stream mismatch");
            expected.remove_prefix(count);
        }
    }

    // Serve another request over the existing kernel TCP connection.
    void reply() {

        verify_block("ping");
        check(send(peer_->fd, "pong", 4, MSG_NOSIGNAL) == 4, "server send");
    }

private:
    Socket listener_{socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_in address_{};
    std::optional<Socket> peer_;
};

}
