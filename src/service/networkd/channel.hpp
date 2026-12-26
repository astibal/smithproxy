#pragma once

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>

namespace sx::networkd::channel {
// A reload is followed by two documents. Each starts with a network-order
// byte count and uses bounded records, independent of the Unix socket buffer.
constexpr std::size_t chunk = 32768;
constexpr std::size_t limit = 64 * 1024 * 1024;

inline void transfer(int fd, void* data, std::size_t size, bool sending) {
    auto* bytes = static_cast<char*>(data);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    pollfd socket{fd, static_cast<short>(sending ? POLLOUT : POLLIN), 0};
    while(size) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count();
        if(ms <= 0) throw std::runtime_error("configuration transfer timed out");

        const int ready = ::poll(&socket, 1, ms);
        if(ready < 0 && errno == EINTR) continue;
        if(ready <= 0) throw std::runtime_error("configuration channel unavailable");

        const auto n = std::min(size, chunk);
        const auto result = sending ? ::send(fd, bytes, n, MSG_NOSIGNAL | MSG_DONTWAIT)
                                    : ::recv(fd, bytes, n, MSG_TRUNC | MSG_DONTWAIT);
        if(result < 0 && errno == EINTR) continue;
        if(result != static_cast<ssize_t>(n)) throw std::runtime_error("invalid configuration record");
        bytes += n;
        size -= n;
    }
}

inline void send_document(int fd, const std::string& text) {
    if(text.empty() || text.size() > limit) throw std::runtime_error("invalid configuration size");
    auto size = htonl(text.size());
    transfer(fd, &size, sizeof(size), true);
    transfer(fd, const_cast<char*>(text.data()), text.size(), true);
}

inline std::string receive_document(int fd, std::size_t maximum = limit) {
    std::uint32_t size = 0;
    transfer(fd, &size, sizeof(size), false);
    size = ntohl(size);
    if(!size || size > maximum) throw std::runtime_error("invalid configuration size");
    std::string text(size, '\0');
    transfer(fd, text.data(), size, false);
    return text;
}
} // namespace sx::networkd::channel
