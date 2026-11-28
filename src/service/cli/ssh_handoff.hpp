#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <string_view>
#include <poll.h>
#include <sys/socket.h>

namespace sx::comm::cli {

// Local bootstrap protocol shared by the SSH frontend, Unix CLI broker and Core.
// It transfers proof of a completed auth-socket login onto a separate CLI stream:
//   frontend -> public Unix: 8-byte magic + 64-byte hexadecimal ticket
//   broker -> Core:          internal SSH header + uint32 network-order UID + ticket
//   Core -> frontend:        8-byte acknowledgement, then normal CLI output
// The broker obtains UID from SO_PEERCRED; Core resolves/consumes the ticket and
// retains its administrator identity in session metadata. Only then may the SSH
// frontend forward terminal input. Neither the ticket nor these headers are CLI
// commands; the remote client continues using SSH throughout this local exchange.
inline constexpr std::array<char, 8> ssh_handoff_magic{'\0', 'S', 'X', 'S', 'S', 'H', '1', '\n'};
inline constexpr std::string_view ssh_handoff_ack = "SXAUTH1\n";
inline constexpr std::size_t cli_ticket_bytes = 32;
inline constexpr std::size_t cli_ticket_size = cli_ticket_bytes * 2;
inline constexpr std::size_t public_handoff_size = ssh_handoff_magic.size() + cli_ticket_size;
inline constexpr std::size_t internal_handoff_size = sizeof(std::uint32_t) + cli_ticket_size;

// Wire-format check only: authenticity, expiry and single use are checked in Core.
inline bool valid_cli_ticket(std::string_view value) {
    return value.size() == cli_ticket_size &&
        std::all_of(value.begin(), value.end(), [](char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        });
}

// Read one fixed-size bootstrap field without consuming subsequent CLI bytes.
// A single deadline covers partial reads and retries, so a stalled local peer
// cannot keep the receiving worker waiting indefinitely. No parsing/authentication.
inline bool receive_exact(int fd, char* data, std::size_t size, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::size_t offset = 0;
    while(offset < size) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if(remaining <= decltype(remaining)::zero()) {
            return false;
        }
        const auto timeout = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
        pollfd descriptor{fd, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, static_cast<int>(timeout));
        if(ready < 0 && errno == EINTR) {
            continue;
        }
        if(ready <= 0 || !(descriptor.revents & POLLIN)) {
            return false;
        }
        const auto count = ::recv(fd, data + offset, size - offset, MSG_DONTWAIT);
        if(count < 0) {
            const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
            const bool interrupted = errno == EINTR;
            if(would_block || interrupted) {
                continue;
            }
        }
        if(count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

} // namespace sx::comm::cli
