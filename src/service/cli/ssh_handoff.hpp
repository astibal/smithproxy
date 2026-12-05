#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>

namespace sx::comm::cli {

// Local bootstrap protocol shared by trusted frontends, the Unix CLI broker
// and Core. Every public Unix connection starts with component proof followed
// by a short-lived, single-use administrator ticket:
//   frontend -> public Unix: 8-byte magic + 64-byte component proof + ticket
//   broker -> Core:          transport header + uint32 UID + proof + ticket
//   Core -> frontend:        8-byte acknowledgement, then normal CLI output
// GUI proves possession of Core's rotating runtime credential. SSH proves
// possession of a process-local rotating credential shared only by its worker
// and the public listener. Core consumes the ticket and retains its identity.
inline constexpr std::array<char, 8> ssh_handoff_magic{'\0', 'S', 'X', 'S', 'S', 'H', '1', '\n'};
inline constexpr std::array<char, 8> gui_handoff_magic{'\0', 'S', 'X', 'G', 'U', 'I', '1', '\n'};
inline constexpr std::array<char, 8> local_handoff_magic{'\0', 'S', 'X', 'L', 'O', 'C', '1', '\n'};
inline constexpr std::string_view handoff_ack = "SXAUTH1\n";
inline constexpr std::size_t cli_ticket_bytes = 32;
inline constexpr std::size_t cli_ticket_size = cli_ticket_bytes * 2;
inline constexpr std::size_t component_proof_size = 64;
inline constexpr std::size_t public_handoff_size =
    ssh_handoff_magic.size() + component_proof_size + cli_ticket_size;
inline constexpr std::size_t internal_handoff_size =
    sizeof(std::uint32_t) * 2U + component_proof_size + cli_ticket_size;

enum class HandoffComponent : std::uint8_t { gui = 1, ssh = 2, local = 3 };

// Wire-format check only: authenticity, expiry and single use are checked in Core.
inline bool valid_cli_ticket(std::string_view value) {
    return value.size() == cli_ticket_size &&
        std::all_of(value.begin(), value.end(), [](char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        });
}

inline bool valid_component_proof(const std::string_view value) {
    return valid_cli_ticket(value);
}

// The SSH frontend and Unix listener are threads in one broker process. This
// credential authenticates that in-process component boundary without storing
// a long-lived secret on disk. A previous generation remains valid briefly so
// rotation cannot break a handoff already being written.
class RotatingComponentCredential {
public:
    using Clock = std::chrono::steady_clock;

    static std::shared_ptr<RotatingComponentCredential> create(
        const Clock::time_point now = Clock::now()) {
        auto value = std::shared_ptr<RotatingComponentCredential>(
            new RotatingComponentCredential);
        const auto lock = std::scoped_lock(value->mutex_);
        if(!value->rotate_locked(now)) return {};
        return value;
    }

    std::optional<std::string> current(const Clock::time_point now = Clock::now()) {
        const auto lock = std::scoped_lock(mutex_);
        if(now >= rotate_at_ && !rotate_locked(now)) return std::nullopt;
        return current_;
    }

    bool accepts(const std::string_view proof, const Clock::time_point now = Clock::now()) {
        if(!valid_component_proof(proof)) return false;
        const auto lock = std::scoped_lock(mutex_);
        if(now >= rotate_at_ && !rotate_locked(now)) return false;
        const bool current = equal(proof, current_);
        const bool previous = now < previous_expires_ && equal(proof, previous_);
        return current || previous;
    }

private:
    static constexpr auto rotation_interval = std::chrono::minutes(5);
    static constexpr auto overlap = std::chrono::seconds(30);

    static bool equal(const std::string_view left, const std::string_view right) {
        const auto size = std::max(left.size(), right.size());
        std::size_t difference = left.size() ^ right.size();
        for(std::size_t index = 0; index < size; ++index) {
            const auto left_byte = index < left.size()
                ? static_cast<unsigned char>(left[index]) : 0U;
            const auto right_byte = index < right.size()
                ? static_cast<unsigned char>(right[index]) : 0U;
            difference |= left_byte ^ right_byte;
        }
        return difference == 0U;
    }

    static bool random_bytes(unsigned char* destination, const std::size_t size) {
        std::size_t offset{};
        while(offset < size) {
            const auto received = ::getrandom(destination + offset, size - offset, 0);
            if(received > 0) {
                offset += static_cast<std::size_t>(received);
                continue;
            }
            if(received < 0 && errno == EINTR) continue;
            return false;
        }
        return true;
    }

    bool rotate_locked(const Clock::time_point now) {
        std::array<unsigned char, 32> random{};
        if(!random_bytes(random.data(), random.size())) return false;
        constexpr char hex[] = "0123456789abcdef";
        std::string next;
        next.reserve(component_proof_size);
        for(const auto byte : random) {
            next += hex[byte >> 4];
            next += hex[byte & 15];
        }
        previous_ = std::move(current_);
        current_ = std::move(next);
        previous_expires_ = now + overlap;
        rotate_at_ = now + rotation_interval;
        return true;
    }

    RotatingComponentCredential() = default;
    std::mutex mutex_;
    std::string current_;
    std::string previous_;
    Clock::time_point rotate_at_{};
    Clock::time_point previous_expires_{};
};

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

// Writes one complete bootstrap field under a single deadline. This is used
// only before terminal relay starts, so partial success is always failure.
inline bool send_exact(int fd, const char* data, std::size_t size, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::size_t offset = 0;
    while(offset < size) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if(remaining <= decltype(remaining)::zero()) return false;

        const auto timeout = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
        pollfd descriptor{fd, POLLOUT, 0};
        const int ready = ::poll(&descriptor, 1, static_cast<int>(timeout));
        if(ready < 0 && errno == EINTR) continue;
        if(ready <= 0 || !(descriptor.revents & POLLOUT)) return false;

        const auto count = ::send(
            fd, data + offset, size - offset, MSG_DONTWAIT | MSG_NOSIGNAL);
        if(count < 0) {
            const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
            const bool interrupted = errno == EINTR;
            if(would_block || interrupted) continue;
        }
        if(count <= 0) return false;
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

} // namespace sx::comm::cli
