#pragma once

#include "ssh_handoff.hpp"
#include <utils/crypto.hpp>

#include <array>
#include <chrono>
#include <cstring>
#include <string>
#include <string_view>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace sx::comm::cli {

// One nonblocking request per session; a slow Core cannot stall other SSH clients.
class AuthSocketClient {
public:
    enum class State { pending, accepted, rejected, unavailable };
    ~AuthSocketClient() { reset(); }
    AuthSocketClient() = default;
    AuthSocketClient(const AuthSocketClient&) = delete;
    AuthSocketClient& operator=(const AuthSocketClient&) = delete;

    bool start(
        const std::string& path,
        const char* username,
        const char* password,
        uid_t expected_uid,
        std::string_view remote_address = {}) {
        reset();
        sockaddr_un address{};
        const bool valid_path = !path.empty() && path.front() == '/' &&
            path.size() < sizeof(address.sun_path);
        if(!valid_path) {
            return false;
        }
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if(fd_ < 0) {
            return false;
        }
        // Unix nonblocking connect returns EAGAIN for a full backlog. Fail closed.
        if(::connect(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            reset();
            return false;
        }
        ucred peer{};
        socklen_t peer_size = sizeof(peer);
        const bool peer_known = ::getsockopt(fd_, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) == 0 &&
            peer_size == sizeof(peer);
        if(!peer_known || peer.uid != expected_uid) {
            reset();
            return false;
        }
        nlohmann::json document{{"version", 1}, {"operation", "authenticate"},
            {"purpose", "cli"}, {"username", username}, {"password", password}};
        if(!remote_address.empty()) {
            document["source"] = {
                {"transport", "ssh"},
                {"remote_address", remote_address},
            };
        }
        auto& secret = document["password"].get_ref<std::string&>();
        sx::crypto::Cleanse cleanse{secret};
        request_ = document.dump();
        deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        return true;
    }

    State poll() {
        if(fd_ < 0 || std::chrono::steady_clock::now() >= deadline_) {
            reset();
            return State::unavailable;
        }
        if(!request_.empty()) {
            const auto count = ::send(fd_, request_.data(), request_.size(), MSG_NOSIGNAL);
            if(count < 0 && retryable()) {
                return State::pending;
            }
            if(count != static_cast<ssize_t>(request_.size())) {
                reset();
                return State::unavailable;
            }
            clear_request();
        }
        std::array<char, 4096> response{};
        const auto count = ::recv(fd_, response.data(), response.size(), MSG_TRUNC);
        if(count < 0 && retryable()) {
            return State::pending;
        }
        ::close(fd_);
        fd_ = -1;
        const bool bounded = count > 0 && static_cast<std::size_t>(count) <= response.size();
        if(!bounded) {
            return State::unavailable;
        }
        const auto document = nlohmann::json::parse(
            response.data(), response.data() + count, nullptr, false);
        if(!document.is_object() || document.value("version", 0) != 1) {
            return State::unavailable;
        }
        const auto status = document.value("status", std::string{});
        if(status == "accepted") {
            ticket = document.value("cli_ticket", std::string{});
            return valid_cli_ticket(ticket) ? State::accepted : State::unavailable;
        }
        return status == "rejected" || status == "throttled"
            ? State::rejected : State::unavailable;
    }

    void reset() {
        if(fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        clear_request();
        if(!ticket.empty()) {
            OPENSSL_cleanse(ticket.data(), ticket.size());
            ticket.clear();
        }
    }

    std::string ticket;

private:
    static bool retryable() {
        const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
        const bool interrupted = errno == EINTR;
        return would_block || interrupted;
    }
    void clear_request() {
        if(!request_.empty()) {
            OPENSSL_cleanse(request_.data(), request_.size());
            request_.clear();
        }
    }
    int fd_ = -1;
    std::string request_;
    std::chrono::steady_clock::time_point deadline_;
};

} // namespace sx::comm::cli
