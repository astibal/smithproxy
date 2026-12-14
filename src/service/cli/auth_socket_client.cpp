#include "auth_socket_client.hpp"

#include "ssh_handoff.hpp"
#include <utils/crypto.hpp>

#include <array>
#include <cerrno>
#include <cstring>

#include <nlohmann/json.hpp>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace sx::comm::cli {

namespace {

// Adds the mutually exclusive SSH-address or local-proof binding that Core
// will copy into the issued ticket. The binding never authenticates by itself.
bool add_transport_binding(
    nlohmann::json& document,
    const std::string_view remote_address,
    const std::string_view handoff_proof) {
    if(!remote_address.empty() && !handoff_proof.empty()) return false;
    if(!remote_address.empty()) {
        document["source"] = {
            {"transport", "ssh"},
            {"remote_address", remote_address},
        };
    }
    if(!handoff_proof.empty()) {
        if(!valid_component_proof(handoff_proof)) return false;
        document["transport"] = "local";
        document["handoff_proof"] = handoff_proof;
    }
    return true;
}

} // namespace

AuthSocketClient::~AuthSocketClient() { reset(); }

// Builds one bounded authentication request and retains it only until poll()
// sends the packet. connect() verifies Core's socket owner first.
bool AuthSocketClient::start(
    const std::string& path,
    const char* username,
    const char* password,
    const uid_t expected_uid,
    const std::string_view remote_address,
    const std::string_view handoff_proof) {
    nlohmann::json document{
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"username", username},
        {"password", password},
    };
    auto& secret = document["password"].get_ref<std::string&>();
    sx::crypto::Cleanse cleanse{secret};
    if(!add_transport_binding(document, remote_address, handoff_proof)) {
        return false;
    }
    return start_request(
        path, document, expected_uid, RequestKind::authentication);
}

bool AuthSocketClient::start_public_key(
    const std::string& path,
    const char* username,
    const std::string_view public_key,
    const uid_t expected_uid,
    const std::string_view remote_address,
    const std::string_view handoff_proof) {

    nlohmann::json document{
        {"version", 1},
        {"operation", "authorize_public_key"},
        {"purpose", "cli"},
        {"username", username},
        {"public_key", public_key},
    };
    if(!add_transport_binding(document, remote_address, handoff_proof)) {
        return false;
    }
    return start_request(
        path, document, expected_uid, RequestKind::authentication);
}

bool AuthSocketClient::start_password_initialization(
    const std::string& path,
    const char* username,
    const char* password,
    const uid_t expected_uid) {
    nlohmann::json document{
        {"version", 1},
        {"operation", "initialize_password"},
        {"username", username},
        {"password", password},
    };
    auto& secret = document["password"].get_ref<std::string&>();
    sx::crypto::Cleanse cleanse{secret};
    return start_request(
        path, document, expected_uid, RequestKind::password_initialization);
}

// Serializes one bounded request only after the Unix peer has been verified.
// The caller retains the parsed JSON so its plaintext password can be wiped.
bool AuthSocketClient::start_request(
    const std::string& path,
    nlohmann::json& document,
    const uid_t expected_uid,
    const RequestKind kind) {
    reset();
    if(!connect(path, expected_uid)) return false;

    request_ = document.dump();
    request_kind_ = kind;
    deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    return true;
}

// Advances the one-shot nonblocking exchange. Any malformed or unexpected
// Core response collapses to unavailable rather than a partially trusted state.
AuthSocketClient::State AuthSocketClient::poll() {
    if(fd_ < 0 || std::chrono::steady_clock::now() >= deadline_) {
        reset();
        return State::unavailable;
    }

    if(!request_.empty()) {
        const auto count = ::send(fd_, request_.data(), request_.size(), MSG_NOSIGNAL);
        if(count < 0 && retryable()) return State::pending;
        if(count != static_cast<ssize_t>(request_.size())) {
            reset();
            return State::unavailable;
        }
        clear_request();
    }

    std::array<char, 4096> response {};
    const auto count = ::recv(fd_, response.data(), response.size(), MSG_TRUNC);
    if(count < 0 && retryable()) return State::pending;

    ::close(fd_);
    fd_ = -1;
    const bool bounded = count > 0 && static_cast<std::size_t>(count) <= response.size();
    if(!bounded) return State::unavailable;

    const auto document = nlohmann::json::parse(
        response.data(), response.data() + count, nullptr, false);
    if(!document.is_object() || document.value("version", 0) != 1) {
        return State::unavailable;
    }

    const auto status = document.value("status", std::string {});
    const bool authentication_response =
        request_kind_ == RequestKind::authentication;
    const bool initialization_response =
        request_kind_ == RequestKind::password_initialization;
    if(authentication_response && status == "accepted") {
        ticket = document.value("cli_ticket", std::string {});
        if(valid_cli_ticket(ticket)) return State::accepted;
        return State::unavailable;
    }
    if(authentication_response && status == "password_change_required") {
        const auto identity = document.value("identity", std::string {});
        if(identity.empty()) return State::unavailable;
        return State::password_change_required;
    }
    if(initialization_response && status == "password_initialized") {
        return State::password_initialized;
    }
    if(authentication_response && status == "throttled") {
        const auto retry = document.value("retry_after_seconds", 0);
        if(retry < 0 || retry > 3600) return State::unavailable;
        retry_after_seconds = static_cast<unsigned>(retry);
        return State::throttled;
    }
    if(status == "rejected") return State::rejected;
    return State::unavailable;
}

// Closes transport state and wipes both unsent credentials and issued tickets.
void AuthSocketClient::reset() {
    if(fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    clear_request();

    if(!ticket.empty()) {
        {
            sx::crypto::Cleanse cleanse{ticket};
        }
        ticket.clear();
    }
    retry_after_seconds = 0;
}

bool AuthSocketClient::connect(const std::string& path, const uid_t expected_uid) {
    // Connect only to an absolute Unix path and verify the server's kernel UID
    // before sending credentials or accepting a ticket.
    sockaddr_un address {};
    const bool valid_path = !path.empty() && path.front() == '/' &&
        path.size() < sizeof(address.sun_path);
    if(!valid_path) return false;

    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if(fd_ < 0) return false;

    // Unix nonblocking connect returns EAGAIN for a full backlog. Fail closed.
    if(::connect(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        reset();
        return false;
    }

    ucred peer {};
    socklen_t peer_size = sizeof(peer);
    const bool peer_known = ::getsockopt(
        fd_, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) == 0 &&
        peer_size == sizeof(peer);
    if(!peer_known || peer.uid != expected_uid) {
        reset();
        return false;
    }
    return true;
}

bool AuthSocketClient::retryable() {
    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
    const bool interrupted = errno == EINTR;
    return would_block || interrupted;
}

void AuthSocketClient::clear_request() {
    // request_ contains the serialized plaintext password until its packet has
    // been sent; cleanse the storage before making it reusable.
    if(!request_.empty()) {
        {
            sx::crypto::Cleanse cleanse{request_};
        }
        request_.clear();
    }
}

} // namespace sx::comm::cli
