#include "auth_socket_client.hpp"

#include "ssh_handoff.hpp"
#include <utils/crypto.hpp>

#include <array>
#include <cerrno>
#include <cstring>

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace sx::comm::cli {

AuthSocketClient::~AuthSocketClient() { reset(); }

bool AuthSocketClient::start(
    const std::string& path,
    const char* username,
    const char* password,
    const uid_t expected_uid,
    const std::string_view remote_address) {
    reset();
    if(!connect(path, expected_uid)) return false;

    nlohmann::json document{
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"username", username},
        {"password", password},
    };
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

bool AuthSocketClient::start_methods(
    const std::string& path,
    const char* username,
    const uid_t expected_uid,
    const std::string_view remote_address) {
    reset();
    if(!connect(path, expected_uid)) return false;

    nlohmann::json document{
        {"version", 1},
        {"operation", "authentication_methods"},
        {"purpose", "cli"},
        {"username", username},
    };
    if(!remote_address.empty()) {
        document["source"] = {
            {"transport", "ssh"},
            {"remote_address", remote_address},
        };
    }

    request_ = document.dump();
    deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    return true;
}

bool AuthSocketClient::start_challenge(
    const std::string& path,
    const uid_t expected_uid,
    const std::map<std::string, std::string>& answers) {
    auto saved_ticket = challenge_ticket;
    sx::crypto::Cleanse saved_ticket_cleanse{saved_ticket};
    reset();
    if(!valid_cli_ticket(saved_ticket) || !connect(path, expected_uid)) return false;

    nlohmann::json document{
        {"version", 1},
        {"operation", "answer_challenge"},
        {"purpose", "cli"},
        {"challenge_ticket", saved_ticket},
        {"answers", answers},
    };
    request_ = document.dump();
    for(auto& [id, value] : document["answers"].items()) {
        (void)id;
        auto& secret = value.get_ref<std::string&>();
        if(!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size());
    }
    deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    return true;
}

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
    if(status == "methods" && document.contains("methods") &&
       document["methods"].is_array() && document["methods"].size() == 1U &&
       document["methods"].front().is_string()) {
        const auto method = document["methods"].front().get<std::string>();
        const bool password = method == "password";
        const bool interactive = method == "keyboard-interactive";
        if(!password && !interactive) return State::unavailable;
        enrollment_required = interactive;
        return State::methods_available;
    }
    if(status == "accepted") {
        ticket = document.value("cli_ticket", std::string {});
        return valid_cli_ticket(ticket) ? State::accepted : State::unavailable;
    }
    if(status == "challenge_required" && parse_challenge(document)) {
        return State::challenge_required;
    }
    return status == "rejected" || status == "throttled"
        ? State::rejected : State::unavailable;
}

void AuthSocketClient::reset() {
    if(fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    clear_request();

    if(!ticket.empty()) {
        OPENSSL_cleanse(ticket.data(), ticket.size());
        ticket.clear();
    }
    if(!challenge_ticket.empty()) {
        OPENSSL_cleanse(challenge_ticket.data(), challenge_ticket.size());
        challenge_ticket.clear();
    }
    challenge_kind.clear();
    prompts.clear();
    enrollment_required = false;
}

bool AuthSocketClient::connect(const std::string& path, const uid_t expected_uid) {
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

bool AuthSocketClient::parse_challenge(const nlohmann::json& document) {
    if(!document.contains("challenge") || !document["challenge"].is_object()) {
        return false;
    }

    const auto& challenge = document["challenge"];
    const bool valid_shape = challenge.contains("ticket") &&
        challenge["ticket"].is_string() && challenge.contains("kind") &&
        challenge["kind"].is_string() && challenge.contains("prompts") &&
        challenge["prompts"].is_array() && !challenge["prompts"].empty() &&
        challenge["prompts"].size() <= 8U;
    if(!valid_shape) return false;

    challenge_ticket = challenge["ticket"].get<std::string>();
    challenge_kind = challenge["kind"].get<std::string>();
    const bool valid_header = valid_cli_ticket(challenge_ticket) &&
        !challenge_kind.empty() && challenge_kind.size() <= 64U;
    if(!valid_header) return false;

    for(const auto& prompt : challenge["prompts"]) {
        const bool valid_prompt = prompt.is_object() &&
            prompt.contains("id") && prompt["id"].is_string() &&
            prompt.contains("text") && prompt["text"].is_string() &&
            prompt.contains("echo") && prompt["echo"].is_boolean();
        if(!valid_prompt) return false;

        Prompt decoded{
            prompt["id"].get<std::string>(),
            prompt["text"].get<std::string>(),
            prompt["echo"].get<bool>(),
        };
        const bool valid_content = !decoded.id.empty() && decoded.id.size() <= 64U &&
            !decoded.text.empty() && decoded.text.size() <= 256U;
        if(!valid_content) return false;
        prompts.push_back(std::move(decoded));
    }
    return true;
}

bool AuthSocketClient::retryable() {
    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
    const bool interrupted = errno == EINTR;
    return would_block || interrupted;
}

void AuthSocketClient::clear_request() {
    if(!request_.empty()) {
        OPENSSL_cleanse(request_.data(), request_.size());
        request_.clear();
    }
}

} // namespace sx::comm::cli
