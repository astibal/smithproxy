#include "auth_socket.hpp"

#include "admin_config.hpp"
#include "cli_tickets.hpp"
#include <utils/crypto.hpp>
#include <utils/input_filter.hpp>

#include <nlohmann/json.hpp>

#include <arpa/inet.h>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <optional>
#include <system_error>
#include <utility>

namespace {

constexpr std::size_t maximum_request_size = 4096U;
constexpr int protocol_version = 1;
constexpr struct timeval client_timeout {2, 0};

struct Secret {
    std::string value;

    ~Secret() {
        sx::crypto::Cleanse cleanse{value};
    }
};

// Transport-specific bindings copied from an authenticated CLI request. SSH
// relies on the broker UID; the local console additionally binds its ticket to
// the authenticating process and ephemeral handoff proof.
struct CliRequestBinding {
    sx::comm::cli::HandoffComponent component {
        sx::comm::cli::HandoffComponent::ssh};
    std::optional<pid_t> pid;
    std::string proof;

    CliRequestBinding() = default;
    CliRequestBinding(const CliRequestBinding&) = delete;
    CliRequestBinding& operator=(const CliRequestBinding&) = delete;
    CliRequestBinding(CliRequestBinding&&) = default;
    CliRequestBinding& operator=(CliRequestBinding&&) = default;
    ~CliRequestBinding() {
        sx::crypto::Cleanse cleanse{proof};
    }
};

// Wipes a sensitive JSON string before releasing its allocation back to the
// parser. Non-string values are left for normal request validation to reject.
void cleanse_json_string(nlohmann::json& value) {
    if(!value.is_string()) return;
    auto& secret = value.get_ref<std::string&>();
    {
        sx::crypto::Cleanse cleanse{secret};
    }
    secret.clear();
}

// Parses only the optional local-console binding fields. The returned values
// are later attached to the CLI ticket; this function grants no access itself.
std::optional<CliRequestBinding> cli_request_binding(
    nlohmann::json& request,
    const struct ucred& peer) {
    const bool has_transport = request.contains("transport");
    const bool has_proof = request.contains("handoff_proof");
    if(!has_transport && !has_proof) return CliRequestBinding{};

    std::string* parsed_proof = nullptr;
    if(has_proof && request["handoff_proof"].is_string()) {
        parsed_proof = &request["handoff_proof"].get_ref<std::string&>();
    }
    const bool valid_shape = has_transport && request["transport"].is_string() &&
        request["transport"] == "local" && has_proof && parsed_proof != nullptr;
    if(!valid_shape || peer.pid <= 0) {
        if(parsed_proof != nullptr) cleanse_json_string(request["handoff_proof"]);
        return std::nullopt;
    }

    CliRequestBinding binding;
    binding.component = sx::comm::cli::HandoffComponent::local;
    binding.pid = peer.pid;
    binding.proof = *parsed_proof;
    cleanse_json_string(request["handoff_proof"]);
    if(!sx::comm::cli::valid_component_proof(binding.proof)) return std::nullopt;
    return binding;
}

// Provides a stable audit/throttle identity for a kernel-authenticated peer.
std::string peer_source(const struct ucred& peer) {
    return "unix:uid=" + std::to_string(peer.uid);
}

// Combines validated remote SSH metadata with the authoritative local broker
// identity. Caller-supplied arbitrary source strings are never accepted.
std::optional<std::string> authentication_source(
    const nlohmann::json& request,
    const struct ucred& peer) {
    const auto local = peer_source(peer);
    if(!request.contains("source")) {
        return local;
    }

    const auto& source = request["source"];
    const bool is_object = source.is_object();
    const bool has_only_known_fields = is_object && source.size() == 2U;
    const bool has_transport = is_object && source.contains("transport") &&
        source["transport"].is_string();
    const bool is_ssh_source = has_transport && source["transport"] == "ssh";
    const bool has_remote_address = is_object && source.contains("remote_address") &&
        source["remote_address"].is_string();
    const bool valid_shape = has_only_known_fields && is_ssh_source && has_remote_address;
    if(!valid_shape) {
        return std::nullopt;
    }

    const auto remote_address = source["remote_address"].get<std::string>();
    in_addr ipv4 {};
    in6_addr ipv6 {};
    const bool valid_ip = ::inet_pton(AF_INET, remote_address.c_str(), &ipv4) == 1 ||
        ::inet_pton(AF_INET6, remote_address.c_str(), &ipv6) == 1;
    if(!valid_ip) {
        return std::nullopt;
    }

    return "ssh:" + remote_address + "|" + local;
}

// Maps internal authentication outcomes onto the deliberately small local
// protocol without exposing backend or credential details.
nlohmann::json response_for(const sx::admin::LoginResult& result) {
    using Status = sx::admin::LoginStatus;
    nlohmann::json response{{"version", protocol_version}};
    switch(result.status) {
        case Status::accepted:
            response["status"] = "accepted";
            response["identity"] = result.identity;
            response["authentication_method"] = result.authentication_method;
            break;
        case Status::password_change_required:
            response["status"] = "password_change_required";
            response["identity"] = result.identity;
            break;
        case Status::rejected:
            response["status"] = "rejected";
            break;
        case Status::throttled:
            response["status"] = "throttled";
            response["retry_after_seconds"] = result.retry_after_seconds;
            break;
        case Status::unavailable:
            response["status"] = "unavailable";
            break;
    }
    return response;
}

// Validates one public-key authorization request, delegates the configured-key
// decision to Core and issues a CLI ticket bound to the authenticated broker.
bool handle_public_key_authorization(
    nlohmann::json& request,
    const struct ucred& peer,
    const sx::admin::AuthSocket::AuthorizePublicKey& authorize_public_key,
    const sx::admin::AuthSocket::PublicKeyPeerAllowed& public_key_peer_allowed,
    nlohmann::json& response) {

    // Validate the operation-specific payload before deriving any transport
    // identity or consulting the administrator store.
    const bool has_string_username =
        request.contains("username") && request["username"].is_string();
    const bool has_string_public_key =
        request.contains("public_key") && request["public_key"].is_string();
    if(!has_string_username || !has_string_public_key) return false;

    const auto username = request["username"].get<std::string>();
    const auto public_key = request["public_key"].get<std::string>();
    const bool valid_username = sx::validate::text_input(
        username, sx::admin::login_name_input);
    const bool valid_key = sx::admin::valid_authorized_key(public_key);

    // A public key proves nothing without the SSH signature check. Accept this
    // assertion only from the exact broker process that owns the SSH frontend;
    // UID, socket access and caller-provided transport metadata are insufficient.
    const bool trusted_ssh_peer = peer.pid > 0 && public_key_peer_allowed &&
        public_key_peer_allowed(peer.pid);
    const bool has_source = request.contains("source");
    const bool ssh_binding = has_source && !request.contains("transport") &&
        !request.contains("handoff_proof");
    const auto source = authentication_source(request, peer);
    const auto binding = cli_request_binding(request, peer);
    const bool valid_context = trusted_ssh_peer && ssh_binding && source && binding &&
        binding->component == sx::comm::cli::HandoffComponent::ssh &&
        authorize_public_key;
    if(!valid_username || !valid_key || !valid_context) return false;

    const auto result = authorize_public_key(*source, username, public_key);
    response = response_for(result);
    if(result.status != sx::admin::LoginStatus::accepted) return true;

    // Authorization grants no direct socket access. Mint a one-time ticket
    // tied to the same component, UID, optional PID and handoff proof.
    const auto ticket = sx::admin::CliTickets::instance().issue(
        binding->component, peer.uid, binding->pid,
        binding->proof, {result.identity});
    if(ticket) {
        response["cli_ticket"] = *ticket;
    }
    else {
        response = {
            {"version", protocol_version},
            {"status", "unavailable"},
        };
    }
    return true;
}

// Distinguishes a live endpoint from a stale socket owned by an earlier Core.
bool active_socket(const std::string& path) {
    const int probe = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if(probe < 0) {
        return true;
    }

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);

    const auto address_size = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + path.size() + 1U);
    const bool connected = ::connect(
        probe, reinterpret_cast<const sockaddr*>(&address), address_size) == 0;
    const int connection_error = errno;

    ::close(probe);
    return connected || connection_error != ECONNREFUSED;
}

// Creates or validates the private runtime directory before publishing a
// credential-bearing socket inside it.
bool secure_socket_directory(const std::filesystem::path& directory) {
    struct stat metadata {};
    if(::lstat(directory.c_str(), &metadata) != 0) {
        if(errno != ENOENT) {
            return false;
        }

        std::error_code error;
        const bool created = std::filesystem::create_directories(directory, error);
        const bool directory_available =
            created || std::filesystem::is_directory(directory, error);
        if(error || !directory_available) {
            return false;
        }

        const bool permissions_set = ::chmod(directory.c_str(), 0750) == 0;
        const bool metadata_loaded =
            permissions_set && ::lstat(directory.c_str(), &metadata) == 0;
        if(!metadata_loaded) {
            return false;
        }
    }

    const bool directory_entry = S_ISDIR(metadata.st_mode);
    const bool trusted_owner = metadata.st_uid == ::geteuid();
    const bool trusted_group = metadata.st_gid == ::getegid();
    const bool safe_mode = (metadata.st_mode & 0022) == 0;
    return directory_entry && trusted_owner && trusted_group && safe_mode;
}

} // namespace

namespace sx::admin {

AuthSocket::AuthSocket(
    std::filesystem::path path,
    Authenticate authenticate,
    InitializePassword initialize_password,
    Log log,
    AuthorizePublicKey authorize_public_key,
    PublicKeyPeerAllowed public_key_peer_allowed):
    path_(std::move(path)),
    authenticate_(std::move(authenticate)),
    initialize_password_(std::move(initialize_password)),
    log_(std::move(log)),
    authorize_public_key_(std::move(authorize_public_key)),
    public_key_peer_allowed_(std::move(public_key_peer_allowed)) {}

AuthSocket::~AuthSocket() { stop(); }

// Keeps logging optional so transport tests and early startup do not require
// the global event subsystem.
void AuthSocket::report(const bool warning, const std::string_view message) const {
    if(log_) {
        log_(warning, message);
    }
}

// Validates the complete filesystem trust boundary before starting the worker;
// no thread is published when the directory or socket path is ambiguous.
bool AuthSocket::start() {
    if(worker_.joinable()) {
        return running();
    }

    const auto path = path_.string();
    const bool valid_path = path_.is_absolute() && !path.empty() &&
        path.size() < sizeof(sockaddr_un::sun_path) &&
        path.find('\0') == std::string::npos;
    if(!valid_path || !authenticate_) {
        report(true, "administrator authentication socket configuration is invalid");
        return false;
    }

    if(!secure_socket_directory(path_.parent_path())) {
        report(true, "administrator authentication socket directory is unsafe or unavailable");
        return false;
    }

    // Never replace an active or foreign filesystem entry. A stale socket may
    // be reclaimed only when it is owned by this Core identity.
    struct stat existing {};
    if(::lstat(path.c_str(), &existing) == 0) {
        const bool owned_socket = S_ISSOCK(existing.st_mode) &&
            existing.st_uid == ::geteuid();
        const bool replaceable = owned_socket && !active_socket(path);
        if(!replaceable || ::unlink(path.c_str()) != 0) {
            report(true, "administrator authentication socket path is occupied");
            return false;
        }
    }
    else if(errno != ENOENT) {
        report(true, "administrator authentication socket path cannot be inspected");
        return false;
    }

    const int listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if(listener < 0) {
        report(true, "administrator authentication socket cannot be created");
        return false;
    }

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
    const auto address_size = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + path.size() + 1U);
    // Publish the endpoint with group access for trusted Smithproxy components,
    // then remember its inode identity for safe cleanup.
    const bool bound = ::bind(
        listener, reinterpret_cast<const sockaddr*>(&address), address_size) == 0;
    const bool permissions_set = bound && ::chmod(path.c_str(), 0660) == 0;
    const bool listening = permissions_set && ::listen(listener, 16) == 0;
    struct stat published {};
    const bool published_ok = listening && ::lstat(path.c_str(), &published) == 0 &&
        S_ISSOCK(published.st_mode) && published.st_uid == ::geteuid() &&
        published.st_gid == ::getegid() && (published.st_mode & 0777) == 0660;
    if(!published_ok) {
        ::close(listener);
        if(bound) ::unlink(path.c_str());
        report(true, "administrator authentication socket cannot be published");
        return false;
    }

    socket_device_ = published.st_dev;
    socket_inode_ = published.st_ino;
    listener_.store(listener);
    stopping_.store(false);
    running_.store(true);
    worker_ = std::thread([this] { serve(); });
    return true;
}

// Wakes and joins the worker, then removes only the inode created by start().
void AuthSocket::stop() noexcept {
    stopping_.store(true);
    const int listener = listener_.exchange(-1);
    if(listener >= 0) {
        ::shutdown(listener, SHUT_RDWR);
        ::close(listener);
    }

    if(worker_.joinable()) {
        worker_.join();
    }

    running_.store(false);
    remove_owned_socket();
}

// Device/inode comparison prevents cleanup from unlinking a replacement that
// another process installed at the same pathname.
bool AuthSocket::remove_owned_socket() const noexcept {
    // Path ownership alone is insufficient: avoid unlinking a replacement
    // socket created by another process after this listener stopped.
    struct stat current {};
    if(::lstat(path_.c_str(), &current) != 0) {
        return errno == ENOENT;
    }

    const bool same_socket = S_ISSOCK(current.st_mode) &&
        current.st_dev == socket_device_ && current.st_ino == socket_inode_;
    return same_socket && ::unlink(path_.c_str()) == 0;
}

// Serially accepts short request packets; bounded socket timeouts prevent one
// local peer from monopolizing the authentication worker.
void AuthSocket::serve() noexcept {
    const int listener = listener_.load();
    while(!stopping_.load()) {
        const int client = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if(client < 0) {
            const bool retryable = errno == EINTR;
            if(retryable) {
                continue;
            }

            if(!stopping_.load()) {
                report(true, "administrator authentication socket accept failed");
            }

            break;
        }

        serve_client(client);
        ::close(client);
    }
    running_.store(false);
}

// Treats peer credentials as authoritative, validates one JSON packet, invokes
// Core authentication, and returns only the stable public result vocabulary.
void AuthSocket::serve_client(const int descriptor) noexcept {
    // Kernel peer credentials remain authoritative. Optional remote transport
    // metadata is syntax-validated and only augments the audit/throttle source.
    const bool receive_timeout_set = ::setsockopt(
        descriptor, SOL_SOCKET, SO_RCVTIMEO,
        &client_timeout, sizeof(client_timeout)) == 0;
    const bool send_timeout_set = ::setsockopt(
        descriptor, SOL_SOCKET, SO_SNDTIMEO,
        &client_timeout, sizeof(client_timeout)) == 0;
    const bool timeouts_set = receive_timeout_set && send_timeout_set;
    if(!timeouts_set) {
        return;
    }

    struct ucred peer {};
    socklen_t peer_size = sizeof(peer);
    const bool peer_known = ::getsockopt(
        descriptor, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) == 0 &&
        peer_size == sizeof(peer);
    if(!peer_known) {
        return;
    }

    // SOCK_SEQPACKET preserves one request boundary. MSG_TRUNC rejects an
    // oversized packet instead of accepting a valid-looking prefix.
    std::array<char, maximum_request_size> buffer {};
    const auto received = ::recv(descriptor, buffer.data(), buffer.size(), MSG_TRUNC);
    const bool bounded_request = received > 0 &&
        static_cast<std::size_t>(received) <= buffer.size();
    // Keep malformed and exceptional paths indistinguishable to callers.
    nlohmann::json response{{"version", protocol_version}, {"status", "invalid_request"}};
    bool valid_request = false;

    if(bounded_request) {
        try {
            auto request = nlohmann::json::parse(
                buffer.data(), buffer.data() + received);
            const bool valid_version = request.is_object() &&
                request.value("version", 0) == protocol_version;
            const bool cli_requested = request.value("purpose", std::string{}) == "cli";
            const auto operation = request.value("operation", std::string{});

            const bool authentication_request =
                valid_version && operation == "authenticate";
            const bool public_key_request =
                valid_version && operation == "authorize_public_key";
            const bool initialization_request =
                valid_version && operation == "initialize_password";
            const bool has_string_username =
                request.contains("username") && request["username"].is_string();
            const bool has_string_password =
                request.contains("password") && request["password"].is_string();

            if(authentication_request &&
               has_string_username &&
               has_string_password) {
                const auto username = request["username"].get<std::string>();
                auto& parsed_password = request["password"].get_ref<std::string&>();
                Secret password{parsed_password};
                {
                    sx::crypto::Cleanse cleanse{parsed_password};
                }

                parsed_password.clear();

                const auto source = authentication_source(request, peer);
                std::optional<CliRequestBinding> binding;
                if(cli_requested) {
                    binding = cli_request_binding(request, peer);
                }
                else {
                    binding.emplace();
                }
                auto password_input = new_password_input;
                if(cli_requested) {
                    password_input = current_password_input;
                }
                const bool valid_username = sx::validate::text_input(
                    username, login_name_input);
                const bool valid_password = sx::validate::text_input(
                    password.value, password_input);
                if(valid_username && valid_password && source && binding) {
                    valid_request = true;
                    // Use the validated ticket binding, never the audit source string.
                    // Unbound requests retain the stricter SSH policy.
                    const bool local = cli_requested && !request.contains("source") &&
                        binding->component == sx::comm::cli::HandoffComponent::local;
                    const auto transport = local ? PasswordTransport::local : PasswordTransport::ssh;
                    const auto result = authenticate_(transport, *source, username, password.value);
                    response = response_for(result);
                    if(cli_requested && result.status == LoginStatus::accepted) {
                        const auto ticket = CliTickets::instance().issue(
                            binding->component, peer.uid, binding->pid,
                            binding->proof, {result.identity});
                        if(ticket) {
                            response["cli_ticket"] = *ticket;
                        } else {
                            response = {{"version", protocol_version}, {"status", "unavailable"}};
                        }
                    }
                }
            }
            if(public_key_request && cli_requested) {
                valid_request = handle_public_key_authorization(
                    request, peer, authorize_public_key_,
                    public_key_peer_allowed_, response);
            }
            if(initialization_request &&
               has_string_username &&
               has_string_password) {
                const auto username = request["username"].get<std::string>();
                auto& parsed_password = request["password"].get_ref<std::string&>();
                Secret password{parsed_password};
                {
                    sx::crypto::Cleanse cleanse{parsed_password};
                }
                parsed_password.clear();

                const bool valid_username = sx::validate::text_input(
                    username, login_name_input);
                const bool valid_password = sx::validate::text_input(
                    password.value, new_password_input);
                if(valid_username && valid_password) {
                    valid_request = true;
                    InitialPasswordStatus status = InitialPasswordStatus::unavailable;
                    if(initialize_password_) {
                        status = initialize_password_(username, password.value);
                    }

                    response = {{"version", protocol_version}};
                    switch(status) {
                        case InitialPasswordStatus::initialized:
                            response["status"] = "password_initialized";
                            break;
                        case InitialPasswordStatus::rejected:
                            response["status"] = "rejected";
                            break;
                        case InitialPasswordStatus::unavailable:
                            response["status"] = "unavailable";
                            break;
                    }
                }
            }
        }
        catch(...) {
            valid_request = false;
        }
    }

    if(!valid_request) {
        invalid_requests_.fetch_add(1U);
    }

    {
        sx::crypto::Cleanse cleanse{buffer};
    }

    const auto payload = response.dump();
    const auto sent = ::send(descriptor, payload.data(), payload.size(), MSG_NOSIGNAL);
    (void)sent;
}

} // namespace sx::admin
