#include <service/cli/ssh_cli.hpp>
#include <service/cli/ssh_policy.hpp>
#include <service/cli/auth_socket_client.hpp>
#include <service/cli/cli_broker.hpp>
#include <service/cli/ssh_handoff.hpp>

#include <vars.hpp>
#include <utils/crypto.hpp>
#include <net/if.h>

#include <libssh/libssh.h>
#include <libssh/libssh_version.h>
#include <libssh/server.h>
#include <libssh/callbacks.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <optional>
#include <poll.h>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

namespace sx::comm::cli {

bool SshConfig::init_component_credential() {
    component_credential = RotatingComponentCredential::create();
    return static_cast<bool>(component_credential);
}

namespace {
constexpr std::size_t buffer_limit = 65536;
constexpr auto login_timeout = std::chrono::seconds(30);
constexpr auto drain_timeout = std::chrono::seconds(5);

bool retryable_io() {
    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
    const bool interrupted = errno == EINTR;
    return would_block || interrupted;
}

void close_descriptor(int &fd) {
    if(fd >= 0) {
        const int saved_errno = errno;
        ::close(fd);
        errno = saved_errno;
    }
}

// Keeps the password-change response scrubbed across the two asynchronous
// auth-socket exchanges needed to initialize and then verify the credential.
struct SecretString {
    std::string value;

    void clear() noexcept {
        if(value.empty()) return;
        {
            sx::crypto::Cleanse cleanse{value};
        }
        value.clear();
    }

    ~SecretString() { clear(); }
};

using OwnedFd = socle::raw::unique<int>;

int reject_key_password(const char *, char *, std::size_t, int, int, void *) { return -1; }

struct Bind {
    ssh_bind value = ssh_bind_new();
    ssh_key key = nullptr;
    ~Bind() {
        if(value) {
            ssh_bind_free(value);
        }
        if(key) {
            ssh_key_free(key);
        }
    }
    bool import_host_key(int fd) {
        const auto fd_path = "/proc/self/fd/" + std::to_string(fd);
        return ssh_pki_import_privkey_file(fd_path.c_str(), nullptr, reject_key_password, nullptr,
                                           &key) == SSH_OK;
    }

    bool load_native_host_key(const std::string &content) {
        const bool bounded = !content.empty() && content.size() <= 65536;
        if(!bounded) {
            errno = EINVAL;
            return false;
        }

        // Keep archive bytes off disk. Use the same libssh parser as file keys.
        OwnedFd file{::memfd_create("ssh-admin-host-key", MFD_CLOEXEC), close_descriptor};
        if(file.value < 0) {
            return false;
        }

        std::size_t offset = 0;
        while(offset < content.size()) {
            const auto written =
                ::write(file.value, content.data() + offset, content.size() - offset);
            const bool interrupted = written < 0 && errno == EINTR;
            if(interrupted) {
                continue;
            }
            if(written <= 0) {
                return false;
            }
            offset += static_cast<std::size_t>(written);
        }
        return import_host_key(file.value);
    }

    bool configure(const SshConfig &config) {
        if(!value || !config.host_key_pem || !load_native_host_key(*config.host_key_pem)) {
            return false;
        }

        if(ssh_key_type(key) != SSH_KEYTYPE_ED25519) {
            errno = EINVAL;
            return false;
        }
        // SSH_BIND_OPTIONS_IMPORT_KEY transfers ownership to the bind object.
        if(ssh_bind_options_set(value, SSH_BIND_OPTIONS_IMPORT_KEY, key) != SSH_OK) {
            return false;
        }
        key = nullptr;

        const int process_config = 0;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 2)
        constexpr const char* key_exchanges =
            "mlkem768x25519-sha256,sntrup761x25519-sha512,"
            "sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
            "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
            "ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
            "diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
            "diffie-hellman-group14-sha256";
#else
        constexpr const char* key_exchanges =
            "curve25519-sha256,curve25519-sha256@libssh.org,"
            "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
            "diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
            "diffie-hellman-group14-sha256";
#endif
        const std::array<std::pair<ssh_bind_options_e, const void *>, 6> options{
            {{SSH_BIND_OPTIONS_PROCESS_CONFIG, &process_config},
             {SSH_BIND_OPTIONS_BANNER, "OpenSSH"},
             {SSH_BIND_OPTIONS_KEY_EXCHANGE, key_exchanges},
             {SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS, "ssh-ed25519"},
             {SSH_BIND_OPTIONS_CIPHERS_C_S,
              "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com"},
             {SSH_BIND_OPTIONS_CIPHERS_S_C,
              "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com"}}};
        for(const auto &[option, value] : options) {
            if(ssh_bind_options_set(this->value, option, value) != SSH_OK) {
                return false;
            }
        }
        return true;
    }
};

int make_listener(const SshConfig &config) {
    sockaddr_storage address{};
    socklen_t length = 0;
    const unsigned port = config.port_base + config.tenant_index;
    auto *v4 = reinterpret_cast<sockaddr_in *>(&address);
    auto *v6 = reinterpret_cast<sockaddr_in6 *>(&address);
    if(::inet_pton(AF_INET, config.listen_address.c_str(), &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(static_cast<std::uint16_t>(port));
        length = sizeof(*v4);
    } else if(::inet_pton(AF_INET6, config.listen_address.c_str(), &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(static_cast<std::uint16_t>(port));
        length = sizeof(*v6);
    } else {
        errno = EINVAL;
        return -1;
    }
    OwnedFd socket{::socket(address.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0),
                   close_descriptor};
    if(socket.value < 0) {
        return -1;
    }
    int reuse = 1;
    if(::setsockopt(socket.value, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
        return -1;
    }
    if(!config.bind_interface.empty()) {
        if(config.bind_interface.size() >= IFNAMSIZ) {
            errno = ENAMETOOLONG;
            return -1;
        }

        const auto name_size = static_cast<socklen_t>(config.bind_interface.size() + 1);
        if(::setsockopt(socket.value, SOL_SOCKET, SO_BINDTODEVICE, config.bind_interface.c_str(),
                        name_size) != 0) {
            return -1;
        }
    }

    if(::bind(socket.value, reinterpret_cast<sockaddr *>(&address), length) != 0 ||
       ::listen(socket.value, 64) != 0) {
        return -1;
    }
    return socket.release();
}

std::string peer_address(const sockaddr_storage &address) {
    std::array<char, INET6_ADDRSTRLEN> text{};
    const void *bytes = nullptr;
    int family = address.ss_family;
    if(family == AF_INET) {
        bytes = &reinterpret_cast<const sockaddr_in *>(&address)->sin_addr;
    } else if(family == AF_INET6) {
        const auto &ip = reinterpret_cast<const sockaddr_in6 *>(&address)->sin6_addr;
        if(IN6_IS_ADDR_V4MAPPED(&ip)) {
            family = AF_INET;
            bytes = &ip.s6_addr[12];
        } else {
            bytes = &ip;
        }
    }

    if(!bytes || !::inet_ntop(family, bytes, text.data(), text.size())) {
        return {};
    }
    return text.data();
}

// Converts the libssh key object into the exact persisted OpenSSH form used by
// admin.cfg. Comments and authorized_keys options are intentionally excluded.
std::optional<std::string> canonical_public_key(const ssh_key key) {

    if(!key || ssh_key_is_public(key) != 1) return std::nullopt;
    const auto key_type = ssh_key_type(key);
    const bool supported_type =
        key_type == SSH_KEYTYPE_RSA ||
        key_type == SSH_KEYTYPE_ED25519 ||
        key_type == SSH_KEYTYPE_ECDSA_P256 ||
        key_type == SSH_KEYTYPE_ECDSA_P384 ||
        key_type == SSH_KEYTYPE_ECDSA_P521 ||
        key_type == SSH_KEYTYPE_SK_ECDSA ||
        key_type == SSH_KEYTYPE_SK_ED25519;
    if(!supported_type) return std::nullopt;

    const char* type = ssh_key_type_to_char(key_type);
    if(!type) return std::nullopt;

    char* encoded = nullptr;
    if(ssh_pki_export_pubkey_base64(key, &encoded) != SSH_OK || !encoded) {
        return std::nullopt;
    }
    const std::unique_ptr<char, decltype(&ssh_string_free_char)> holder(
        encoded, ssh_string_free_char);
    std::string result = std::string(type) + " " + encoded;
    if(result.size() > 3072U) return std::nullopt;
    return result;
}

struct Session {
    enum class PasswordChangeStage {
        none,
        awaiting_interactive_request,
        awaiting_interactive_response,
        initializing,
        verifying,
    };

    ssh_session ssh = ssh_new();
    ssh_channel channel = nullptr;
    ssh_event event = nullptr;
    ssh_server_callbacks_struct server_callbacks{};
    ssh_channel_callbacks_struct channel_callbacks{};
    OwnedFd core{-1, close_descriptor};
    AuthSocketClient authentication;
    ssh_message login_message = nullptr;
    PasswordChangeStage password_change_stage {PasswordChangeStage::none};
    std::string password_change_user;
    SecretString password_change_secret;
    bool handoff_confirmed = false;
    std::string handoff_reply;

    SshAdmission &admission;
    stream::SharedStats *stats;
    const SshConfig &config;
    const std::string &path;
    const std::string ip;

    const SshClock::time_point started = SshClock::now();
    SshClock::time_point closing_since{};

    SshInputFilter filter;
    std::string to_core;
    std::string to_client;
    std::size_t core_offset = 0;
    std::size_t client_offset = 0;

    bool key_exchange_done = false;
    bool authenticated = false;
    bool rejected_key = false;
    bool failure_charged = false;
    bool channel_opened = false;
    bool shell_requested = false;
    bool connecting = false;

    bool client_eof = false;
    bool core_eof = false;
    bool core_write_closed = false;

    bool exit_status_sent = false;
    bool eof_sent = false;
    bool close_sent = false;
    bool dead = false;
    bool event_added = false;

    Session(SshAdmission &guard, const SshConfig &options, const std::string &comm,
            std::string peer, stream::SharedStats *counters)
        : admission(guard), stats(counters), config(options), path(comm), ip(std::move(peer)) {}
    ~Session() {
        if(login_message) {
            ssh_message_free(login_message);
        }
        admission.release(ip);
        if(event_added) {
            ssh_event_remove_session(event, ssh);
        }
        if(channel) {
            ssh_channel_free(channel);
        }
        if(ssh) {
            ssh_free(ssh);
        }
    }

    void charge_failure() {
        admission.fail(ip, SshClock::now());
        failure_charged = true;
    }

    // Agents may offer several signed identities before a successful login.
    // Charge a failed key-only session once, without double counting passwords.
    void finish_admission(SshClock::time_point now) {
        const bool failed_keys_only = rejected_key && !authenticated && !failure_charged;
        if(failed_keys_only && !admission.blocked(ip, now)) {
            admission.fail(ip, now);
        }
    }

    void violation() {
        admission.terminal_violation(ip, SshClock::now());
        dead = true;
    }

    static Session &self(void *data) { return *static_cast<Session *>(data); }

    bool restore_event_session() {
        if(event_added) return true;
        if(ssh_event_add_session(event, ssh) != SSH_OK) return false;
        event_added = true;
        return true;
    }

    bool remove_event_session() {
        if(!event_added) return true;
        if(ssh_event_remove_session(event, ssh) != SSH_OK) return false;
        event_added = false;
        return true;
    }

    bool begin_authentication(const char* user, const char* password) {
        const auto valid = [](const char* value, std::size_t limit, bool allow_empty) {
            const auto length = value ? ::strnlen(value, limit + 1) : 0;
            return (allow_empty || length > 0) && length <= limit &&
                printable_login(std::string_view(value ? value : "", length), limit);
        };
        const bool input_ok = valid(user, 128, false) && valid(password, 1024, true);
        if(!input_ok || admission.blocked(ip, SshClock::now())) {
            charge_failure();
            return finish_authentication(false);
        }
        if(!authentication.start(
               config.auth_socket_path, user, password, config.auth_socket_uid, ip)) {
            return finish_authentication(false);
        }
        return remove_event_session();
    }

    // libssh has already verified the request signature before this function
    // forwards the canonical public key to Core for administrator authorization.
    bool begin_public_key_authorization(
        const char* user,
        const ssh_key key) {

        const auto public_key = canonical_public_key(key);
        const bool valid_user = user != nullptr && printable_login(user, 128);
        if(!valid_user || !public_key || admission.blocked(ip, SshClock::now())) {
            charge_failure();
            return finish_authentication(false);
        }
        clear_password_change();
        if(!authentication.start_public_key(
               config.auth_socket_path, user, *public_key,
               config.auth_socket_uid, ip)) {
            return finish_authentication(false);
        }
        return remove_event_session();
    }

    // A public-key probe carries no signature and grants no authority. Replying
    // PK_OK for every well-formed supported key avoids exposing account/key
    // membership; the following signed request is still authorized by Core.
    bool accept_public_key_probe(const ssh_key key) {

        const bool supported_key = canonical_public_key(key).has_value();
        int result = SSH_ERROR;
        if(supported_key) {
            result = ssh_message_auth_reply_pk_ok_simple(login_message);
        }
        else {
            result = ssh_message_reply_default(login_message);
        }
        ssh_message_free(login_message);
        login_message = nullptr;
        return result == SSH_OK;
    }

    // Advertises the only method that can collect and confirm a replacement
    // password. The issue banner remains visible when a client has disabled
    // keyboard-interactive and therefore cannot continue the required change.
    bool require_password_change(const char* user) {
        const bool valid_user = user != nullptr && printable_login(user, 128);
        if(!valid_user || !restore_event_session()) return false;

        const auto banner_text =
            "Password change required. Enable keyboard-interactive authentication to continue.";
        ssh_string banner = ssh_string_from_char(banner_text);
        if(banner == nullptr) return false;
        const bool banner_sent = ssh_send_issue_banner(ssh, banner) == SSH_OK;
        ssh_string_free(banner);
        if(!banner_sent) return false;

        password_change_user = user;
        password_change_stage = PasswordChangeStage::awaiting_interactive_request;
        const bool methods_set = ssh_message_auth_set_methods(
            login_message, SSH_AUTH_METHOD_INTERACTIVE) == SSH_OK;
        const bool rejected = methods_set &&
            ssh_message_reply_default(login_message) == SSH_OK;
        ssh_message_free(login_message);
        login_message = nullptr;
        authentication.reset();
        return rejected;
    }

    // Starts the two hidden password prompts for a user whose preceding
    // password authentication was rejected specifically for policy setup.
    bool request_new_password() {
        const char* user = ssh_message_auth_user(login_message);
        const bool matching_user = user != nullptr && password_change_user == user;
        const bool response = ssh_message_auth_kbdint_is_response(login_message) == 1;
        if(!matching_user || response) return false;

        const char* prompts[] = {
            "New password: ",
            "Confirm new password: ",
        };
        char echo[] = {0, 0};
        const int sent = ssh_message_auth_interactive_request(
            login_message,
            "Password change required",
            "Set the initial password before login.",
            2,
            prompts,
            echo);
        ssh_message_free(login_message);
        login_message = nullptr;
        if(sent != SSH_OK) return false;
        password_change_stage = PasswordChangeStage::awaiting_interactive_response;
        return true;
    }

    void clear_password_change() {
        password_change_secret.clear();
        password_change_user.clear();
        password_change_stage = PasswordChangeStage::none;
    }

    // Returns a failed password-change exchange to ordinary password login so
    // the client may start a fresh attempt without retaining partial state.
    bool reject_password_change() {
        (void)ssh_message_auth_set_methods(
            login_message, SSH_AUTH_METHOD_PASSWORD);
        charge_failure();
        clear_password_change();
        return finish_authentication(false);
    }

    // Copies the confirmed answer into guarded storage, then asks libssh to
    // overwrite its own answer buffers before the asynchronous Core request.
    bool begin_password_initialization() {
        const bool response = ssh_message_auth_kbdint_is_response(login_message) == 1;
        const int answer_count = ssh_userauth_kbdint_getnanswers(ssh);
        if(!response || answer_count != 2) {
            if(answer_count > 0) {
                (void)ssh_userauth_kbdint_setanswer(ssh, 0, "");
            }
            if(answer_count > 1) {
                (void)ssh_userauth_kbdint_setanswer(ssh, 1, "");
            }
            return reject_password_change();
        }

        const char* first = ssh_userauth_kbdint_getanswer(ssh, 0);
        const char* second = ssh_userauth_kbdint_getanswer(ssh, 1);
        std::size_t first_size = 0U;
        std::size_t second_size = 0U;
        if(first != nullptr) first_size = ::strnlen(first, 1025U);
        if(second != nullptr) second_size = ::strnlen(second, 1025U);
        const bool bounded = first_size > 0U && first_size <= 1024U &&
            second_size <= 1024U;
        const bool confirmed = bounded && first_size == second_size &&
            std::memcmp(first, second, first_size) == 0;
        if(confirmed) {
            password_change_secret.value.assign(first, first_size);
        }

        // libssh explicitly cleanses replaced answers before freeing them.
        const bool first_cleared = ssh_userauth_kbdint_setanswer(ssh, 0, "") == SSH_OK;
        const bool second_cleared = ssh_userauth_kbdint_setanswer(ssh, 1, "") == SSH_OK;
        if(!confirmed || !first_cleared || !second_cleared) {
            password_change_secret.clear();
            return reject_password_change();
        }

        const bool started = authentication.start_password_initialization(
            config.auth_socket_path,
            password_change_user.c_str(),
            password_change_secret.value.c_str(),
            config.auth_socket_uid);
        if(!started) {
            password_change_secret.clear();
            return reject_password_change();
        }
        password_change_stage = PasswordChangeStage::initializing;
        return remove_event_session();
    }

    // Verifies the newly persisted password through the normal authentication
    // operation; initialization alone is never sufficient to open a shell.
    bool verify_initialized_password() {
        const bool started = authentication.start(
            config.auth_socket_path,
            password_change_user.c_str(),
            password_change_secret.value.c_str(),
            config.auth_socket_uid,
            ip);
        password_change_secret.clear();
        if(!started) return false;
        password_change_stage = PasswordChangeStage::verifying;
        return true;
    }

    bool reject_with_methods(int methods) {
        if(!restore_event_session()) return false;
        if(ssh_message_auth_set_methods(login_message, methods) != SSH_OK) return false;
        return finish_authentication(false);
    }

    bool poll_authentication() {
        if(!login_message) {
            // In nonblocking mode messages are queued by the libssh event loop.
            login_message = ssh_message_get(ssh);
            if(!login_message) {
                return true;
            }
            if(ssh_message_type(login_message) == SSH_REQUEST_SERVICE) {
                const char* name = ssh_message_service_service(login_message);
                const bool allowed = name && std::strcmp(name, "ssh-userauth") == 0;
                const int result = allowed ? ssh_message_service_reply_success(login_message)
                                           : ssh_message_reply_default(login_message);
                ssh_message_free(login_message);
                login_message = nullptr;
                return allowed && result == SSH_OK;
            }
            const bool is_authentication_request =
                ssh_message_type(login_message) == SSH_REQUEST_AUTH;
            const int method = is_authentication_request
                ? ssh_message_subtype(login_message) : 0;
            const bool none_request = method == SSH_AUTH_METHOD_NONE;
            const bool password_request = method == SSH_AUTH_METHOD_PASSWORD;
            const bool public_key_request = method == SSH_AUTH_METHOD_PUBLICKEY;
            const bool interactive_request = method == SSH_AUTH_METHOD_INTERACTIVE;
            const bool changing_password =
                password_change_stage != PasswordChangeStage::none;
            const bool supported_request = none_request || password_request ||
                public_key_request ||
                (interactive_request && changing_password);
            if(!supported_request || authenticated) {
                ssh_message_reply_default(login_message);
                ssh_message_free(login_message);
                login_message = nullptr;
                return true;
            }
            if(none_request) {
                return reject_with_methods(
                    SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY);
            }
            if(interactive_request) {
                const bool awaiting_request = password_change_stage ==
                    PasswordChangeStage::awaiting_interactive_request;
                const bool awaiting_response = password_change_stage ==
                    PasswordChangeStage::awaiting_interactive_response;
                if(awaiting_request) return request_new_password();
                if(awaiting_response) return begin_password_initialization();
                return false;
            }
            if(public_key_request) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
                const auto state = ssh_message_auth_publickey_state(login_message);
                const auto key = ssh_message_auth_pubkey(login_message);
#pragma GCC diagnostic pop
                if(state == SSH_PUBLICKEY_STATE_NONE) {
                    return accept_public_key_probe(key);
                }
                if(state == SSH_PUBLICKEY_STATE_VALID) {
                    return begin_public_key_authorization(
                        ssh_message_auth_user(login_message), key);
                }

                // Reject every unrecognized or invalid state. Only libssh's
                // explicit signature-valid result may reach Core authorization.
                charge_failure();
                return finish_authentication(false);
            }
            const char* user = ssh_message_auth_user(login_message);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
            const char* password = ssh_message_auth_password(login_message);
#pragma GCC diagnostic pop
            return begin_authentication(user, password);
        }

        const auto result = authentication.poll();
        if(result == AuthSocketClient::State::pending) {
            return true;
        }
        if(result == AuthSocketClient::State::password_change_required) {
            const char* user = ssh_message_auth_user(login_message);
            return require_password_change(user);
        }
        if(password_change_stage == PasswordChangeStage::initializing) {
            if(result == AuthSocketClient::State::password_initialized) {
                return verify_initialized_password();
            }
            charge_failure();
            clear_password_change();
            return finish_authentication(false);
        }
        const bool rejected = result == AuthSocketClient::State::rejected;
        const bool throttled = result == AuthSocketClient::State::throttled;
        const bool signed_key = ssh_message_subtype(login_message) == SSH_AUTH_METHOD_PUBLICKEY;
        if(rejected && signed_key) {
            rejected_key = true;
        } else if(rejected || throttled) {
            // Keep password failures and Core rate limiting immediate.
            charge_failure();
        }
        const bool accepted = result == AuthSocketClient::State::accepted;
        if(password_change_stage == PasswordChangeStage::verifying) {
            clear_password_change();
        }
        return finish_authentication(accepted);
    }

    bool finish_authentication(bool accepted) {
        if(!restore_event_session()) return false;
        const int result = accepted ? ssh_message_auth_reply_success(login_message, 0)
                                    : ssh_message_reply_default(login_message);
        ssh_message_free(login_message);
        login_message = nullptr;
        authenticated = accepted && result == SSH_OK;
        if(!authenticated) authentication.reset();
        if(authenticated && ssh_set_server_callbacks(ssh, &server_callbacks) != SSH_OK) {
            return false;
        }
        return result == SSH_OK;
    }

    static int service(ssh_session, const char *name, void *) {
        return name && std::strcmp(name, "ssh-userauth") == 0 ? 0 : -1;
    }

    static ssh_channel open_channel(ssh_session ssh, void *data) {
        auto &s = self(data);
        const bool allowed = s.authenticated && !s.channel_opened && !s.dead;
        if(!allowed) {
            return nullptr;
        }
        s.channel = ssh_channel_new(ssh);
        if(!s.channel) {
            return nullptr;
        }
        s.channel_opened = true;
        s.channel_callbacks.userdata = &s;
        s.channel_callbacks.channel_pty_request_function = pty;
        s.channel_callbacks.channel_shell_request_function = shell;
        s.channel_callbacks.channel_pty_window_change_function = resize;
        ssh_callbacks_init(&s.channel_callbacks);
        if(ssh_set_channel_callbacks(s.channel, &s.channel_callbacks) != SSH_OK) {
            s.dead = true;
            return nullptr;
        }

        return s.channel;
    }

    static int pty(ssh_session, ssh_channel, const char *term, int width, int height, int, int,
                   void *data) {
        auto &s = self(data);
        const bool dimensions_ok = width > 0 && width <= 4096 && height > 0 && height <= 4096;
        const bool terminal_ok = term && printable_login(term, 64);
        return !s.shell_requested && dimensions_ok && terminal_ok ? 0 : -1;
    }

    static int resize(ssh_session, ssh_channel, int width, int height, int, int, void *) {
        // SocketEditor currently uses line redraws, not terminal geometry.
        return width > 0 && width <= 4096 && height > 0 && height <= 4096 ? 0 : -1;
    }

    static int shell(ssh_session, ssh_channel, void *data) {
        auto &s = self(data);
        if(s.shell_requested || s.dead) {
            return 1;
        }
        s.shell_requested = true;
        return 0;
    }

    bool attach(ssh_bind bind, int fd, ssh_event shared_event) {
        if(!ssh) {
            ::close(fd);
            return false;
        }
        // libssh owns fd after successful acceptance; close explicitly on failure.
        if(ssh_bind_accept_fd(bind, ssh, fd) != SSH_OK) {
            ::close(fd);
            return false;
        }
        ssh_set_blocking(ssh, 0);
        const char *compression = "none";
        if(ssh_options_set(ssh, SSH_OPTIONS_COMPRESSION_C_S, compression) != SSH_OK ||
           ssh_options_set(ssh, SSH_OPTIONS_COMPRESSION_S_C, compression) != SSH_OK) {
            return false;
        }
        server_callbacks.userdata = this;

        server_callbacks.service_request_function = service;
        server_callbacks.channel_open_request_session_function = open_channel;
        ssh_callbacks_init(&server_callbacks);
        // Keep authentication messages queued until Core answers. Installing
        // server callbacks here would make libssh reject unhandled auth messages.
        ssh_set_auth_methods(
            ssh,
            SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_INTERACTIVE |
            SSH_AUTH_METHOD_PUBLICKEY);
        const int result = ssh_handle_key_exchange(ssh);
        key_exchange_done = result == SSH_OK;
        if(!key_exchange_done && result != SSH_AGAIN) {
            return false;
        }
        event = shared_event;
        if(ssh_event_add_session(event, ssh) != SSH_OK) {
            return false;
        }
        event_added = true;
        return true;
    }

    bool connect_core() {
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        const bool abstract = !path.empty() && path.front() == '@';
        const bool path_ok = !path.empty() && path.size() < sizeof(address.sun_path);
        if(!path_ok) {
            return false;
        }
        socklen_t length;
        if(abstract) {
            std::memcpy(address.sun_path + 1, path.data() + 1, path.size() - 1);
            length = offsetof(sockaddr_un, sun_path) + path.size();
        } else {
            std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
            length = offsetof(sockaddr_un, sun_path) + path.size() + 1;
        }

        core.value = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if(core.value < 0) {
            return false;
        }
        const int result = ::connect(core.value, reinterpret_cast<sockaddr *>(&address), length);
        connecting = result < 0 && errno == EINPROGRESS;
        if(result < 0 && !connecting) {
            return false;
        }
        if(!config.component_credential) return false;
        const auto proof = config.component_credential->current();
        if(!proof) return false;
        to_core.assign(ssh_handoff_magic.data(), ssh_handoff_magic.size());
        to_core += *proof;
        to_core += authentication.ticket;
        authentication.reset();
        return true;
    }

    bool read_client(SshClock::time_point now) {
        std::array<char, 16384> buffer{};
        const bool input_drained = core_offset == to_core.size();
        if(input_drained && !client_eof && !core_eof) {
            to_core.clear();
            core_offset = 0;
            // Client extended data (stderr) is not CLI input.
            const int extended =
                ssh_channel_read_nonblocking(channel, buffer.data(), buffer.size(), 1);
            if(extended > 0) {
                violation();
                return false;
            }
            if(extended == SSH_ERROR) {
                return false;
            }
            const int count =
                ssh_channel_read_nonblocking(channel, buffer.data(), buffer.size(), 0);
            if(count == SSH_ERROR) {
                return false;
            }
            if(count > 0 && !filter.append(std::string_view(buffer.data(), count), to_core, now)) {
                violation();
                return false;
            }

            client_eof = ssh_channel_is_eof(channel);
            if(client_eof && filter.pending()) {
                violation();
                return false;
            }
        }

        return true;
    }

    bool write_core(SshClock::time_point now) {
        if(core_offset < to_core.size()) {
            const auto count = ::send(core.value, to_core.data() + core_offset,
                                      to_core.size() - core_offset, MSG_NOSIGNAL);
            if(count > 0) {
                core_offset += static_cast<std::size_t>(count);
            } else if(count == 0 || !retryable_io()) {
                return false;
            }
        }

        if(client_eof && core_offset == to_core.size() && !core_write_closed) {
            ::shutdown(core.value, SHUT_WR);
            core_write_closed = true;
            closing_since = now;
        }

        return true;
    }

    bool read_core(SshClock::time_point now) {
        std::array<char, 16384> buffer{};
        if(client_offset == to_client.size() && !core_eof) {
            to_client.clear();
            client_offset = 0;
            const auto count = ::recv(core.value, buffer.data(), buffer.size(), MSG_DONTWAIT);
            if(count > 0) {
                to_client.assign(buffer.data(), static_cast<std::size_t>(count));
            } else if(count == 0) {
                core_eof = true;
                closing_since = now;
            } else if(!retryable_io()) {
                return false;
            }
        }

        return true;
    }

    bool write_client() {
        if(client_offset < to_client.size()) {
            const int count = ssh_channel_write(channel, to_client.data() + client_offset,
                                                to_client.size() - client_offset);
            if(count == SSH_ERROR) {
                return false;
            }
            if(count > 0) {
                client_offset += static_cast<std::size_t>(count);
            }
        }

        return true;
    }

    bool finish_channel() {
        // Drain encrypted output before freeing the session.
        if(!exit_status_sent) {
            const int result = ssh_channel_request_send_exit_status(channel, 0);
            if(result == SSH_ERROR) {
                return false;
            }
            if(result != SSH_OK) {
                return true;
            }
            exit_status_sent = true;
        }

        if(!eof_sent) {
            const int result = ssh_channel_send_eof(channel);
            if(result == SSH_ERROR) {
                return false;
            }
            if(result != SSH_OK) {
                return true;
            }
            eof_sent = true;
        }

        if(!close_sent) {
            const int result = ssh_channel_close(channel);
            if(result == SSH_ERROR) {
                return false;
            }
            if(result != SSH_OK) {
                return true;
            }
            close_sent = true;
        }

        const bool output_pending = ssh_get_status(ssh) & SSH_WRITE_PENDING;
        return output_pending;
    }

    bool finish_core_connect(SshClock::time_point now) {
        if(connecting) {
            pollfd descriptor{core.value, POLLOUT, 0};
            const int ready = ::poll(&descriptor, 1, 0);
            if(ready < 0 && !retryable_io()) {
                return false;
            }
            if(ready <= 0) {
                return now - started < login_timeout;
            }
            int error = 0;
            socklen_t size = sizeof(error);
            if(::getsockopt(core.value, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0) {
                return false;
            }
            connecting = false;
        }

        return true;
    }

    bool pump(SshClock::time_point now) {
        if(dead || admission.blocked(ip, now)) {
            return false;
        }
        if(!shell_requested && now - started >= login_timeout) {
            return false;
        }
        if(filter.expired(now)) {
            violation();
            return false;
        }
        if(!key_exchange_done) {
            const int result = ssh_handle_key_exchange(ssh);
            if(result == SSH_ERROR) {
                return false;
            }
            key_exchange_done = result == SSH_OK;
            if(!key_exchange_done) {
                return true;
            }
        }

        if(!ssh_is_connected(ssh)) {
            return false;
        }
        if(!authenticated && !poll_authentication()) {
            return false;
        }
        if(!shell_requested) {
            return true;
        }
        if(core.value < 0 && !connect_core()) {
            return false;
        }
        if(!finish_core_connect(now)) {
            return false;
        }
        if(connecting) {
            return true;
        }

        if(!handoff_confirmed) {
            if(now - started >= login_timeout || !write_core(now)) {
                return false;
            }
            std::array<char, 8> reply{};
            const auto count = ::recv(core.value, reply.data(),
                handoff_ack.size() - handoff_reply.size(), MSG_DONTWAIT);
            if(count > 0) {
                handoff_reply.append(reply.data(), static_cast<std::size_t>(count));
                if(handoff_ack.substr(0, handoff_reply.size()) != handoff_reply) {
                    return false;
                }
                handoff_confirmed = handoff_reply == handoff_ack;
            } else if(count == 0 || !retryable_io()) {
                return false;
            }
            if(!handoff_confirmed) {
                return true;
            }
        }

        const bool channel_closed = ssh_channel_is_closed(channel);
        if(channel_closed && !core_eof) {
            return false;
        }

        if(!read_client(now) || !write_core(now)) {
            return false;
        }
        if(!read_core(now) || !write_client()) {
            return false;
        }

        const bool draining = closing_since != SshClock::time_point{};
        const bool drain_expired = draining && now - closing_since >= drain_timeout;
        if(drain_expired) {
            return false;
        }

        const bool output_drained = client_offset == to_client.size();
        if(core_eof && output_drained) {
            return finish_channel();
        }

        return to_core.size() <= buffer_limit && to_client.size() <= buffer_limit;
    }
};
using Sessions = std::vector<std::unique_ptr<Session>>;

int accept_clients(int listener, ssh_bind bind, ssh_event event, const SshConfig &config,
                   const std::string &comm_path, SshAdmission &admission, Sessions &sessions,
                   stream::SharedStats *stats) {
    // Limit accept work per iteration so a connection flood cannot starve sessions.
    for(unsigned accepted = 0; accepted < 16; ++accepted) {
        sockaddr_storage peer{};
        socklen_t length = sizeof(peer);
        OwnedFd client{::accept4(listener, reinterpret_cast<sockaddr *>(&peer), &length,
                                 SOCK_CLOEXEC | SOCK_NONBLOCK),
                       close_descriptor};
        if(client.value < 0) {
            if(retryable_io()) {
                break;
            }
            return -1;
        }

        const auto ip = peer_address(peer);
        const auto now = SshClock::now();
        const auto per_ip = std::count_if(sessions.begin(), sessions.end(),
                                          [&](const auto &session) { return session->ip == ip; });
        const bool full = sessions.size() >= config.max_sessions ||
                          static_cast<std::size_t>(per_ip) >= config.max_sessions_per_ip;
        if(ip.empty() || full || !admission.admit(ip, now)) {
            continue;
        }
        std::unique_ptr<Session> session;
        try {
            session = std::make_unique<Session>(admission, config, comm_path, ip, stats);
        } catch(...) {
            admission.release(ip);
            ++stream::exception_counters(stats).ssh_session_failed;
            return static_cast<int>(stream::Failure::ssh_session);
        }

        const int fd = client.release();
        if(session->attach(bind, fd, event)) {
            sessions.push_back(std::move(session));
        } else {
            ::syslog(LOG_DEBUG, "SSH CLI tenant=%u peer=%s: SSH setup rejected",
                     config.tenant_index, ip.c_str());
        }
    }

    return 0;
}

int wait_for_activity(int listener, ssh_event event, bool idle) {
    if(idle) {
        pollfd descriptor{listener, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, 20);
        if(ready < 0 && !retryable_io()) {
            return -1;
        }
    } else {
        // A peer's protocol/socket error belongs to that session, not to
        // the listener or to other clients. pump() reaps failed sessions.
        (void)ssh_event_dopoll(event, 20);
    }

    return 0;
}

void reap_sessions(Sessions &sessions) {
    const auto now = SshClock::now();
    for(auto it = sessions.begin(); it != sessions.end();) {
        bool alive = false;
        try {
            alive = (*it)->pump(now);
        } catch(...) {
            ++stream::exception_counters((*it)->stats).ssh_authentication_failed;
        }
        if(!alive) {
            (*it)->finish_admission(now);
            it = sessions.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace

int run_ssh_listener(const SshConfig &config, const std::string &comm_path,
                     const std::atomic<bool> &stop, stream::SharedStats *stats) {
    const bool port_ok = config.port_base > 0 && config.port_base <= 65535 &&
                         config.tenant_index <= 65535 - config.port_base;
    const bool limits_ok = config.max_sessions > 0 && config.max_sessions <= 1024 &&
                           config.max_sessions_per_ip > 0 &&
                           config.max_sessions_per_ip <= config.max_sessions;
    if(!port_ok || !limits_ok || !config.host_key_pem || comm_path.empty() || config.auth_socket_path.empty()) {
        errno = EINVAL;
        return -1;
    }
    Bind bind;
    if(!bind.configure(config)) {
        ::syslog(LOG_ERR, "SSH CLI configuration failed: %s",
                 bind.value ? ssh_get_error(bind.value) : "allocation failed");
        return -1;
    }

    OwnedFd listener{make_listener(config), close_descriptor};
    if(listener.value < 0) {
        return -1;
    }
    struct Event {
        ssh_event value = ssh_event_new();
        ~Event() {
            if(value) {
                ssh_event_free(value);
            }
        }
    } event;
    if(!event.value) {
        return -1;
    }
    SshAdmission admission([&config, stats](const std::string_view address,
                                           const std::string_view reason) {
        ::syslog(LOG_NOTICE,
                 "SSH CLI tenant=%u peer=%.*s: banned for 180 seconds (%.*s)",
                 config.tenant_index,
                 static_cast<int>(address.size()), address.data(),
                 static_cast<int>(reason.size()), reason.data());
        stream::publish_ssh_ban_event(stats, address, reason);
    });
    Sessions sessions;
    sessions.reserve(config.max_sessions);
    while(!stop.load(std::memory_order_relaxed)) {
        const int accepted = accept_clients(listener.value, bind.value, event.value, config,
                                            comm_path, admission, sessions, stats);
        if(accepted != 0) {
            return accepted;
        }

        if(wait_for_activity(listener.value, event.value, sessions.empty()) != 0) {
            return -1;
        }

        reap_sessions(sessions);

        const auto snapshot = admission.snapshot(SshClock::now());
        stream::SshAdmissionStats diagnostics;
        diagnostics.tracked_addresses = snapshot.tracked_addresses;
        diagnostics.active_sessions = snapshot.active_sessions;
        diagnostics.recent_failures = snapshot.recent_failures;
        diagnostics.total_failures = snapshot.total_failures;
        diagnostics.bans_started = snapshot.bans_started;
        diagnostics.banned_rejections = snapshot.banned_rejections;
        diagnostics.terminal_violations = snapshot.terminal_violations;
        diagnostics.bans.reserve(snapshot.bans.size());
        for(const auto& ban : snapshot.bans) {
            diagnostics.bans.push_back({
                ban.address,
                static_cast<std::uint64_t>(std::max<std::int64_t>(
                    0, ban.remaining.count()))});
        }
        stream::publish_ssh_admission(stats, diagnostics);
    }
    return 0;
}
} // namespace sx::comm::cli
