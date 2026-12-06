#include "local_console.hpp"

#include "auth_socket_client.hpp"
#include "ssh_handoff.hpp"
#include <utils/crypto.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <optional>
#include <poll.h>
#include <signal.h>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <thread>
#include <unistd.h>

namespace {

constexpr int handoff_timeout_ms = 3000;
volatile sig_atomic_t interrupted = 0;

void request_stop(int) { interrupted = 1; }

class OwnedFd {
public:
    explicit OwnedFd(int value = -1): value_(value) {}
    ~OwnedFd() { if(value_ >= 0) ::close(value_); }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    int get() const { return value_; }

private:
    int value_;
};

class SignalHandlers {
public:
    SignalHandlers() {
        interrupted = 0;
        struct sigaction action {};
        action.sa_handler = request_stop;
        ::sigemptyset(&action.sa_mask);
        installed_int_ = ::sigaction(SIGINT, &action, &previous_int_) == 0;
        if(!installed_int_) return;
        installed_term_ = ::sigaction(SIGTERM, &action, &previous_term_) == 0;
        if(!installed_term_) return;
        installed_hup_ = ::sigaction(SIGHUP, &action, &previous_hup_) == 0;
        if(!installed_hup_) return;
        installed_quit_ = ::sigaction(SIGQUIT, &action, &previous_quit_) == 0;
        if(!installed_quit_) return;
        installed_tstp_ = ::sigaction(SIGTSTP, &action, &previous_tstp_) == 0;
    }
    ~SignalHandlers() {
        if(installed_int_) ::sigaction(SIGINT, &previous_int_, nullptr);
        if(installed_term_) ::sigaction(SIGTERM, &previous_term_, nullptr);
        if(installed_hup_) ::sigaction(SIGHUP, &previous_hup_, nullptr);
        if(installed_quit_) ::sigaction(SIGQUIT, &previous_quit_, nullptr);
        if(installed_tstp_) ::sigaction(SIGTSTP, &previous_tstp_, nullptr);
    }
    bool installed() const { return installed_tstp_; }

private:
    bool installed_int_ {false};
    bool installed_term_ {false};
    bool installed_hup_ {false};
    bool installed_quit_ {false};
    bool installed_tstp_ {false};
    struct sigaction previous_int_ {};
    struct sigaction previous_term_ {};
    struct sigaction previous_hup_ {};
    struct sigaction previous_quit_ {};
    struct sigaction previous_tstp_ {};
};

class TerminalState {
public:
    explicit TerminalState(int fd): fd_(fd) {
        available_ = ::tcgetattr(fd_, &original_) == 0;
    }
    ~TerminalState() { restore(); }
    bool available() const { return available_; }

    bool echo(bool enabled) {
        if(!available_) return false;
        auto value = original_;
        if(enabled) value.c_lflag |= ECHO;
        else value.c_lflag &= static_cast<tcflag_t>(~ECHO);
        return ::tcsetattr(fd_, TCSAFLUSH, &value) == 0;
    }

    bool raw() {
        if(!available_) return false;
        auto value = original_;
        ::cfmakeraw(&value);
        value.c_lflag |= ISIG;
        return ::tcsetattr(fd_, TCSAFLUSH, &value) == 0;
    }

    void restore() noexcept {
        if(available_) {
            (void)::tcsetattr(fd_, TCSAFLUSH, &original_);
        }
    }

private:
    int fd_ {-1};
    bool available_ {false};
    termios original_ {};
};

struct SecretString {
    std::string value;
    void clear() noexcept {
        if(!value.empty()) OPENSSL_cleanse(value.data(), value.size());
        value.clear();
    }
    ~SecretString() { clear(); }
};

bool write_terminal(int fd, std::string_view text) {
    std::size_t offset = 0;
    while(offset < text.size()) {
        const auto count = ::write(fd, text.data() + offset, text.size() - offset);
        if(count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }
        if(count < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::optional<std::string> read_line(
    int fd,
    TerminalState& terminal,
    std::string_view prompt,
    bool echo,
    std::size_t maximum,
    bool allow_empty = false) {
    if(!write_terminal(fd, prompt)) return std::nullopt;
    if(!echo && !terminal.echo(false)) return std::nullopt;

    SecretString secret;
    std::string ordinary;
    auto& result = echo ? ordinary : secret.value;
    bool complete = false;
    while(!interrupted && result.size() <= maximum) {
        char character = 0;
        const auto count = ::read(fd, &character, 1);
        if(count < 0 && errno == EINTR) continue;
        if(count <= 0) break;
        if(character == '\n' || character == '\r') {
            complete = true;
            break;
        }
        result.push_back(character);
    }

    if(!echo) {
        terminal.restore();
        (void)write_terminal(fd, "\n");
    }
    if(!complete || (!allow_empty && result.empty()) || result.size() > maximum) {
        return std::nullopt;
    }
    if(echo) return ordinary;
    return std::move(secret.value);
}

// Presents bounded line prompts through the already verified controlling
// terminal without exposing its descriptor and terminal-state pair to callers.
class ConsoleInput {
public:
    ConsoleInput(int fd, TerminalState& terminal): fd_(fd), terminal_(terminal) {}

    std::optional<std::string> read(
        std::string_view prompt,
        bool echo,
        std::size_t maximum,
        bool allow_empty = false) {
        return read_line(fd_, terminal_, prompt, echo, maximum, allow_empty);
    }

private:
    int fd_;
    TerminalState& terminal_;
};

bool printable_username(std::string_view value) {
    return !value.empty() && value.size() <= 128U &&
        std::all_of(value.begin(), value.end(), [](unsigned char ch) {
            return ch >= 0x21U && ch <= 0x7eU;
        });
}

std::optional<std::string> random_proof() {
    std::array<unsigned char, 32> bytes {};
    std::size_t offset = 0;
    while(offset < bytes.size()) {
        const auto count = ::getrandom(bytes.data() + offset, bytes.size() - offset, 0);
        if(count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }
        if(count < 0 && errno == EINTR) continue;
        return std::nullopt;
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2U);
    for(const auto byte : bytes) {
        result += hex[byte >> 4U];
        result += hex[byte & 15U];
    }
    OPENSSL_cleanse(bytes.data(), bytes.size());
    return result;
}

std::optional<uid_t> socket_owner(const std::filesystem::path& path) {
    struct stat metadata {};
    const bool loaded = ::lstat(path.c_str(), &metadata) == 0;
    const bool protected_socket = loaded && S_ISSOCK(metadata.st_mode) &&
        (metadata.st_mode & 0007) == 0;
    return protected_socket ? std::optional<uid_t>(metadata.st_uid) : std::nullopt;
}

int connect_unix(
    const std::filesystem::path& path,
    uid_t expected_owner,
    int timeout_ms) {
    sockaddr_un address {};
    const auto text = path.string();
    const bool valid_path = path.is_absolute() && !text.empty() &&
        text.size() < sizeof(address.sun_path) && text.find('\0') == std::string::npos;
    if(!valid_path) {
        errno = EINVAL;
        return -1;
    }

    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, text.c_str(), text.size() + 1U);
    OwnedFd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if(socket.get() < 0) return -1;

    const auto address_size = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + text.size() + 1U);
    const int connected = ::connect(
        socket.get(), reinterpret_cast<const sockaddr*>(&address), address_size);
    if(connected != 0 && errno != EINPROGRESS) return -1;
    if(connected != 0) {
        pollfd descriptor {socket.get(), POLLOUT, 0};
        int ready = 0;
        do {
            ready = ::poll(&descriptor, 1, timeout_ms);
        } while(ready < 0 && errno == EINTR && !interrupted);
        if(ready <= 0 || !(descriptor.revents & POLLOUT)) {
            if(ready == 0) errno = ETIMEDOUT;
            return -1;
        }
        int error = 0;
        socklen_t error_size = sizeof(error);
        if(::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, &error, &error_size) != 0 ||
           error != 0) {
            if(error != 0) errno = error;
            return -1;
        }
    }

    ucred peer {};
    socklen_t peer_size = sizeof(peer);
    const bool peer_known = ::getsockopt(
        socket.get(), SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) == 0 &&
        peer_size == sizeof(peer);
    if(!peer_known || peer.uid != expected_owner) {
        errno = EPERM;
        return -1;
    }
    return ::fcntl(socket.get(), F_DUPFD_CLOEXEC, 0);
}

// Owns the stable identity and trusted endpoint for one local login attempt.
// Callers select a protocol operation without repeatedly assembling its socket
// path, UID, username and handoff binding.
class LocalAuthSession {
public:
    using State = sx::comm::cli::AuthSocketClient::State;

    LocalAuthSession(
        std::string path,
        std::string username,
        uid_t owner,
        const SecretString& proof):
        path_(std::move(path)),
        username_(std::move(username)),
        owner_(owner),
        proof_(proof) {}

    State authenticate(const SecretString& password) {
        const bool started = client_.start(
            path_,
            username_.c_str(),
            password.value.c_str(),
            owner_,
            {},
            proof_.value);
        if(!started) return State::unavailable;
        return wait();
    }

    State initialize_password(const SecretString& password) {
        const bool started = client_.start_password_initialization(
            path_, username_.c_str(), password.value.c_str(), owner_);
        if(!started) return State::unavailable;
        return wait();
    }

    std::string take_ticket() {
        auto ticket = std::move(client_.ticket);
        client_.ticket.clear();
        return ticket;
    }

private:
    State wait() {
        while(!interrupted) {
            const auto state = client_.poll();
            if(state != State::pending) return state;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return State::unavailable;
    }

    sx::comm::cli::AuthSocketClient client_;
    std::string path_;
    std::string username_;
    uid_t owner_;
    const SecretString& proof_;
};

// Collects and confirms the first usable password, persists it through Core's
// one-time transaction, and returns it for an ordinary authentication retry.
bool initialize_admin_password(
    ConsoleInput& input,
    LocalAuthSession& authentication,
    SecretString& secret) {
    auto password = input.read("New password: ", false, 1024);
    if(!password) {
        std::cerr << "smithproxy-cli: new password input was interrupted\n";
        return false;
    }
    SecretString candidate{std::move(*password)};

    auto confirmation = input.read("Confirm new password: ", false, 1024);
    if(!confirmation) {
        std::cerr << "smithproxy-cli: password confirmation was interrupted\n";
        return false;
    }
    SecretString repeated{std::move(*confirmation)};
    if(candidate.value != repeated.value) {
        std::cerr << "smithproxy-cli: passwords do not match\n";
        return false;
    }
    repeated.clear();

    const auto state = authentication.initialize_password(candidate);
    if(state != LocalAuthSession::State::password_initialized) {
        std::cerr << "smithproxy-cli: initial password was rejected\n";
        return false;
    }

    secret.clear();
    secret.value.swap(candidate.value);
    return true;
}

int relay_terminal(int terminal_fd, int socket_fd) {
    struct Direction {
        int source;
        int destination;
        bool destination_is_socket;
        std::array<char, 16384> data {};
        std::size_t size {0};
        std::size_t offset {0};
        bool eof {false};
    };
    Direction directions[2] {
        {terminal_fd, socket_fd, true},
        {socket_fd, terminal_fd, false},
    };
    for(const int fd : {terminal_fd, socket_fd}) {
        const int flags = ::fcntl(fd, F_GETFL);
        if(flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return -1;
    }

    while(!interrupted) {
        const bool drained = directions[0].size == directions[0].offset &&
            directions[1].size == directions[1].offset;
        if(directions[1].eof && drained) return 0;

        pollfd descriptors[2] {{terminal_fd, 0, 0}, {socket_fd, 0, 0}};
        for(unsigned index = 0; index < 2; ++index) {
            auto& direction = directions[index];
            const bool buffer_empty = direction.size == direction.offset;
            if(!direction.eof && buffer_empty) descriptors[index].events |= POLLIN;
            if(!buffer_empty) descriptors[1U - index].events |= POLLOUT;
        }

        int ready = 0;
        do {
            ready = ::poll(descriptors, 2, 250);
        } while(ready < 0 && errno == EINTR && !interrupted);
        if(ready < 0) return -1;
        if(ready == 0) continue;

        const bool invalid_terminal = descriptors[0].revents & POLLNVAL;
        const bool invalid_socket = descriptors[1].revents & POLLNVAL;
        const bool socket_error = descriptors[1].revents & POLLERR;
        if(invalid_terminal || invalid_socket || socket_error) return -1;

        for(unsigned index = 0; index < 2; ++index) {
            auto& direction = directions[index];
            const bool hung_up = descriptors[index].revents & POLLHUP;
            const bool read_ready = descriptors[index].revents & POLLIN;
            const bool buffer_empty = direction.size == direction.offset;
            if(!direction.eof && buffer_empty && (read_ready || hung_up)) {
                const auto count = ::read(
                    direction.source, direction.data.data(), direction.data.size());
                if(count > 0) {
                    direction.size = static_cast<std::size_t>(count);
                    direction.offset = 0;
                }
                else if(count == 0) {
                    direction.eof = true;
                    if(direction.destination_is_socket) {
                        (void)::shutdown(direction.destination, SHUT_WR);
                    }
                    else {
                        directions[0].eof = true;
                    }
                }
                else {
                    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
                    const bool retryable = would_block || errno == EINTR;
                    if(!retryable) return -1;
                }
            }

            const bool write_ready = descriptors[1U - index].revents & POLLOUT;
            const bool pending = direction.size > direction.offset;
            if(write_ready && pending) {
                const auto count = direction.destination_is_socket
                    ? ::send(direction.destination,
                             direction.data.data() + direction.offset,
                             direction.size - direction.offset, MSG_NOSIGNAL)
                    : ::write(direction.destination,
                              direction.data.data() + direction.offset,
                              direction.size - direction.offset);
                if(count > 0) {
                    direction.offset += static_cast<std::size_t>(count);
                }
                else if(count == 0) {
                    errno = EPIPE;
                    return -1;
                }
                else {
                    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
                    const bool retryable = would_block || errno == EINTR;
                    if(!retryable) return -1;
                }
            }
        }
    }
    errno = EINTR;
    return -1;
}

} // namespace

namespace sx::comm::cli {

LocalConsolePaths local_console_paths(const unsigned tenant_index) {
    auto auth = std::filesystem::path("/run/smithproxy");
    if(tenant_index != 0U) auth /= "tenant-" + std::to_string(tenant_index);
    auth /= "admin-auth.sock";

    auto cli = std::filesystem::path("/run");
    cli /= tenant_index == 0U
        ? "smithproxy-cli.sock"
        : "smithproxy-cli-tenant-" + std::to_string(tenant_index) + ".sock";
    return {std::move(auth), std::move(cli)};
}

int run_local_console(LocalConsoleOptions options) {
    SignalHandlers signals;
    if(!signals.installed()) {
        std::cerr << "smithproxy-cli: cannot install signal handlers\n";
        return 1;
    }

    OwnedFd opened_terminal(options.terminal_fd < 0
        ? ::open("/dev/tty", O_RDWR | O_CLOEXEC)
        : -1);
    const int terminal_fd = options.terminal_fd >= 0
        ? options.terminal_fd : opened_terminal.get();
    if(terminal_fd < 0) {
        std::cerr << "smithproxy-cli: a controlling terminal is required\n";
        return 1;
    }
    TerminalState terminal(terminal_fd);
    if(!terminal.available()) {
        std::cerr << "smithproxy-cli: cannot read terminal state\n";
        return 1;
    }
    ConsoleInput input(terminal_fd, terminal);

    auto username = options.username;
    if(!username) username = input.read("Username: ", true, 128);
    if(!username || !printable_username(*username)) {
        std::cerr << "smithproxy-cli: invalid administrator username\n";
        return 1;
    }

    const auto auth_owner = socket_owner(options.auth_socket_path);
    const auto cli_owner = socket_owner(options.cli_socket_path);
    if(!auth_owner || !cli_owner || *auth_owner != *cli_owner) {
        std::cerr << "smithproxy-cli: protected Smithproxy sockets are unavailable\n";
        return 1;
    }

    auto generated_proof = random_proof();
    if(!generated_proof) {
        std::cerr << "smithproxy-cli: cannot generate a handoff proof\n";
        return 1;
    }
    SecretString proof{std::move(*generated_proof)};

    const auto auth_path = options.auth_socket_path.string();
    LocalAuthSession authentication(
        auth_path, *username, *auth_owner, proof);
    using State = LocalAuthSession::State;
    auto password = input.read("Password: ", false, 1024, true);
    if(!password) {
        std::cerr << "smithproxy-cli: password input was interrupted\n";
        return 1;
    }
    SecretString secret{std::move(*password)};
    auto state = authentication.authenticate(secret);

    if(state == State::password_change_required) {
        secret.clear();
        const bool initialized = initialize_admin_password(
            input,
            authentication,
            secret);
        if(!initialized) return 1;

        state = authentication.authenticate(secret);
    }

    if(state == State::throttled) {
        std::cerr << "smithproxy-cli: authentication throttled; retry later\n";
        return 1;
    }
    if(state != State::accepted) {
        std::cerr << "smithproxy-cli: administrator authentication rejected\n";
        return 1;
    }

    SecretString ticket{authentication.take_ticket()};
    OwnedFd cli(connect_unix(options.cli_socket_path, *cli_owner, handoff_timeout_ms));
    if(cli.get() < 0) {
        std::cerr << "smithproxy-cli: cannot connect to the protected CLI socket\n";
        return 1;
    }

    SecretString preamble;
    preamble.value.assign(local_handoff_magic.data(), local_handoff_magic.size());
    preamble.value.append(proof.value);
    preamble.value.append(ticket.value);
    const bool handoff_sent = send_exact(
        cli.get(), preamble.value.data(), preamble.value.size(), handoff_timeout_ms);
    if(!handoff_sent) {
        std::cerr << "smithproxy-cli: local CLI handoff failed\n";
        return 1;
    }
    preamble.clear();
    proof.clear();
    ticket.clear();

    std::array<char, handoff_ack.size()> acknowledgement {};
    const bool acknowledged = receive_exact(
        cli.get(), acknowledgement.data(), acknowledgement.size(), handoff_timeout_ms);
    const bool accepted = acknowledged && std::equal(
        acknowledgement.begin(), acknowledgement.end(), handoff_ack.begin());
    if(!accepted) {
        std::cerr << "smithproxy-cli: Core rejected the local CLI handoff\n";
        return 1;
    }

    if(!terminal.raw()) {
        std::cerr << "smithproxy-cli: cannot enter interactive terminal mode\n";
        return 1;
    }
    const int relay_result = relay_terminal(terminal_fd, cli.get());
    return relay_result == 0 ? 0 : 1;
}

} // namespace sx::comm::cli
