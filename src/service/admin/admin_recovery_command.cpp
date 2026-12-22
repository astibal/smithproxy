#include "admin_recovery_command.hpp"

#include "admin_recovery_archive.hpp"

#include <utils/crypto.hpp>
#include <utils/fd_io.hpp>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <optional>
#include <string>
#include <string_view>
#include <termios.h>
#include <unistd.h>

namespace {

volatile std::sig_atomic_t interrupted_signal = 0;

void record_interruption(const int signal) {
    interrupted_signal = signal;
}

// Restores the process signal policy after the short interactive command. The
// temporary handlers let a blocked read return so terminal echo is restored.
class RecoverySignalGuard {
public:
    RecoverySignalGuard() {
        struct sigaction action {};
        action.sa_handler = record_interruption;
        sigemptyset(&action.sa_mask);
        for(std::size_t index = 0; index < signals_.size(); ++index) {
            if(::sigaction(signals_[index], &action, &previous_[index]) != 0) {
                available_ = false;
                restore(index);
                return;
            }
            installed_ = index + 1U;
        }
        available_ = true;
    }

    ~RecoverySignalGuard() {
        restore(installed_);
    }

    [[nodiscard]] bool available() const noexcept {
        return available_;
    }

private:
    void restore(const std::size_t count) noexcept {
        for(std::size_t index = 0; index < count; ++index) {
            (void)::sigaction(signals_[index], &previous_[index], nullptr);
        }
        installed_ = 0;
    }

    static constexpr std::array<int, 4> signals_ {
        SIGINT, SIGTERM, SIGHUP, SIGQUIT,
    };
    std::array<struct sigaction, signals_.size()> previous_ {};
    std::size_t installed_ {0};
    bool available_ {false};
};

// Owns /dev/tty and its original termios state for the complete dialog. Secret
// reads disable echo only until their newline has been consumed.
class RecoveryTerminal {
public:
    RecoveryTerminal() {
        fd_ = ::open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
        if(fd_ >= 0 && ::tcgetattr(fd_, &original_) == 0) {
            available_ = true;
        }
    }

    RecoveryTerminal(const RecoveryTerminal&) = delete;
    RecoveryTerminal& operator=(const RecoveryTerminal&) = delete;

    ~RecoveryTerminal() {
        restore();
        if(fd_ >= 0) (void)::close(fd_);
    }

    [[nodiscard]] bool available() const noexcept {
        return available_;
    }

    bool write(const std::string_view text) const {
        std::size_t offset = 0;
        while(offset < text.size()) {
            const auto count = ::write(
                fd_, text.data() + offset, text.size() - offset);
            if(count > 0) {
                offset += static_cast<std::size_t>(count);
                continue;
            }
            if(count < 0 && errno == EINTR && interrupted_signal == 0) continue;
            return false;
        }
        return true;
    }

    // Reads one bounded line directly from the controlling terminal. Empty
    // input is permitted for the password prompts because it selects the
    // explicit first-login initialization state.
    std::optional<std::string> read_line(
        const std::string_view prompt,
        const bool secret,
        const std::size_t maximum) {
        if(secret && !set_echo(false)) return std::nullopt;
        if(!write(prompt)) {
            if(secret) restore();
            return std::nullopt;
        }

        std::string result;
        bool complete = false;
        while(interrupted_signal == 0 && result.size() <= maximum) {
            char character = 0;
            const auto count = ::read(fd_, &character, 1);
            if(count < 0 && errno == EINTR && interrupted_signal == 0) continue;
            if(count <= 0) break;
            if(character == '\n' || character == '\r') {
                complete = true;
                break;
            }
            result.push_back(character);
        }

        if(secret) {
            restore();
            (void)write("\n");
        }
        if(!complete || result.size() > maximum) return std::nullopt;
        return result;
    }

private:
    bool set_echo(const bool enabled) {
        if(!available_) return false;
        auto state = original_;
        if(enabled) {
            state.c_lflag |= ECHO;
        }
        else {
            state.c_lflag &= static_cast<tcflag_t>(~ECHO);
        }
        return ::tcsetattr(fd_, TCSAFLUSH, &state) == 0;
    }

    void restore() noexcept {
        if(available_) (void)::tcsetattr(fd_, TCSAFLUSH, &original_);
    }

    int fd_ {-1};
    bool available_ {false};
    termios original_ {};
};

bool write_warning(RecoveryTerminal& terminal, const std::string& archive_path) {
    return terminal.write(
        "\nWARNING: administrator recovery invalidates every current local "
        "administrator password.\n"
        "Only the primary admin account will receive the password entered "
        "below.\n"
        "Other account names and enabled states survive, but their access is "
        "disabled by unretained random credentials.\n"
        "Stop every Smithproxy instance using this configuration before "
        "continuing.\n\n"
        "Archive: " + archive_path + "\n\n");
}

std::string completion_message(const sx::admin::AdminRecoveryArchiveResult& result) {
    if(result.source == sx::admin::AdminRecoverySource::invalid) {
        return "Recovery completed. Invalid admin.cfg was rebuilt with only "
            "the primary admin account.\n";
    }
    if(result.source == sx::admin::AdminRecoverySource::missing) {
        return "Recovery completed. Missing admin.cfg was created with the "
            "primary admin account.\n";
    }
    return "Recovery completed for " + std::to_string(result.account_count) +
        " administrator account(s).\n";
}

} // namespace

namespace sx::admin {

int run_admin_recovery_command(const std::string& archive_path) {
    if(::geteuid() != 0) {
        const char message[] = "smithproxy: --admin-recovery requires root\n";
        if(!sx::io::write_all(STDERR_FILENO, message)) return EXIT_FAILURE;
        return EXIT_FAILURE;
    }

    interrupted_signal = 0;
    RecoverySignalGuard signals;
    RecoveryTerminal terminal;
    if(!signals.available() || !terminal.available()) {
        const char message[] =
            "smithproxy: --admin-recovery requires a controlling terminal\n";
        if(!sx::io::write_all(STDERR_FILENO, message)) return EXIT_FAILURE;
        return EXIT_FAILURE;
    }
    if(!write_warning(terminal, archive_path)) return EXIT_FAILURE;

    auto confirmation = terminal.read_line(
        "Type RECOVER to continue: ", false, 16U);
    if(!confirmation || *confirmation != "RECOVER") {
        (void)terminal.write("Recovery cancelled.\n");
        return EXIT_FAILURE;
    }

    auto password = terminal.read_line(
        "New password (empty requires initialization at next login): ",
        true,
        1024U);
    if(!password) return EXIT_FAILURE;
    sx::crypto::Cleanse cleanse_password{*password};

    auto repeated = terminal.read_line("Confirm new password: ", true, 1024U);
    if(!repeated) return EXIT_FAILURE;
    sx::crypto::Cleanse cleanse_repeated{*repeated};
    if(*password != *repeated) {
        (void)terminal.write("Passwords do not match; no configuration was changed.\n");
        return EXIT_FAILURE;
    }

    try {
        const auto result = recover_admin_archive(archive_path, *password);
        if(!terminal.write(completion_message(result))) return EXIT_FAILURE;
        return EXIT_SUCCESS;
    }
    catch(const std::exception& error) {
        (void)terminal.write(
            "Recovery failed; no replacement was published: " +
            std::string(error.what()) + "\n");
        return EXIT_FAILURE;
    }
}

} // namespace sx::admin
