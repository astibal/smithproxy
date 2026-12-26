#include <service/priv_broker.hpp>
#include <service/spawn_actions.hpp>

#include <utils/crypto.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstring>
#include <filesystem>
#include <limits>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/prctl.h>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

namespace {

constexpr std::size_t max_file_size = sx::priv_broker::max_config_payload;
constexpr auto config_lock_timeout = std::chrono::seconds(5);

std::mutex state_mutex;
std::shared_ptr<sx::priv_broker::Client> installed_client;
sx::priv_broker::Targets installed_targets;
pid_t helper_pid = -1;

// Own both levels of the CFtar publication lock. The directory inode anchors
// the lock domain even if an administrator removes and recreates the visible
// sidecar while another writer is active. This small counterpart deliberately
// lives inside the priv broker instead of pulling the wider cfgapi object
// graph across the privilege boundary; its protocol mirrors CfgFileLock.
class ConfigPublicationLock final {
public:
    static ConfigPublicationLock acquire(const std::string& path) {
        auto parent = std::filesystem::path(path).parent_path();
        if(parent.empty()) parent = ".";

        const int directory = ::open(
            parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if(directory < 0) return {};
        if(wait(directory) != 0) {
            const int saved = errno;
            ::close(directory);
            errno = saved;
            return {};
        }

        const auto sidecar_path = path + ".lock";
        const int sidecar = ::open(
            sidecar_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if(sidecar < 0 || wait(sidecar) != 0) {
            const int saved = errno;
            if(sidecar >= 0) ::close(sidecar);
            ::flock(directory, LOCK_UN);
            ::close(directory);
            errno = saved;
            return {};
        }
        return ConfigPublicationLock(directory, sidecar);
    }

    ConfigPublicationLock() = default;
    ConfigPublicationLock(const ConfigPublicationLock&) = delete;
    ConfigPublicationLock& operator=(const ConfigPublicationLock&) = delete;
    ConfigPublicationLock(ConfigPublicationLock&& other) noexcept
        : directory_(std::exchange(other.directory_, -1)),
          sidecar_(std::exchange(other.sidecar_, -1)) {}
    ~ConfigPublicationLock() { release(); }

    explicit operator bool() const noexcept { return sidecar_ >= 0; }

private:
    ConfigPublicationLock(int directory, int sidecar) noexcept
        : directory_(directory), sidecar_(sidecar) {}

    static int wait(int fd) {
        const auto deadline = std::chrono::steady_clock::now() + config_lock_timeout;
        while(::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if(errno == EINTR) continue;
            if(errno != EWOULDBLOCK && errno != EAGAIN) return -1;
            if(std::chrono::steady_clock::now() >= deadline) {
                errno = ETIMEDOUT;
                return -1;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        return 0;
    }

    void release() noexcept {
        const int saved = errno;
        if(sidecar_ >= 0) {
            ::flock(sidecar_, LOCK_UN);
            ::close(sidecar_);
            sidecar_ = -1;
        }
        if(directory_ >= 0) {
            ::flock(directory_, LOCK_UN);
            ::close(directory_);
            directory_ = -1;
        }
        errno = saved;
    }

    int directory_ {-1};
    int sidecar_ {-1};
};

int write_all(int fd, const char* data, std::size_t size) {
    std::size_t offset = 0;
    while(offset < size) {
        const auto result = ::write(fd, data + offset, size - offset);
        if(result > 0) { offset += static_cast<std::size_t>(result); continue; }
        if(result < 0 && errno == EINTR) continue;
        if(result == 0) errno = EIO;
        return -1;
    }
    return 0;
}

int read_fd(int fd, std::string& output) {
    output.clear();
    std::array<char, 16384> buffer{};
    for(;;) {
        const auto result = ::read(fd, buffer.data(), buffer.size());
        if(result > 0) {
            if(output.size() + static_cast<std::size_t>(result) > max_file_size) {
                output.clear(); errno = EFBIG; return -1;
            }
            output.append(buffer.data(), static_cast<std::size_t>(result));
            continue;
        }
        if(result == 0) return 0;
        if(errno == EINTR) continue;
        output.clear();
        return -1;
    }
}

int open_regular_readonly(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if(fd < 0) return -1;
    struct stat state{};
    if(::fstat(fd, &state) != 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    if(!S_ISREG(state.st_mode)) {
        ::close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

bool safe_version(std::string_view value) {
    if(value.empty() || value.size() > 128) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '+';
    });
}

// Keep legacy backup names unchanged while making a native backup recognizable
// and directly usable as a CfgTar file.
std::string backup_path(const std::string& path, std::string_view version) {
    constexpr std::string_view archive_extension = ".cftar";
    const bool native = path.size() >= archive_extension.size() &&
        path.compare(path.size() - archive_extension.size(), archive_extension.size(),
                     archive_extension) == 0;
    return path + "." + std::string(version) + (native ? ".bak.cftar" : ".bak.cfg");
}

int make_content_fd(const std::string& content) {
    if(content.size() > max_file_size) { errno = EFBIG; return -1; }
    const int fd = ::memfd_create("smithproxy-config", MFD_CLOEXEC);
    if(fd < 0) return -1;
    if(write_all(fd, content.data(), content.size()) != 0 || ::lseek(fd, 0, SEEK_SET) < 0) {
        const int saved = errno; ::close(fd); errno = saved; return -1;
    }
    return fd;
}

int copy_fd(int source, int destination) {
    if(::lseek(source, 0, SEEK_SET) < 0) return -1;
    std::array<char, 16384> buffer{};
    std::size_t total = 0;
    for(;;) {
        const auto result = ::read(source, buffer.data(), buffer.size());
        if(result > 0) {
            total += static_cast<std::size_t>(result);
            if(total > max_file_size) { errno = EFBIG; return -1; }
            if(write_all(destination, buffer.data(), static_cast<std::size_t>(result)) != 0) return -1;
            continue;
        }
        if(result == 0) return 0;
        if(errno == EINTR) continue;
        return -1;
    }
}

int atomic_replace_from_fd(const std::string& path, int source) {
    namespace fs = std::filesystem;
    const fs::path target(path);
    if(target.filename().empty() || target.parent_path().empty()) { errno = EINVAL; return -1; }
    const int directory = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if(directory < 0) return -1;

    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP;
    uid_t owner = ::geteuid();
    gid_t group = ::getegid();
    struct stat existing{};
    if(::fstatat(directory, target.filename().c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        if(!S_ISREG(existing.st_mode)) { ::close(directory); errno = EINVAL; return -1; }
        mode = existing.st_mode & 0777;
        owner = existing.st_uid;
        group = existing.st_gid;
    } else if(errno != ENOENT) {
        const int saved = errno; ::close(directory); errno = saved; return -1;
    }

    static std::atomic<std::uint64_t> sequence{0};
    const std::string temporary = "." + target.filename().string() + ".tmp."
        + std::to_string(::getpid()) + "."
        + std::to_string(sequence.fetch_add(1, std::memory_order_relaxed) + 1);
    const int output = ::openat(directory, temporary.c_str(),
                                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
    if(output < 0) { const int saved = errno; ::close(directory); errno = saved; return -1; }
    int result = copy_fd(source, output);
    struct stat created{};
    if(result == 0 && ::fstat(output, &created) != 0) result = -1;
    const bool ownership_changed = result == 0 &&
        (created.st_uid != owner || created.st_gid != group);
    if(ownership_changed && ::fchown(output, owner, group) != 0) result = -1;
    if(result == 0 && ::fchmod(output, mode) != 0) result = -1;
    if(result == 0 && ::fsync(output) != 0) result = -1;
    int saved = errno;
    if(::close(output) != 0 && result == 0) { result = -1; saved = errno; }
    if(result == 0 && ::renameat(directory, temporary.c_str(), directory,
                                target.filename().c_str()) != 0) { result = -1; saved = errno; }
    if(result == 0 && ::fsync(directory) != 0) { result = -1; saved = errno; }
    if(result != 0) ::unlinkat(directory, temporary.c_str(), 0);
    ::close(directory);
    errno = saved;
    return result;
}

std::string content_hash(std::string_view content) {
    const auto digest = sx::crypto::sha256(content);
    return digest ? "sha256:" + *digest : std::string {};
}

// Serialize daemon and offline-tool writers through the stable sidecar inode.
// The current file is read only after the lock is held, so the expected hash,
// recovery copy and active replacement describe one indivisible generation.
int install_config_from_fd(
    const std::string& path, std::string_view expected_hash, int replacement) {
    // Use the same two-level lock domain as smithproxy-cftar. The bounded wait
    // also finishes before the IPC client's deadline, so a caller can never be
    // told that save timed out and then observe a delayed publication.
    auto publication_lock = ConfigPublicationLock::acquire(path);
    if(!publication_lock) return -1;

    std::string current;
    int result = sx::priv_broker::read_file(path, current);
    if(result == 0 && content_hash(current) != expected_hash) {
        errno = ESTALE;
        result = -1;
    }
    if(result == 0) {
        const int previous = make_content_fd(current);
        if(previous < 0) {
            result = -1;
        }
        else {
            result = atomic_replace_from_fd(backup_path(path, "previous"), previous);
            const int saved = errno;
            ::close(previous);
            errno = saved;
        }
    }
    if(result == 0) result = atomic_replace_from_fd(path, replacement);

    return result;
}

sx::priv_broker::Reply error_reply(int error) {
    return sx::comm::error_reply(error);
}

// Only the broker can choose the executable, arguments and inherited descriptors.
// A private channel has at most one NetworkD generation at a time.
class NetworkdOperation final : public sx::comm::Operation {
public:
    sx::comm::Reply execute(const sx::comm::Request& request) override {
        using sx::priv_broker::Opcode;
        if(request.fd >= 0 || !request.payload.empty()) return error_reply(EINVAL);

        if(static_cast<Opcode>(request.opcode) == Opcode::NetworkdStop) {
            shutdown();
            return {};
        }

        if(pid_ > 0) return error_reply(EALREADY);
        return launch();
    }

    // EOF gives NetworkD time to release its routes before forced termination.
    void shutdown() noexcept override {
        if(pid_ <= 0) return;
        const auto pid = std::exchange(pid_, -1);
        for(int attempt = 0; attempt < 150; ++attempt) {
            const auto result = ::waitpid(pid, nullptr, WNOHANG);
            if(result == pid || (result < 0 && errno != EINTR)) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        ::kill(pid, SIGKILL);
        while(::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }

private:
    pid_t pid_ = -1;

    sx::comm::Reply launch() {
        auto binary = (std::filesystem::read_symlink("/proc/self/exe").parent_path() /
                       "smithproxy-networkd").string();
        int pair[2];
        if(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
            return error_reply(errno);
        }

        posix_spawn_file_actions_t actions;
        int error = posix_spawn_file_actions_init(&actions);
        if(!error) {
            error = posix_spawn_file_actions_adddup2(&actions, pair[1], 3);

            if(!error) {
                error = sx::priv_broker::detail::close_inherited_descriptors(actions, 4);
            }

            char mode[] = "--broker";
            char* args[] = {binary.data(), mode, nullptr};
            char* env[] = {nullptr};
            if(!error) error = posix_spawn(&pid_, binary.c_str(), &actions, nullptr, args, env);
            posix_spawn_file_actions_destroy(&actions);
        }
        ::close(pair[1]);
        if(error) {
            ::close(pair[0]);
            pid_ = -1;
            return error_reply(error);
        }
        return {0, {}, pair[0]};
    }
};

class PingOperation final: public sx::priv_broker::Operation {
public:
    sx::priv_broker::Reply execute(const sx::priv_broker::Request& request) override {
        if(request.fd >= 0 || !request.payload.empty()) return error_reply(EINVAL);
        return {};
    }
};

class ConfigOperation final: public sx::priv_broker::Operation {
public:
    explicit ConfigOperation(std::string target): target_(std::move(target)) {}

    sx::priv_broker::Reply execute(const sx::priv_broker::Request& request) override {
        using sx::priv_broker::Opcode;
        const auto opcode = static_cast<Opcode>(request.opcode);
        if(opcode == Opcode::ConfigRead) {
            if(request.fd >= 0 || !request.payload.empty()) return error_reply(EINVAL);
            const int fd = open_regular_readonly(target_);
            if(fd < 0) return error_reply(errno);
            return {0, {}, fd};
        }
        if(opcode == Opcode::ConfigBackupRead) {
            if(request.fd >= 0 || !safe_version(request.payload)) return error_reply(EINVAL);
            const int fd = open_regular_readonly(backup_path(target_, request.payload));
            if(fd < 0) return error_reply(errno);
            return {0, {}, fd};
        }
        if(opcode == Opcode::ConfigInstall) {
            if(request.fd < 0 || request.payload.size() != 71 ||
               request.payload.compare(0, 7, "sha256:") != 0) {
                return error_reply(EINVAL);
            }
            if(install_config_from_fd(target_, request.payload, request.fd) != 0) {
                return error_reply(errno);
            }
            return {};
        }

        const bool backup = opcode == Opcode::ConfigBackup;
        if(opcode != Opcode::ConfigWrite && !backup) return error_reply(EOPNOTSUPP);
        if(request.fd < 0 || (!backup && !request.payload.empty())
           || (backup && !safe_version(request.payload))) return error_reply(EINVAL);
        const std::string destination = backup
            ? backup_path(target_, request.payload) : target_;
        if(atomic_replace_from_fd(destination, request.fd) != 0) return error_reply(errno);
        return {};
    }

private:
    std::string target_;
};

class PidOperation final: public sx::priv_broker::Operation {
public:
    explicit PidOperation(std::string target): target_(std::move(target)) {}
    ~PidOperation() override { cleanup(); }

    sx::priv_broker::Reply execute(const sx::priv_broker::Request& request) override {
        using sx::priv_broker::Opcode;
        switch(static_cast<Opcode>(request.opcode)) {
            case Opcode::PidExists: return exists(request);
            case Opcode::PidWrite: return write(request);
            case Opcode::PidRemove: return remove(request);
            default: return error_reply(EOPNOTSUPP);
        }
    }

    void shutdown() noexcept override { cleanup(); }

private:
    sx::priv_broker::Reply exists(const sx::priv_broker::Request& request) const {
        if(request.fd >= 0 || !request.payload.empty()) return error_reply(EINVAL);
        struct stat state{};
        if(::lstat(target_.c_str(), &state) == 0) return {0, std::string(1, '\1'), -1};
        if(errno == ENOENT) return {0, std::string(1, '\0'), -1};
        return error_reply(errno);
    }

    sx::priv_broker::Reply write(const sx::priv_broker::Request& request) {
        if(request.fd >= 0 || owned_) return error_reply(request.fd >= 0 ? EINVAL : EALREADY);
        long long value = 0;
        const auto parsed = std::from_chars(request.payload.data(),
                                            request.payload.data() + request.payload.size(), value);
        if(request.payload.empty() || parsed.ec != std::errc{}
           || parsed.ptr != request.payload.data() + request.payload.size()
           || value <= 1 || value > std::numeric_limits<pid_t>::max()) return error_reply(EINVAL);
        const int fd = ::open(target_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                              S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        if(fd < 0) return error_reply(errno);
        const int result = write_all(fd, request.payload.data(), request.payload.size());
        int saved = errno;
        struct stat created{};
        if(result == 0 && ::fstat(fd, &created) != 0) saved = errno;
        const bool valid_inode = result == 0 && S_ISREG(created.st_mode);
        if(result != 0 || !valid_inode) {
            ::close(fd);
            ::unlink(target_.c_str());
            return error_reply(result != 0 ? saved : EIO);
        }
        owned_ = true;
        owned_fd_ = fd;
        device_ = created.st_dev;
        inode_ = created.st_ino;
        return {};
    }

    sx::priv_broker::Reply remove(const sx::priv_broker::Request& request) {
        if(request.fd >= 0 || !request.payload.empty()) return error_reply(EINVAL);
        if(!owned_) return error_reply(EPERM);
        struct stat current{};
        if(::lstat(target_.c_str(), &current) != 0) {
            if(errno != ENOENT) return error_reply(errno);
        } else if(current.st_dev != device_ || current.st_ino != inode_) {
            release_ownership();
            return error_reply(ESTALE);
        } else if(::unlink(target_.c_str()) != 0) {
            return error_reply(errno);
        }
        release_ownership();
        return {};
    }

    void cleanup() noexcept {
        if(!owned_) return;
        struct stat current{};
        if(::lstat(target_.c_str(), &current) == 0
           && current.st_dev == device_ && current.st_ino == inode_) {
            ::unlink(target_.c_str());
        }
        release_ownership();
    }

    void release_ownership() noexcept {
        if(owned_fd_ >= 0) ::close(owned_fd_);
        owned_fd_ = -1;
        owned_ = false;
    }

    std::string target_;
    bool owned_ = false;
    int owned_fd_ = -1;
    dev_t device_ = 0;
    ino_t inode_ = 0;
};

std::shared_ptr<sx::priv_broker::Client> current_client() {
    std::lock_guard lock(state_mutex);
    return installed_client;
}

bool target_matches(const std::string& actual, const std::string& expected) {
    return !expected.empty() && actual == expected;
}

[[noreturn]] void helper_entry(int channel, sx::priv_broker::Targets targets) {
    ::prctl(PR_SET_NAME, "sx_priv_broker", 0, 0, 0);
    if(::setpgid(0, 0) != 0) ::_exit(EXIT_FAILURE);
    // EOF on the private control channel is the ownership signal.  Unlike a
    // parent-death signal it lets Server unwind and remove an owned PID file.
    sx::priv_broker::Server server(channel, std::move(targets));
    ::close(channel);
    const int result = server.run();
    ::_exit(result == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}

} // namespace

namespace sx::priv_broker {

int read_file(const std::string& path, std::string& output) {
    const int fd = open_regular_readonly(path);
    if(fd < 0) return -1;
    const int result = read_fd(fd, output);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return result;
}

int write_file_atomic(const std::string& path, const std::string& content) {
    const int fd = make_content_fd(content);
    if(fd < 0) return -1;
    const int result = atomic_replace_from_fd(path, fd);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return result;
}

int write_backup_atomic(const std::string& path, const std::string& version_text,
                        const std::string& content) {
    if(!safe_version(version_text)) { errno = EINVAL; return -1; }
    return write_file_atomic(backup_path(path, version_text), content);
}

Client::Client(int fd, std::chrono::milliseconds timeout)
    : sx::comm::Client(fd, timeout, helper_debug::Service::priv_broker) {}

int Client::ping() {
    Reply response;
    return request(static_cast<std::uint8_t>(Opcode::Ping), {}, -1, response);
}

int Client::config_read(std::string& output) {
    Reply response;
    if(request(static_cast<std::uint8_t>(Opcode::ConfigRead), {}, -1, response) != 0) return -1;
    if(response.fd < 0) { errno = EPROTO; return -1; }
    const int result = read_fd(response.fd, output);
    const int saved = errno; ::close(response.fd); response.fd = -1; errno = saved; return result;
}

int Client::config_write(const std::string& content) {
    const int fd = make_content_fd(content);
    if(fd < 0) return -1;
    Reply response;
    const int result = request(static_cast<std::uint8_t>(Opcode::ConfigWrite), {}, fd, response);
    const int saved = errno; ::close(fd); errno = saved; return result;
}

int Client::config_install(
    const std::string& expected, const std::string& replacement) {
    // Send only the expected digest through the control payload. The bounded
    // replacement travels in a sealed-purpose descriptor like ConfigWrite.
    const auto expected_hash = content_hash(expected);
    if(expected_hash.empty()) { errno = EIO; return -1; }
    const int fd = make_content_fd(replacement);
    if(fd < 0) return -1;
    Reply response;
    const int result = request(
        static_cast<std::uint8_t>(Opcode::ConfigInstall), expected_hash, fd, response);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return result;
}

int Client::config_backup(const std::string& version_text, const std::string& content) {
    if(!safe_version(version_text)) { errno = EINVAL; return -1; }
    const int fd = make_content_fd(content);
    if(fd < 0) return -1;
    Reply response;
    const int result = request(static_cast<std::uint8_t>(Opcode::ConfigBackup), version_text, fd, response);
    const int saved = errno; ::close(fd); errno = saved; return result;
}

int Client::config_backup_read(const std::string& version_text, std::string& output) {
    if(!safe_version(version_text)) { errno = EINVAL; return -1; }
    Reply response;
    if(request(static_cast<std::uint8_t>(Opcode::ConfigBackupRead),
               version_text, -1, response) != 0) return -1;
    if(response.fd < 0) { errno = EPROTO; return -1; }
    const int result = read_fd(response.fd, output);
    const int saved = errno;
    ::close(response.fd);
    response.fd = -1;
    errno = saved;
    return result;
}

int Client::pid_exists(bool& output) {
    Reply response;
    if(request(static_cast<std::uint8_t>(Opcode::PidExists), {}, -1, response) != 0) return -1;
    const auto& value = response.payload;
    if(value.size() != 1 || (value[0] != 0 && value[0] != 1)) { errno = EPROTO; return -1; }
    output = value[0] != 0;
    return 0;
}

int Client::pid_write(pid_t pid) {
    Reply response;
    return request(static_cast<std::uint8_t>(Opcode::PidWrite), std::to_string(pid), -1, response);
}

int Client::pid_remove() {
    Reply response;
    return request(static_cast<std::uint8_t>(Opcode::PidRemove), {}, -1, response);
}

Server::Server(int fd, Targets targets): sx::comm::Server(fd) {
    auto networkd = std::make_shared<NetworkdOperation>();
    register_operation(Opcode::NetworkdStart, networkd);
    register_operation(Opcode::NetworkdStop, std::move(networkd));

    auto ping = std::make_shared<PingOperation>();
    auto config = std::make_shared<ConfigOperation>(targets.config);
    auto pid = std::make_shared<PidOperation>(targets.pid);
    register_operation(Opcode::Ping, std::move(ping));
    register_operation(Opcode::ConfigRead, config);
    register_operation(Opcode::ConfigWrite, config);
    register_operation(Opcode::ConfigBackup, config);
    register_operation(Opcode::ConfigInstall, config);
    register_operation(Opcode::ConfigBackupRead, std::move(config));
    register_operation(Opcode::PidExists, pid);
    register_operation(Opcode::PidWrite, pid);
    register_operation(Opcode::PidRemove, std::move(pid));
}

// Never fall back to launching under the caller's possibly reduced identity.
int start_networkd() {
    auto client = current_client();
    if(!client) { errno = ENOTCONN; return -1; }

    Reply reply;
    if(client->request(static_cast<std::uint8_t>(Opcode::NetworkdStart), {}, -1, reply) != 0) return -1;
    if(reply.fd < 0) { errno = EPROTO; return -1; }
    return reply.fd;
}

int stop_networkd() noexcept {
    try {
        auto client = current_client();
        if(!client) { errno = ENOTCONN; return -1; }

        Reply reply;
        return client->request(static_cast<std::uint8_t>(Opcode::NetworkdStop), {}, -1, reply);
    } catch(...) {
        errno = EIO;
        return -1;
    }
}

int start_local_broker(Targets targets) {
    std::lock_guard lock(state_mutex);
    if(helper_pid > 0 || installed_client || targets.config.empty() || targets.pid.empty()) {
        errno = helper_pid > 0 || installed_client ? EALREADY : EINVAL;
        return -1;
    }
    int channels[2] = {-1, -1};
    if(socle::privsep::make_channel_pair(channels) != 0) return -1;
    const pid_t child = ::fork();
    if(child < 0) { const int saved = errno; ::close(channels[0]); ::close(channels[1]); errno = saved; return -1; }
    if(child == 0) { ::close(channels[0]); helper_entry(channels[1], std::move(targets)); }
    ::close(channels[1]);
    auto client = std::make_shared<Client>(channels[0]);
    ::close(channels[0]);
    if(client->ping() != 0) {
        const int saved = errno; ::kill(child, SIGTERM);
        while(::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        errno = saved; return -1;
    }
    installed_targets = std::move(targets);
    installed_client = std::move(client);
    helper_pid = child;
    return 0;
}

int stop_local_broker() {
    std::lock_guard lock(state_mutex);
    installed_client.reset();
    if(helper_pid <= 0) return 0;
    int status = 0;
    pid_t result;
    do { result = ::waitpid(helper_pid, &status, 0); } while(result < 0 && errno == EINTR);
    helper_pid = -1;
    if(result < 0 && errno == ECHILD) return 0;
    if(result < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
        if(result >= 0) errno = ECHILD;
        return -1;
    }
    return 0;
}

int config_read(const std::string& path, std::string& output) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.config)) { errno = EACCES; return -1; }
        return client->config_read(output);
    }
    return read_file(path, output);
}

int config_write(const std::string& path, const std::string& content) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.config)) { errno = EACCES; return -1; }
        return client->config_write(content);
    }
    return write_file_atomic(path, content);
}

int config_install(
    const std::string& path,
    const std::string& expected,
    const std::string& replacement) {
    // The facade keeps pre-privsep tests and the installed helper on identical
    // compare-backup-replace semantics.
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.config)) { errno = EACCES; return -1; }
        return client->config_install(expected, replacement);
    }
    const auto expected_hash = content_hash(expected);
    if(expected_hash.empty()) { errno = EIO; return -1; }
    const int fd = make_content_fd(replacement);
    if(fd < 0) return -1;
    const int result = install_config_from_fd(path, expected_hash, fd);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return result;
}

int config_backup(const std::string& path, const std::string& version_text,
                  const std::string& content) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.config)) { errno = EACCES; return -1; }
        return client->config_backup(version_text, content);
    }
    return write_backup_atomic(path, version_text, content);
}

int config_backup_read(const std::string& path, const std::string& version_text,
                       std::string& output) {
    if(!safe_version(version_text)) { errno = EINVAL; return -1; }
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.config)) { errno = EACCES; return -1; }
        return client->config_backup_read(version_text, output);
    }
    return read_file(backup_path(path, version_text), output);
}

int pid_exists(const std::string& path, bool& output) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.pid)) { errno = EACCES; return -1; }
        return client->pid_exists(output);
    }
    struct stat state{};
    if(::lstat(path.c_str(), &state) == 0) { output = true; return 0; }
    if(errno == ENOENT) { output = false; return 0; }
    return -1;
}

int pid_write(const std::string& path, pid_t pid) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.pid)) { errno = EACCES; return -1; }
        return client->pid_write(pid);
    }
    const std::string content = std::to_string(pid);
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                          S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if(fd < 0) return -1;
    const int result = write_all(fd, content.data(), content.size());
    const int saved = errno; ::close(fd);
    if(result != 0) ::unlink(path.c_str());
    errno = saved;
    return result;
}

int pid_remove(const std::string& path) {
    if(auto client = current_client()) {
        if(!target_matches(path, installed_targets.pid)) { errno = EACCES; return -1; }
        return client->pid_remove();
    }
    return ::unlink(path.c_str());
}

} // namespace sx::priv_broker
