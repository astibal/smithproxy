#include <service/cli/ssh_handoff.hpp>
#include <service/cli/cli_broker.hpp>
#include <utils/crypto.hpp>
#include <service/helper_debug.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <grp.h>
#include <mutex>
#include <memory>
#include <poll.h>
#include <signal.h>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <arpa/inet.h>
#include <net/if.h>

namespace {

constexpr std::array<char, 8> ssh_cli_handshake{'S', 'C', 'C', 'L', 2, 1, 0, 0};
constexpr std::array<char, 8> gui_cli_handshake{'S', 'C', 'C', 'L', 3, 2, 0, 0};
constexpr std::array<char, 8> local_cli_handshake{'S', 'C', 'C', 'L', 4, 3, 0, 0};
std::mutex state_mutex;
int core_listener = -1;
int broker_control = -1;
pid_t broker_pid = -1;
bool broker_live = false;
std::string owned_path;
std::atomic<bool> broker_stop{false};
std::atomic<bool> broker_stopping{false};
std::atomic<int> broker_wait_status{0};
std::thread broker_monitor;
std::function<void()> internal_failure_handler;
std::function<void(const sx::comm::stream::SshBanEvent&)> ssh_ban_event_handler;
sx::comm::stream::SharedStats *shared_stats = nullptr;

// Convert a configured path into the exact sockaddr length required for either
// a filesystem or Linux abstract Unix socket.
int unix_address(const std::string &path, sockaddr_un &address, socklen_t &length) {
    if(path.empty()) {
        errno = EINVAL;
        return -1;
    }
    address = {};
    address.sun_family = AF_UNIX;
    if(path.front() == '@') {
        if(path.size() > sizeof(address.sun_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        std::memcpy(address.sun_path + 1, path.data() + 1, path.size() - 1);
        length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size());
    } else {
        if(path.size() >= sizeof(address.sun_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    }
    return 0;
}

int make_unix_listener(const std::string &path) {
    sockaddr_un address{};
    socklen_t length = 0;
    if(unix_address(path, address, length) != 0) {
        return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if(fd < 0) {
        return -1;
    }
    if(::bind(fd, reinterpret_cast<sockaddr *>(&address), length) != 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    if(path.front() != '@' && ::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
        const int saved = errno;
        ::close(fd);
        ::unlink(path.c_str());
        errno = saved;
        return -1;
    }
    if(::listen(fd, 50) != 0) {
        const int saved = errno;
        ::close(fd);
        if(path.front() != '@') {
            ::unlink(path.c_str());
        }
        errno = saved;
        return -1;
    }
    return fd;
}

int connect_unix(const std::string &path) {
    sockaddr_un address{};
    socklen_t length = 0;
    if(unix_address(path, address, length) != 0) {
        return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if(fd < 0) {
        return -1;
    }
    if(::connect(fd, reinterpret_cast<sockaddr *>(&address), length) != 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

// Identify the frontend from its fixed wire magic before reading any fields as
// credentials. Unknown values fail without a default transport.
std::optional<sx::comm::cli::Transport> handoff_transport(
    const std::array<char, sx::comm::cli::public_handoff_size>& request) {
    const bool ssh = std::equal(
        sx::comm::cli::ssh_handoff_magic.begin(),
        sx::comm::cli::ssh_handoff_magic.end(),
        request.begin());
    if(ssh) return sx::comm::cli::Transport::ssh;

    const bool gui = std::equal(
        sx::comm::cli::gui_handoff_magic.begin(),
        sx::comm::cli::gui_handoff_magic.end(),
        request.begin());
    if(gui) return sx::comm::cli::Transport::gui;

    const bool local = std::equal(
        sx::comm::cli::local_handoff_magic.begin(),
        sx::comm::cli::local_handoff_magic.end(),
        request.begin());
    if(local) return sx::comm::cli::Transport::local;

    return std::nullopt;
}

// SSH has an additional broker-process credential. GUI and local proofs are
// bound to their Core-issued ticket and receive their final validation there.
bool component_proof_valid(
    const sx::comm::cli::Transport transport,
    const std::string_view proof,
    const std::shared_ptr<sx::comm::cli::RotatingComponentCredential>& ssh_credential) {
    if(transport != sx::comm::cli::Transport::ssh) return true;
    return ssh_credential && ssh_credential->accepts(proof);
}

// Authenticate every public Unix CLI connection before Core receives terminal
// bytes, then build the broker-to-Core preamble from validated fields and
// kernel-owned peer credentials.
bool public_cli_preamble(
    const int client,
    const std::shared_ptr<sx::comm::cli::RotatingComponentCredential>& ssh_credential,
    std::string& preamble) {
    std::array<char, sx::comm::cli::public_handoff_size> request{};
    sx::crypto::Cleanse request_cleanse{request};
    if(!sx::comm::cli::receive_exact(client, request.data(), request.size(), 1000)) {
        return false;
    }

    const auto transport = handoff_transport(request);
    if(!transport) return false;

    const auto magic_size = sx::comm::cli::ssh_handoff_magic.size();
    const std::string_view proof(
        request.data() + magic_size,
        sx::comm::cli::component_proof_size);
    const std::string_view ticket(
        request.data() + magic_size + sx::comm::cli::component_proof_size,
        sx::comm::cli::cli_ticket_size);

    const bool valid_fields = sx::comm::cli::valid_component_proof(proof) &&
        sx::comm::cli::valid_cli_ticket(ticket);
    const bool component_valid = component_proof_valid(
        *transport,
        proof,
        ssh_credential);
    if(!valid_fields || !component_valid) return false;

    ucred peer{};
    socklen_t peer_size = sizeof(peer);
    const bool peer_known = ::getsockopt(
        client, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) == 0 &&
        peer_size == sizeof(peer);
    if(!peer_known || peer.pid <= 0) {
        return false;
    }

    const std::uint32_t uid = htonl(peer.uid);
    const std::uint32_t pid = htonl(static_cast<std::uint32_t>(peer.pid));

    preamble = sx::comm::cli::handshake(*transport);
    preamble.append(reinterpret_cast<const char*>(&uid), sizeof(uid));
    preamble.append(reinterpret_cast<const char*>(&pid), sizeof(pid));
    preamble.append(proof);
    preamble.append(ticket);

    return true;
}

enum class IngressAuthentication {
    cli_handoff,
    configured_preamble,
};

// Unix CLI ingress authenticates before Core sees any terminal bytes. Generic
// TCP consumers, such as the API broker, forward their configured preamble.
bool authenticate_ingress(
    const IngressAuthentication policy,
    const int client,
    const std::shared_ptr<sx::comm::cli::RotatingComponentCredential>& ssh_credential,
    std::string& preamble) {
    if(policy == IngressAuthentication::configured_preamble) {
        return true;
    }

    return public_cli_preamble(client, ssh_credential, preamble);
}

int write_all(int fd, const char *data, std::size_t size) {
    std::size_t offset = 0;
    while(offset < size) {
        const auto written = ::send(fd, data + offset, size - offset, MSG_NOSIGNAL);
        if(written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if(written < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

int make_tcp_listener(const sx::comm::stream::BrokerConfig &config) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(config.listen_port);
    if(::inet_pton(AF_INET, config.listen_address.c_str(), &address.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if(fd < 0) {
        return -1;
    }
    int reuse = 1;
    if(::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    if(!config.bind_interface.empty()) {
        if(config.bind_interface.size() >= IFNAMSIZ) {
            ::close(fd);
            errno = ENAMETOOLONG;
            return -1;
        }

        const auto name_size = static_cast<socklen_t>(config.bind_interface.size() + 1);
        if(::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, config.bind_interface.c_str(),
                        name_size) != 0) {
            const int saved = errno;
            ::close(fd);
            errno = saved;
            return -1;
        }
    }
    if(::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
       ::listen(fd, 50) != 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

// Distinguish a live endpoint from a stale socket left after an unclean exit.
bool active_unix_socket(const std::string& path) {
    const int probe = connect_unix(path);
    if(probe >= 0) {
        ::close(probe);
        return true;
    }
    return errno != ECONNREFUSED && errno != ENOENT;
}

// Publish the local administrative ingress with deployment-owned permissions.
int make_public_unix_listener(const sx::comm::stream::BrokerConfig& config) {
    if(config.unix_socket_path.empty() || config.unix_socket_path.front() == '@') {
        errno = EINVAL;
        return -1;
    }

    // Reclaim only a stale socket owned by the configured service identity.
    // Never unlink an active endpoint or an unexpected filesystem object.
    struct stat existing {};
    if(::lstat(config.unix_socket_path.c_str(), &existing) == 0) {
        const bool expected_owner = config.unix_socket_owner == static_cast<uid_t>(-1) ||
            existing.st_uid == config.unix_socket_owner;
        const bool reclaimable = S_ISSOCK(existing.st_mode) && expected_owner &&
            !active_unix_socket(config.unix_socket_path);
        if(!reclaimable) {
            errno = EADDRINUSE;
            return -1;
        }
        if(::unlink(config.unix_socket_path.c_str()) != 0) return -1;
    } else if(errno != ENOENT) {
        return -1;
    }

    const int listener = make_unix_listener(config.unix_socket_path);
    if(listener < 0) return -1;

    const mode_t socket_mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP;
    const bool unprivileged_owner_matches = ::geteuid() != 0 &&
        ::geteuid() == config.unix_socket_owner &&
        ::getegid() == config.unix_socket_group;
    const bool ownership_ready = unprivileged_owner_matches ||
        ::chown(config.unix_socket_path.c_str(),
                config.unix_socket_owner,
                config.unix_socket_group) == 0;
    const bool mode_changed = ownership_ready &&
        ::chmod(config.unix_socket_path.c_str(), socket_mode) == 0;
    if(!mode_changed) {
        const int saved = errno;
        ::close(listener);
        ::unlink(config.unix_socket_path.c_str());
        errno = saved;
        return -1;
    }
    return listener;
}

// Authenticate local callers from kernel-owned credentials, never client input.
bool unix_socket_peer_allowed(
    const int client, const sx::comm::stream::BrokerConfig& config) {
    struct ucred peer {};
    socklen_t size = sizeof(peer);
    if(::getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
       size != sizeof(peer)) {
        return false;
    }
    if(peer.pid <= 0) return false;
    if(config.filesystem_admitted_unix_peers) return true;
    return sx::comm::stream::unix_peer_allowed(
        peer.pid, peer.uid, config.allowed_unix_uids);
}

void request_stop(int) { broker_stop.store(true, std::memory_order_relaxed); }

// The public socket and the process accepting it form one local trust
// boundary.  A protected client verifies both identities before sending its
// ticket, so an internal broker must adopt the configured socket owner before
// it publishes the listener.
bool adopt_public_socket_identity(const sx::comm::stream::BrokerConfig& config) {

    const uid_t unset = static_cast<uid_t>(-1);
    const bool owner_configured = config.unix_socket_owner != unset;
    const bool group_configured = config.unix_socket_group != static_cast<gid_t>(-1);
    if(!owner_configured && !group_configured) return true;
    if(!owner_configured || !group_configured) {
        errno = EINVAL;
        return false;
    }

    const bool identity_matches =
        ::geteuid() == config.unix_socket_owner &&
        ::getegid() == config.unix_socket_group;
    if(identity_matches) return true;
    if(::geteuid() != 0) {
        errno = EPERM;
        return false;
    }

    const bool identity_changed =
        ::setgroups(0, nullptr) == 0 &&
        ::setgid(config.unix_socket_group) == 0 &&
        ::setuid(config.unix_socket_owner) == 0;
    if(!identity_changed) return false;

    const bool adopted =
        ::geteuid() == config.unix_socket_owner &&
        ::getegid() == config.unix_socket_group;
    if(!adopted) errno = EPERM;
    return adopted;
}

} // namespace

namespace sx::comm::stream {

class SharedStats {
  public:
    struct SharedSshBan {
        std::array<char, 64> address{};
        std::uint64_t remaining_seconds = 0;
    };

    struct SharedSshBanEvent {
        std::atomic<std::uint64_t> generation{0};
        std::array<char, 64> address{};
        std::array<char, 64> reason{};
    };

    std::atomic<std::uint64_t> accepted{0};
    std::atomic<std::uint64_t> rejected{0};
    std::atomic<std::uint64_t> core_connect_errors{0};
    std::atomic<std::uint64_t> capacity_rejected{0};
    std::atomic<std::uint64_t> active{0};
    std::atomic<std::uint64_t> peak_active{0};
    std::atomic<std::uint64_t> completed{0};
    std::atomic<std::uint64_t> relay_errors{0};
    std::atomic<std::uint64_t> bytes_to_core{0};
    std::atomic<std::uint64_t> bytes_from_core{0};
    ExceptionCounters exceptions;
    struct {
        enum : std::size_t {
            maximum_bans = 4096,
            ban_event_capacity = 64,
        };

        std::atomic<std::uint64_t> admission_sequence{0};
        std::uint64_t tracked_addresses = 0;
        std::uint64_t active_sessions = 0;
        std::uint64_t recent_failures = 0;
        std::uint64_t total_failures = 0;
        std::uint64_t bans_started = 0;
        std::uint64_t banned_rejections = 0;
        std::uint64_t terminal_violations = 0;
        std::size_t ban_count = 0;
        std::array<SharedSshBan, maximum_bans> bans{};
        std::atomic<std::uint64_t> ban_event_sequence{0};
        std::array<SharedSshBanEvent, ban_event_capacity> ban_events{};
    } ssh;
};

namespace {
ExceptionCounters local_exceptions;
}

ExceptionCounters &exception_counters(SharedStats *stats) noexcept {
    return stats ? stats->exceptions : local_exceptions;
}

SharedStats *create_shared_stats() {
    void *memory = ::mmap(nullptr, sizeof(SharedStats), PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if(memory == MAP_FAILED) {
        return nullptr;
    }
    return new(memory) SharedStats();
}

void destroy_shared_stats(SharedStats *stats) {
    if(!stats) {
        return;
    }
    stats->~SharedStats();
    ::munmap(stats, sizeof(SharedStats));
}

Stats snapshot(const SharedStats *stats) {
    Stats result;
    if(stats) {
        result.accepted = stats->accepted.load();
        result.rejected = stats->rejected.load();
        result.core_connect_errors = stats->core_connect_errors.load();
        result.active = stats->active.load();
        result.peak_active = stats->peak_active.load();
        result.completed = stats->completed.load();
        result.relay_errors = stats->relay_errors.load();
        result.bytes_to_core = stats->bytes_to_core.load();
        result.bytes_from_core = stats->bytes_from_core.load();

        // The SSH worker is the sole writer. A sequence lock gives Core one
        // coherent diagnostic view without placing a process-shared mutex in
        // the connection path.
        for(unsigned attempt = 0; attempt < 4; ++attempt) {
            const auto before = stats->ssh.admission_sequence.load(std::memory_order_acquire);
            if(before & 1U) continue;

            SshAdmissionStats admission;
            admission.tracked_addresses = stats->ssh.tracked_addresses;
            admission.active_sessions = stats->ssh.active_sessions;
            admission.recent_failures = stats->ssh.recent_failures;
            admission.total_failures = stats->ssh.total_failures;
            admission.bans_started = stats->ssh.bans_started;
            admission.banned_rejections = stats->ssh.banned_rejections;
            admission.terminal_violations = stats->ssh.terminal_violations;
            const auto count = std::min(
                stats->ssh.ban_count, stats->ssh.bans.size());
            admission.bans.reserve(count);
            for(std::size_t index = 0; index < count; ++index) {
                const auto& ban = stats->ssh.bans[index];
                admission.bans.push_back({ban.address.data(), ban.remaining_seconds});
            }

            const auto after = stats->ssh.admission_sequence.load(std::memory_order_acquire);
            if(before == after && !(after & 1U)) {
                result.ssh_admission = std::move(admission);
                break;
            }
        }
    }

    // Include startup failures recorded before shared storage existed or after
    // it was released. Shared counters remain visible across the broker fork.
    result.exceptions.session_storage_failed =
        local_exceptions.session_storage_failed.load() +
        (stats ? stats->exceptions.session_storage_failed.load() : 0);
    result.exceptions.session_relay_failed =
        local_exceptions.session_relay_failed.load() +
        (stats ? stats->exceptions.session_relay_failed.load() : 0);
    result.exceptions.session_worker_failed =
        local_exceptions.session_worker_failed.load() +
        (stats ? stats->exceptions.session_worker_failed.load() : 0);
    result.exceptions.ssh_worker_start_failed =
        local_exceptions.ssh_worker_start_failed.load() +
        (stats ? stats->exceptions.ssh_worker_start_failed.load() : 0);
    result.exceptions.ssh_listener_failed =
        local_exceptions.ssh_listener_failed.load() +
        (stats ? stats->exceptions.ssh_listener_failed.load() : 0);
    result.exceptions.plain_listener_failed =
        local_exceptions.plain_listener_failed.load() +
        (stats ? stats->exceptions.plain_listener_failed.load() : 0);
    result.exceptions.broker_monitor_failed =
        local_exceptions.broker_monitor_failed.load() +
        (stats ? stats->exceptions.broker_monitor_failed.load() : 0);
    result.exceptions.stats_snapshot_failed =
        local_exceptions.stats_snapshot_failed.load() +
        (stats ? stats->exceptions.stats_snapshot_failed.load() : 0);
    result.exceptions.ssh_authentication_failed =
        local_exceptions.ssh_authentication_failed.load() +
        (stats ? stats->exceptions.ssh_authentication_failed.load() : 0);
    result.exceptions.ssh_session_failed =
        local_exceptions.ssh_session_failed.load() +
        (stats ? stats->exceptions.ssh_session_failed.load() : 0);
    return result;
}

void publish_ssh_admission(
    SharedStats *stats,
    const SshAdmissionStats& admission) noexcept {

    if(!stats) return;
    const auto sequence = stats->ssh.admission_sequence.load(std::memory_order_relaxed);
    stats->ssh.admission_sequence.store(sequence + 1U, std::memory_order_release);

    stats->ssh.tracked_addresses = admission.tracked_addresses;
    stats->ssh.active_sessions = admission.active_sessions;
    stats->ssh.recent_failures = admission.recent_failures;
    stats->ssh.total_failures = admission.total_failures;
    stats->ssh.bans_started = admission.bans_started;
    stats->ssh.banned_rejections = admission.banned_rejections;
    stats->ssh.terminal_violations = admission.terminal_violations;
    stats->ssh.ban_count = std::min(
        admission.bans.size(), stats->ssh.bans.size());

    for(std::size_t index = 0; index < stats->ssh.ban_count; ++index) {
        auto& destination = stats->ssh.bans[index];
        destination = {};
        const auto& source = admission.bans[index];
        const auto size = std::min(source.address.size(), destination.address.size() - 1U);
        std::memcpy(destination.address.data(), source.address.data(), size);
        destination.remaining_seconds = source.remaining_seconds;
    }

    stats->ssh.admission_sequence.store(sequence + 2U, std::memory_order_release);
}

void publish_ssh_ban_event(
    SharedStats *stats,
    const std::string_view address,
    const std::string_view reason) noexcept {

    if(!stats) return;
    const auto generation = stats->ssh.ban_event_sequence.load(std::memory_order_relaxed) + 1U;
    auto& event = stats->ssh.ban_events[
        (generation - 1U) % stats->ssh.ban_events.size()];
    event.generation.store(0, std::memory_order_relaxed);
    event.address = {};
    event.reason = {};
    const auto address_size = std::min(address.size(), event.address.size() - 1U);
    const auto reason_size = std::min(reason.size(), event.reason.size() - 1U);
    std::memcpy(event.address.data(), address.data(), address_size);
    std::memcpy(event.reason.data(), reason.data(), reason_size);
    event.generation.store(generation, std::memory_order_release);
    stats->ssh.ban_event_sequence.store(generation, std::memory_order_release);
}

std::vector<SshBanEvent> ssh_ban_events(
    const SharedStats *stats,
    std::uint64_t& cursor) {

    std::vector<SshBanEvent> result;
    if(!stats) return result;
    const auto newest = stats->ssh.ban_event_sequence.load(std::memory_order_acquire);
    const auto oldest = newest > stats->ssh.ban_events.size()
        ? newest - stats->ssh.ban_events.size() + 1U : 1U;
    const auto first = std::max(cursor + 1U, oldest);
    result.reserve(newest >= first ? newest - first + 1U : 0U);

    for(auto generation = first; generation <= newest; ++generation) {
        const auto& event = stats->ssh.ban_events[
            (generation - 1U) % stats->ssh.ban_events.size()];
        if(event.generation.load(std::memory_order_acquire) != generation) continue;
        result.push_back({event.address.data(), event.reason.data()});
    }
    cursor = newest;
    return result;
}

// Keep the authorization decision independent from getsockopt so every
// fail-closed branch can be covered without forging kernel credentials.
bool unix_peer_allowed(const pid_t peer_pid, const uid_t peer_uid,
                       const std::vector<uid_t>& allowed_uids) noexcept {
    const bool valid_process = peer_pid > 0;
    const bool trusted_user = std::find(
        allowed_uids.begin(), allowed_uids.end(), peer_uid) != allowed_uids.end();
    return valid_process && trusted_user;
}

int create_unix_listener(const std::string& path) { return make_unix_listener(path); }

int DuplexRelay::run(int left, int right, const std::atomic<bool> &stop, SharedStats *stats,
                     std::atomic<std::uint64_t> *bytes_left_to_right,
                     std::atomic<std::uint64_t> *bytes_right_to_left, int idle_timeout_ms) const {
    // Each direction owns one bounded pending buffer. Reads pause until that
    // buffer is drained, providing backpressure without unbounded allocation.
    struct Direction {
        int source;
        int destination;
        std::array<char, 65536> data{};
        std::size_t size = 0;
        std::size_t offset = 0;
        bool eof = false;
    };
    Direction directions[2]{{left, right}, {right, left}};
    auto last_activity = std::chrono::steady_clock::now();
    for(int fd : {left, right}) {
        const int flags = ::fcntl(fd, F_GETFL);
        if(flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            return -1;
        }
    }
    while(!stop.load(std::memory_order_relaxed)) {
        const bool idle_timed_out =
            idle_timeout_ms > 0 && std::chrono::steady_clock::now() - last_activity >=
                                       std::chrono::milliseconds(idle_timeout_ms);
        if(idle_timed_out) {
            errno = ETIMEDOUT;
            return -1;
        }
        const bool input_finished = directions[0].eof && directions[1].eof;
        const bool buffers_drained = directions[0].size == directions[0].offset &&
                                     directions[1].size == directions[1].offset;
        if(input_finished && buffers_drained) {
            return 0;
        }
        pollfd descriptors[2]{{left, 0, 0}, {right, 0, 0}};
        for(unsigned i = 0; i < 2; ++i) {
            auto &direction = directions[i];
            const bool buffer_empty = direction.size == direction.offset;
            const bool can_read = !direction.eof && buffer_empty;
            if(can_read) {
                descriptors[i].events |= POLLIN;
            }
            if(!buffer_empty) {
                descriptors[1U - i].events |= POLLOUT;
            }
        }
        // poll reports HUP/ERR even with events == 0. Ignore endpoints that
        // cannot currently make progress (including while draining a buffer).
        for(auto &descriptor : descriptors) {
            if(descriptor.events == 0) {
                descriptor.fd = -1;
            }
        }
        int ready;
        bool poll_interrupted;
        do {
            ready = ::poll(descriptors, 2, 250);
            poll_interrupted = ready < 0 && errno == EINTR;
        } while(poll_interrupted);
        if(ready < 0) {
            return -1;
        }
        for(unsigned i = 0; i < 2; ++i) {
            const bool invalid_descriptor = descriptors[i].revents & POLLNVAL;
            const bool poll_error = descriptors[i].revents & POLLERR;
            const bool hung_up = descriptors[i].revents & POLLHUP;
            if(invalid_descriptor) {
                errno = EBADF;
                return -1;
            }
            if(poll_error) {
                int error = 0;
                socklen_t length = sizeof(error);
                if(::getsockopt(descriptors[i].fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0) {
                    return -1;
                }
                errno = error ? error : EIO;
                return -1;
            }
            if(hung_up) {
                // A full hangup cannot receive replies. Stop the reverse
                // direction, but drain any remaining input before forwarding EOF.
                // A read EOF alone remains a half-close and allows replies.
                auto &reverse = directions[1U - i];
                reverse.eof = true;
                reverse.offset = reverse.size;
            }
        }
        for(unsigned i = 0; i < 2; ++i) {
            auto &direction = directions[i];
            const bool hung_up = descriptors[i].revents & POLLHUP;
            const bool read_ready = descriptors[i].revents & POLLIN;
            const bool buffer_empty = direction.size == direction.offset;
            const bool can_read = !direction.eof && buffer_empty;
            const bool should_read = can_read && (read_ready || hung_up);
            if(should_read) {
                const auto count =
                    ::read(direction.source, direction.data.data(), direction.data.size());
                if(count > 0) {
                    direction.size = static_cast<std::size_t>(count);
                    direction.offset = 0;
                    last_activity = std::chrono::steady_clock::now();
                } else if(count == 0) {
                    direction.eof = true;
                    ::shutdown(direction.destination, SHUT_WR);
                } else {
                    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
                    const bool interrupted = errno == EINTR;
                    const bool retryable = would_block || interrupted;
                    if(!retryable) {
                        return -1;
                    }
                    if(hung_up && would_block) {
                        errno = ECONNRESET;
                        return -1;
                    }
                }
            }
            const bool write_ready = descriptors[1U - i].revents & POLLOUT;
            const bool data_pending = direction.size > direction.offset;
            if(write_ready && data_pending) {
                const auto count =
                    ::send(direction.destination, direction.data.data() + direction.offset,
                           direction.size - direction.offset, MSG_NOSIGNAL);
                if(count > 0) {
                    last_activity = std::chrono::steady_clock::now();
                    direction.offset += static_cast<std::size_t>(count);
                    if(stats) {
                        auto &counter = i == 0 ? stats->bytes_to_core : stats->bytes_from_core;
                        counter.fetch_add(static_cast<std::uint64_t>(count));
                    }
                    auto *direct_counter = i == 0 ? bytes_left_to_right : bytes_right_to_left;
                    if(direct_counter) {
                        direct_counter->fetch_add(static_cast<std::uint64_t>(count));
                    }
                } else if(count == 0) {
                    errno = EPIPE;
                    return -1;
                } else {
                    const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
                    const bool interrupted = errno == EINTR;
                    const bool retryable = would_block || interrupted;
                    if(!retryable) {
                        return -1;
                    }
                }
            }
        }
    }
    return 0;
}

int BrokerServer::run(int stop_fd, const std::atomic<bool> *stop) {
    // Listener setup is all-or-nothing. Once published, the filesystem socket
    // remains owned by this scope and is removed on every normal exit path.
    broker_stop.store(false, std::memory_order_relaxed);
    struct sigaction action{};
    action.sa_handler = request_stop;
    ::sigemptyset(&action.sa_mask);
    ::sigaction(SIGINT, &action, nullptr);
    ::sigaction(SIGTERM, &action, nullptr);
    const int unix_listener = config_.unix_socket_path.empty()
        ? -1 : make_public_unix_listener(config_);
    if(!config_.unix_socket_path.empty() && unix_listener < 0) return -1;

    const int tcp_listener = config_.tcp_enabled ? make_tcp_listener(config_) : -1;
    if(config_.tcp_enabled && tcp_listener < 0) {
        const int saved = errno;
        if(unix_listener >= 0) ::close(unix_listener);
        if(!config_.unix_socket_path.empty()) ::unlink(config_.unix_socket_path.c_str());
        errno = saved;
        return -1;
    }
    // Workers are joined by the broker thread. The done flag permits prompt
    // reaping without detaching threads that still borrow broker state.
    struct Session {
        std::thread worker;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::vector<Session> sessions;
    try {
        sessions.reserve(config_.max_active_sessions);
    } catch(...) {
        if(unix_listener >= 0) ::close(unix_listener);
        if(tcp_listener >= 0) ::close(tcp_listener);
        if(!config_.unix_socket_path.empty()) ::unlink(config_.unix_socket_path.c_str());
        errno = ENOMEM;
        ++exception_counters(stats_).session_storage_failed;
        return static_cast<int>(Failure::session_storage);
    }
    std::atomic<std::uint64_t> active_sessions{0};
    int result = 0;
    while(!broker_stop.load(std::memory_order_relaxed)) {
        if(stop && stop->load(std::memory_order_relaxed)) {
            break;
        }
        for(auto it = sessions.begin(); it != sessions.end();) {
            if(it->done->load(std::memory_order_acquire)) {
                if(it->worker.joinable()) {
                    it->worker.join();
                }
                it = sessions.erase(it);
            } else {
                ++it;
            }
        }
        pollfd descriptors[3]{
            {unix_listener, static_cast<short>(unix_listener >= 0 ? POLLIN : 0), 0},
            {tcp_listener, static_cast<short>(tcp_listener >= 0 ? POLLIN : 0), 0},
            {stop_fd, static_cast<short>(stop_fd >= 0 ? POLLIN : 0), 0},
        };

        int ready = 0;
        bool poll_interrupted = false;
        do {
            ready = ::poll(descriptors, 3, 250);
            poll_interrupted = ready < 0 && errno == EINTR;
        } while(poll_interrupted);

        if(ready < 0) {
            result = -1;
            break;
        }

        const bool unix_failed = descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL);
        const bool tcp_failed = descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL);
        if(unix_failed || tcp_failed) {
            result = -1;
            break;
        }

        const bool stop_descriptor_ready = stop_fd >= 0 &&
            (descriptors[2].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL));
        if(stop_descriptor_ready) {
            broker_stop.store(true, std::memory_order_relaxed);
            continue;
        }
        if(ready == 0) continue;

        const bool unix_ready = descriptors[0].revents & POLLIN;
        const bool tcp_ready = descriptors[1].revents & POLLIN;

        // Unix CLI ingress requires an authenticated handoff. Generic TCP
        // brokers forward the component preamble supplied by their caller.
        int ready_listener = -1;
        auto ingress_authentication = IngressAuthentication::cli_handoff;
        if(unix_ready) {
            ready_listener = unix_listener;
        }
        else if(tcp_ready) {
            ready_listener = tcp_listener;
            ingress_authentication = IngressAuthentication::configured_preamble;
        }
        if(ready_listener < 0) continue;

        sockaddr_storage peer {};
        socklen_t peer_size = sizeof(peer);
        const int client = ::accept4(
            ready_listener, reinterpret_cast<sockaddr*>(&peer), &peer_size, SOCK_CLOEXEC);
        if(client < 0) continue;
        if(stats_) stats_->accepted.fetch_add(1);

        bool allowed = false;
        if(unix_ready) {
            allowed = unix_socket_peer_allowed(client, config_);
        }
        else {
            const auto* ipv4_peer = reinterpret_cast<const sockaddr_in*>(&peer);
            std::array<char, INET_ADDRSTRLEN> peer_text {};
            const char* converted = ::inet_ntop(
                AF_INET, &ipv4_peer->sin_addr, peer_text.data(), peer_text.size());

            const std::string peer_ip = converted != nullptr
                ? converted
                : std::string {};
            allowed = std::any_of(
                config_.allowed_ips.begin(), config_.allowed_ips.end(),
                [&peer_ip](const std::string& value) {
                    return value == "*" || value == "all" || value == peer_ip;
                });
        }

        if(!allowed) {
            if(stats_) stats_->rejected.fetch_add(1);
            ::close(client);
            continue;
        }

        if(active_sessions.load(std::memory_order_relaxed) >= config_.max_active_sessions) {
            if(stats_) {
                stats_->rejected.fetch_add(1);
                stats_->capacity_rejected.fetch_add(1);
            }
            ::close(client);
            continue;
        }

        active_sessions.fetch_add(1, std::memory_order_relaxed);
        if(stats_) {
            const auto active = stats_->active.fetch_add(1) + 1;
            auto peak = stats_->peak_active.load();
            while(active > peak && !stats_->peak_active.compare_exchange_weak(peak, active)) {
            }
        }

        try {
            auto done = std::make_shared<std::atomic<bool>>(false);
            Session session;
            session.done = done;
            // Authenticate and build the Core preamble inside the worker before
            // opening the Core connection, so rejected peers send Core no data.
            session.worker =
                std::thread([client, path = config_.comm_path, preamble = config_.preamble,
                             ssh_credential = config_.ssh_component_credential,
                             stats = stats_, done, &active_sessions,
                             ingress_authentication] () mutable {
                    int core = -1;
                    int relay_result = 0;
                    try {
                        const bool ingress_ready = authenticate_ingress(
                            ingress_authentication, client, ssh_credential, preamble);
                        if(!ingress_ready) {
                            if(stats) stats->rejected.fetch_add(1);
                        }
                        else {
                            core = connect_unix(path);
                        }
                        bool preamble_forwarded = core >= 0;
                        {
                            sx::crypto::Cleanse preamble_cleanse{preamble};
                            if(preamble_forwarded && !preamble.empty()) {
                                preamble_forwarded =
                                    write_all(core, preamble.data(), preamble.size()) == 0;
                            }
                        }
                        preamble.clear();
                        if(preamble_forwarded) {
                            relay_result = DuplexRelay{}.run(client, core, broker_stop, stats);
                        } else if(ingress_ready && stats) {
                            stats->core_connect_errors.fetch_add(1);
                        }
                    } catch(...) {
                        relay_result = -1;
                        ++exception_counters(stats).session_relay_failed;
                    }
                    if(core >= 0) {
                        ::close(core);
                    }
                    ::close(client);
                    if(stats) {
                        if(relay_result != 0) {
                            stats->relay_errors.fetch_add(1);
                        }
                        stats->active.fetch_sub(1);
                        stats->completed.fetch_add(1);
                    }
                    active_sessions.fetch_sub(1, std::memory_order_relaxed);
                    done->store(true, std::memory_order_release);
                });
            sessions.emplace_back(std::move(session));
        } catch(...) {
            ::close(client);
            active_sessions.fetch_sub(1, std::memory_order_relaxed);
            if(stats_) {
                stats_->active.fetch_sub(1);
                stats_->rejected.fetch_add(1);
            }
            ++exception_counters(stats_).session_worker_failed;
        }
    }
    broker_stop.store(true, std::memory_order_relaxed);
    if(unix_listener >= 0) {
        ::close(unix_listener);
    }
    if(tcp_listener >= 0) {
        ::close(tcp_listener);
    }
    if(!config_.unix_socket_path.empty()) {
        ::unlink(config_.unix_socket_path.c_str());
    }
    for(auto &session : sessions) {
        if(session.worker.joinable()) {
            session.worker.join();
        }
    }
    return result;
}

} // namespace sx::comm::stream

namespace sx::comm::cli {

std::string handshake(Transport transport) {
    switch(transport) {
        case Transport::ssh:
            return {ssh_cli_handshake.data(), ssh_cli_handshake.size()};
        case Transport::gui:
            return {gui_cli_handshake.data(), gui_cli_handshake.size()};
        case Transport::local:
            return {local_cli_handshake.data(), local_cli_handshake.size()};
    }
    return {};
}

namespace {

int run_plain_listener(const BrokerConfig &config, int stop_fd, const std::atomic<bool> *stop,
                       stream::SharedStats *stats) noexcept {
    try {
        return CliBrokerServer(config, stats).run(stop_fd, stop);
    } catch(...) {
        errno = EIO;
        ++stream::exception_counters(stats).plain_listener_failed;
        return static_cast<int>(stream::Failure::plain_listener);
    }
}

#ifdef USE_LIBSSH
int run_ssh_worker(const SshConfig &config, const std::string &path, const std::atomic<bool> &stop,
                   stream::SharedStats *stats) noexcept {
    try {
        return run_ssh_listener(config, path, stop, stats);
    } catch(...) {
        ++stream::exception_counters(stats).ssh_listener_failed;
        return static_cast<int>(stream::Failure::ssh_listener);
    }
}
#endif

void monitor_broker(pid_t child) {
    // Observe termination without reaping first. This lets us revoke trust
    // while the kernel still reserves the child's PID against reuse.
    siginfo_t child_info{};
    std::uint64_t ban_event_cursor = 0;
    using Clock = std::chrono::steady_clock;
    Clock::time_point next_report{};
    std::uint64_t reported_failures = 0;
    int observed = 0;
    while(true) {
        child_info = {};
        observed = ::waitid(P_PID, child, &child_info, WEXITED | WNOWAIT | WNOHANG);
        if(observed < 0 && errno == EINTR) continue;

        try {
            // Read cumulative counters in the parent. The broker has no logging backend.
            const bool running = shared_stats && !broker_stopping.load(std::memory_order_relaxed);
            if (running && Clock::now() >= next_report) {
                const auto capacity = shared_stats->capacity_rejected.load();
                const auto connect = shared_stats->core_connect_errors.load();
                const auto relay = shared_stats->relay_errors.load();
                const auto failures = capacity + connect + relay;

                if (failures != reported_failures) {
                    reported_failures = failures;
                    next_report = Clock::now() + std::chrono::minutes(1);
                    helper_debug::emit(helper_debug::Service::relay, helper_debug::next_id(), "relay-errors",
                                       "totals capacity_rejected=" + std::to_string(capacity) +
                                       " core_connect_errors=" + std::to_string(connect) +
                                       " relay_errors=" + std::to_string(relay) +
                                       " active=" + std::to_string(shared_stats->active.load()));
                }
            }

            for(const auto& event : stream::ssh_ban_events(shared_stats, ban_event_cursor)) {
                std::function<void(const stream::SshBanEvent&)> handler;
                {
                    std::lock_guard lock(state_mutex);
                    handler = ssh_ban_event_handler;
                }
                if(handler) handler(event);
            }
        }
        catch(...) {
            ++stream::exception_counters(shared_stats).broker_monitor_failed;
        }

        if(observed < 0 || child_info.si_pid == child) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    {
        std::lock_guard lock(state_mutex);
        broker_live = false;
    }

    int status = 0;
    pid_t result;
    do {
        result = ::waitpid(child, &status, 0);
    } while(result < 0 && errno == EINTR);

    broker_wait_status.store(result == child ? status : -1, std::memory_order_relaxed);
    std::function<void()> handler;
    {
        std::lock_guard lock(state_mutex);
        if(!broker_stopping.load(std::memory_order_relaxed)) {
            handler = internal_failure_handler;
        }
    }
    if(handler) {
        handler();
    }
}

// Used only before startup publishes a running broker to the parent.
void discard_internal_ingress() {
    if(core_listener >= 0) {
        ::close(core_listener);
    }
    core_listener = -1;
    stream::destroy_shared_stats(shared_stats);
    shared_stats = nullptr;
}

} // namespace

int run_brokers(BrokerConfig config, SshConfig *ssh, int stop_fd,
                stream::SharedStats *stats) {
    // BrokerServer is also used by the HTTP API, where generic TCP is valid.
    // Administrative CLI ingress is deliberately limited to Unix and SSH.
    config.tcp_enabled = false;

    if(!ssh) {
        return run_plain_listener(config, stop_fd, nullptr, stats);
    }

#ifndef USE_LIBSSH
    errno = ENOTSUP;
    return -1;
#else
    if(!ssh->init_component_credential()) {
        errno = EIO;
        return static_cast<int>(stream::Failure::ssh_worker_start);
    }
    config.ssh_component_credential = ssh->component_credential;

    std::atomic<bool> stop{false};
    int ssh_result = 0;
    std::thread worker;
    try {
        worker = std::thread([&] {
            ssh_result = run_ssh_worker(
                *ssh, ssh->cli_socket_path, stop, stats);
            stop.store(true, std::memory_order_relaxed);
        });
    } catch(...) {
        errno = EAGAIN;
        ++stream::exception_counters(stats).ssh_worker_start_failed;
        return static_cast<int>(stream::Failure::ssh_worker_start);
    }

    const int plain_result = run_plain_listener(config, stop_fd, &stop, stats);
    stop.store(true, std::memory_order_relaxed);
    worker.join();

    const bool listener_failed = plain_result != 0 || ssh_result != 0;
    if(listener_failed) {
        errno = EIO;
        return ssh_result != 0 ? ssh_result : plain_result;
    }
    return 0;
#endif
}

int start_internal_broker(BrokerConfig config, SshConfig *ssh) {
#ifndef USE_LIBSSH
    if(ssh) {
        errno = ENOTSUP;
        return -1;
    }
#endif
    std::lock_guard lock(state_mutex);
    const bool already_started = core_listener >= 0 || broker_pid > 0;
    if(already_started) {
        errno = EALREADY;
        return -1;
    }

    shared_stats = stream::create_shared_stats();
    if(!shared_stats) {
        return -1;
    }

    const std::string path = "@smithproxy-cli-" + std::to_string(::getpid());
    core_listener = stream::create_unix_listener(path);
    if(core_listener < 0) {
        const int saved_errno = errno;
        discard_internal_ingress();
        errno = saved_errno;
        return -1;
    }

    int controls[2] = {-1, -1};
    if(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, controls) != 0) {
        const int saved_errno = errno;
        discard_internal_ingress();
        errno = saved_errno;
        return -1;
    }

    const pid_t child = ::fork();
    if(child < 0) {
        const int saved_errno = errno;
        ::close(controls[0]);
        ::close(controls[1]);
        discard_internal_ingress();
        errno = saved_errno;
        return -1;
    }

    if(child == 0) {
        ::close(controls[0]);
        ::close(core_listener);
        if(!adopt_public_socket_identity(config)) {
            ::_exit(EXIT_FAILURE);
        }
        config.comm_path = path;
        const int result = run_brokers(config, ssh, controls[1], shared_stats);
        ::_exit(result == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    ::close(controls[1]);
    broker_control = controls[0];
    broker_pid = child;
    broker_live = true;
    broker_stopping.store(false, std::memory_order_relaxed);
    try {
        broker_monitor = std::thread(monitor_broker, child);
    } catch(...) {
        // Closing the control channel asks the child to stop before we reap it.
        ::close(broker_control);
        broker_control = -1;
        while(::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {
        }
        broker_pid = -1;
        broker_live = false;
        discard_internal_ingress();
        errno = EAGAIN;
        ++stream::exception_counters().broker_monitor_failed;
        return static_cast<int>(stream::Failure::broker_monitor);
    }
    return 0;
}

int prepare_external_ingress(const std::string &path) {
    std::lock_guard lock(state_mutex);
    if(core_listener >= 0 || broker_pid > 0) {
        errno = EALREADY;
        return -1;
    }
    core_listener = sx::comm::stream::create_unix_listener(path);
    if(core_listener < 0) {
        return -1;
    }
    owned_path = path;
    return 0;
}

int ingress_fd() {
    std::lock_guard lock(state_mutex);
    if(core_listener < 0) {
        errno = ENOTCONN;
        return -1;
    }
    return ::fcntl(core_listener, F_DUPFD_CLOEXEC, 0);
}

bool ingress_peer_allowed(const int fd) noexcept {

    pid_t expected_pid = -1;
    bool has_external_broker = false;
    {
        const auto guard = std::scoped_lock(state_mutex);
        expected_pid = broker_pid;
        has_external_broker = !owned_path.empty();
    }

    // An explicitly configured external broker is protected by its deployment-
    // owned filesystem socket. The built-in abstract socket has no filesystem
    // ACL, so only the exact child broker process may enter Core through it.
    if(has_external_broker) return true;
    if(expected_pid <= 0) return false;

    ucred peer{};
    socklen_t size = sizeof(peer);
    const bool credentials_read =
        ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
        size == sizeof(peer);
    return credentials_read && peer.pid == expected_pid;
}

bool receive_handshake(int fd, Transport& transport, int timeout_ms) {
    if(timeout_ms <= 0) {
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::array<char, ssh_cli_handshake.size()> received{};
    std::size_t offset = 0;

    while(offset < received.size()) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if(remaining <= std::chrono::steady_clock::duration::zero()) {
            return false;
        }

        const auto wait_ms = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
        pollfd descriptor{fd, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, static_cast<int>(wait_ms));
        const bool poll_interrupted = ready < 0 && errno == EINTR;
        if(poll_interrupted) {
            continue;
        }

        const bool read_ready = ready > 0 && (descriptor.revents & POLLIN);
        if(!read_ready) {
            return false;
        }

        const auto count =
            ::recv(fd, received.data() + offset, received.size() - offset, MSG_DONTWAIT);
        if(count < 0) {
            const bool would_block = errno == EAGAIN || errno == EWOULDBLOCK;
            const bool interrupted = errno == EINTR;
            const bool retryable = would_block || interrupted;
            if(retryable) {
                continue;
            }
        }

        if(count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }

    if(received == ssh_cli_handshake) {
        transport = Transport::ssh;
    } else if(received == gui_cli_handshake) {
        transport = Transport::gui;
    } else if(received == local_cli_handshake) {
        transport = Transport::local;
    } else {
        return false;
    }
    return true;
}

int stop_broker() {
    pid_t child = -1;
    int control = -1;
    {
        std::lock_guard lock(state_mutex);
        broker_stopping.store(true, std::memory_order_relaxed);
        if(core_listener >= 0) {
            ::close(core_listener);
            core_listener = -1;
        }
        if(!owned_path.empty()) {
            ::unlink(owned_path.c_str());
            owned_path.clear();
        }
        child = broker_pid;
        control = broker_control;
        broker_control = -1;
    }
    if(control >= 0) {
        const char stop = 1;
        (void)::send(control, &stop, sizeof(stop), MSG_NOSIGNAL);
        ::close(control);
    } else if(child > 0) {
        ::kill(child, SIGTERM);
    }
    if(broker_monitor.joinable()) {
        broker_monitor.join();
    }
    const int status = broker_wait_status.load(std::memory_order_relaxed);
    {
        std::lock_guard lock(state_mutex);
        broker_pid = -1;
        broker_live = false;
        sx::comm::stream::destroy_shared_stats(shared_stats);
        shared_stats = nullptr;
    }
    if(child <= 0) {
        return 0;
    }
    return status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS ? 0 : -1;
}

pid_t internal_broker_pid() noexcept {
    std::lock_guard lock(state_mutex);
    return broker_pid;
}

bool trusted_internal_broker_peer(const pid_t peer_pid) noexcept {
    std::lock_guard lock(state_mutex);
    return peer_pid > 0 && broker_live && broker_pid == peer_pid && owned_path.empty();
}

void set_internal_failure_handler(std::function<void()> handler) {
    std::lock_guard lock(state_mutex);
    internal_failure_handler = std::move(handler);
}

void set_ssh_ban_event_handler(
    std::function<void(const stream::SshBanEvent&)> handler) {

    std::lock_guard lock(state_mutex);
    ssh_ban_event_handler = std::move(handler);
}

sx::comm::stream::Stats stats() noexcept {
    std::lock_guard lock(state_mutex);
    try {
        return sx::comm::stream::snapshot(shared_stats);
    }
    catch(...) {
        ++stream::exception_counters(shared_stats).stats_snapshot_failed;
        return {};
    }
}

bool uses_external_broker() noexcept {
    std::lock_guard lock(state_mutex);
    return !owned_path.empty();
}
std::string external_path() {
    std::lock_guard lock(state_mutex);
    return owned_path;
}

} // namespace sx::comm::cli
