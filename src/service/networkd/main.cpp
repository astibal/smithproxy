#include "backend.hpp"
#include "routing.hpp"
#include "control.hpp"
#include "client.hpp"
#include "interfaces.hpp"
#include "tenant.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace sx::networkd {
namespace {
using clock = std::chrono::steady_clock;

// Close descriptors on every exceptional exit from daemon startup or dispatch.
struct descriptor {
    int fd = -1;

    explicit descriptor(int value = -1) : fd(value) {}

    ~descriptor() {
        if(fd >= 0) {
            ::close(fd);
        }
    }

    descriptor(const descriptor&) = delete;
    descriptor& operator=(const descriptor&) = delete;
};

// Never unlink an existing socket: a second daemon must not steal the endpoint.
class listener {
  public:
    listener(const std::string& path, uid_t allowed_uid) : path_(path) {
        sockaddr_un address{};
        if(path.empty() || path.size() >= sizeof(address.sun_path)) {
            throw std::runtime_error("invalid control socket path");
        }
        socket_.fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if(socket_.fd < 0) {
            throw std::runtime_error("cannot create control socket");
        }
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        if(::bind(socket_.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
            throw std::runtime_error("cannot bind control socket (existing paths are not removed)");
        }
        if(::chown(path.c_str(), allowed_uid, getegid()) < 0 || ::chmod(path.c_str(), 0600) < 0 ||
           ::listen(socket_.fd, 16) < 0) {
            ::unlink(path.c_str());
            throw std::runtime_error("cannot secure control socket");
        }
    }

    ~listener() {
        ::unlink(path_.c_str());
    }

    int fd() const {
        return socket_.fd;
    }

  private:
    std::string path_;
    descriptor socket_;
};

// Buffer at most one reply per peer; slow readers cannot block daemon progress.
struct peer {
    int fd;
    bool reply_pending = false;
    wire_response reply{};
    clock::time_point deadline = clock::now() + std::chrono::seconds(5);
};

// Reject unauthenticated peers before reading any commands, even with permissive parents.
void accept_peer(int server, uid_t allowed_uid, std::vector<peer>& peers) {
    const int fd = ::accept4(server, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if(fd < 0) {
        return;
    }
    ucred credentials{};
    socklen_t length = sizeof(credentials);
    const bool authenticated =
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) == 0 &&
        length == sizeof(credentials) && (credentials.uid == allowed_uid || credentials.uid == 0);
    if(!authenticated || peers.size() >= 64) {
        ::close(fd);
        return;
    }
    peers.push_back({fd});
}

// Receive exactly one record; malformed lengths close the connection without dispatch.
bool service_peer(peer& client, short events, const control_actions& actions) {
    const bool failed = (events & (POLLERR | POLLHUP | POLLNVAL)) != 0;
    if(failed || clock::now() >= client.deadline) {
        return false;
    }
    if(client.reply_pending && (events & POLLOUT)) {
        const auto sent = ::send(client.fd, &client.reply, sizeof(client.reply), MSG_NOSIGNAL);
        if(sent == sizeof(client.reply)) {
            client.reply_pending = false;
            client.deadline = clock::now() + std::chrono::seconds(5);
        } else {
            const bool retryable =
                sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
            if(!retryable) {
                return false;
            }
        }
    } else if(!client.reply_pending && (events & POLLIN)) {
        wire_request request{};
        const auto received = ::recv(client.fd, &request, sizeof(request), MSG_TRUNC);
        if(received != sizeof(request)) {
            return false;
        }
        client.reply = handle_request(request, actions);
        client.reply_pending = true;
        client.deadline = clock::now() + std::chrono::seconds(5);
    }
    return true;
}

// Consume a service signal; reload errors keep the current process and rules alive.
bool handle_signal(int fd, short events, const control_actions& actions) {
    if(events & POLLIN) {
        signalfd_siginfo signal{};
        if(::read(fd, &signal, sizeof(signal)) == sizeof(signal)) {
            if(signal.ssi_signo == SIGHUP) {
                try {
                    actions.reload();
                } catch(const std::exception& error) {
                    std::cerr << "reload failed: " << error.what() << '\n';
                }
            } else {
                return false;
            }
        }
    }
    return true;
}

// Coalesce bursts of topology notifications, with a periodic recovery rescan.
void refresh_topology(topology_monitor& monitor, short events, backend& firewall,
                      const configuration& configured, bool& topology_pending,
                      clock::time_point& refresh_at) {
    if(events & (POLLERR | POLLHUP | POLLNVAL)) {
        throw std::runtime_error("topology monitor unavailable");
    }
    if((events & POLLIN) && monitor.drain() && !topology_pending) {
        topology_pending = true;
        refresh_at = clock::now() + std::chrono::milliseconds(200);
    }
    if(clock::now() >= refresh_at) {
        try {
            firewall.configure(configured);
        } catch(const std::exception& error) {
            std::cerr << "topology update failed: " << error.what() << '\n';
        }
        topology_pending = false;
        refresh_at = clock::now() + std::chrono::seconds(30);
    }
}

// Process only peers represented in the poll snapshot, removing disconnected clients.
void dispatch_peers(std::vector<peer>& peers, const std::vector<pollfd>& fds,
                    const control_actions& actions) {
    // Dispatch the original poll snapshot before accepting another peer.
    for(std::size_t i = peers.size(); i > 0; --i) {
        if(!service_peer(peers[i - 1], fds[i + 2].revents, actions)) {
            ::close(peers[i - 1].fd);
            peers.erase(peers.begin() + i - 1);
        }
    }
}

// Signal systemd readiness only after initial configuration has committed in the kernel.
void notify_service_ready() {
    const char* endpoint = std::getenv("NOTIFY_SOCKET");
    if(!endpoint || !*endpoint) {
        return;
    }
    sockaddr_un address{};
    const auto length = std::strlen(endpoint);
    if(length >= sizeof(address.sun_path) || (endpoint[0] != '/' && endpoint[0] != '@')) {
        throw std::runtime_error("invalid systemd notify socket");
    }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, endpoint, length);
    const bool abstract = endpoint[0] == '@';
    if(abstract) {
        address.sun_path[0] = '\0';
    }
    descriptor socket(::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    const auto address_length =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + length + (abstract ? 0 : 1));
    constexpr char ready[] = "READY=1\nSTATUS=Networking rules applied";
    const auto sent = ::sendto(socket.fd, ready, sizeof(ready) - 1, MSG_NOSIGNAL,
                               reinterpret_cast<sockaddr*>(&address), address_length);
    if(sent != sizeof(ready) - 1) {
        throw std::runtime_error("cannot notify systemd readiness");
    }
}

// Emit health transitions only; checks never silently rewrite administrator state.
void check_health(const control_actions& actions, std::string& previous_health,
                  clock::time_point& health_at) {
    if(clock::now() >= health_at) {
        std::string health;
        try {
            actions.check();
        } catch(const std::exception& error) {
            health = error.what();
        }
        if(health != previous_health) {
            std::cerr << (health.empty() ? "network state recovered"
                                         : "network state drift: " + health)
                      << '\n';
            previous_health = std::move(health);
        }
        health_at = clock::now() + std::chrono::seconds(30);
    }
}

enum class daemon_role { standalone, host, tenant };

// One event loop serves all roles; only the host owns shared routing in service mode.
void run(const std::function<configuration()>& load, const std::string& socket_path,
         uid_t allowed_uid, daemon_role role) {
    ::umask(0077);
    listener server(socket_path, allowed_uid);
    topology_monitor monitor;
    sigset_t signals;
    sigemptyset(&signals);
    for(int signal : {SIGTERM, SIGINT, SIGHUP}) {
        sigaddset(&signals, signal);
    }
    if(sigprocmask(SIG_BLOCK, &signals, nullptr) < 0) {
        throw std::runtime_error("cannot block signals");
    }
    descriptor signal_fd(signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK));
    if(signal_fd.fd < 0) {
        throw std::runtime_error("cannot open signal descriptor");
    }

    host_network networking;
    // Host mode deliberately opens no nftables context and publishes no tenant rules.
    std::unique_ptr<backend> firewall;
    if(role != daemon_role::host) {
        firewall = std::make_unique<backend>();
    }
    const auto apply = [&](const configuration& next) {
        if(role == daemon_role::tenant) {
            // Tenant instances inspect shared state but never acquire its ownership.
            networking.check(next);
            firewall->configure(next);
        } else {
            networking.configure(next, [&] {
                if(firewall) {
                    firewall->configure(next);
                }
            });
        }
    };
    auto configured = load();
    apply(configured);
    notify_service_ready();
    control_actions actions;
    actions.reload = [&] {
        auto next = load();
        const bool shared_change = !same_host_policy(configured, next);
        if(role != daemon_role::standalone && shared_change) {
            throw std::runtime_error("host policy changes require a coordinated service restart");
        }
        if(role == daemon_role::tenant && next.tenant_index != configured.tenant_index) {
            throw std::runtime_error("tenant identity changes require a restart");
        }
        next.paused = configured.paused;
        apply(next);
        configured = std::move(next);
    };
    actions.check = [&] {
        networking.check(configured);
        if(firewall) {
            firewall->check();
        }
    };
    actions.pause = [&](bool paused) {
        if(!firewall) {
            throw std::runtime_error("host service does not own interception");
        }
        auto next = configured;
        next.paused = paused;
        apply(next);
        configured = std::move(next);
    };
    actions.apply = [&](const tuple& flow, unsigned ttl) {
        if(!firewall) {
            throw std::runtime_error("blackhole commands require a tenant service");
        }
        firewall->blackhole(flow, ttl);
    };

    std::vector<peer> peers;
    bool running = true;
    bool topology_pending = false;
    std::string previous_health;
    auto health_at = clock::now() + std::chrono::seconds(30);
    auto refresh_at = clock::now() + std::chrono::seconds(30);
    while(running) {
        std::vector<pollfd> fds{
            {server.fd(), POLLIN, 0}, {monitor.fd(), POLLIN, 0}, {signal_fd.fd, POLLIN, 0}};
        for(const auto& peer : peers) {
            fds.push_back({peer.fd, short(peer.reply_pending ? POLLOUT : POLLIN), 0});
        }
        const int result = ::poll(fds.data(), fds.size(), 200);
        if(result < 0) {
            if(errno == EINTR) {
                continue;
            }
            throw std::runtime_error("daemon poll failed");
        }
        running = handle_signal(signal_fd.fd, fds[2].revents, actions);
        if(!running) {
            break;
        }
        if(firewall) {
            refresh_topology(monitor, fds[1].revents, *firewall, configured, topology_pending,
                             refresh_at);
        } else if(fds[1].revents & POLLIN) {
            monitor.drain();
        }
        check_health(actions, previous_health, health_at);
        dispatch_peers(peers, fds, actions);
        if(fds[0].revents & POLLIN) {
            accept_peer(server.fd(), allowed_uid, peers);
        }
    }
    for(const auto& peer : peers) {
        ::close(peer.fd);
    }
}
} // namespace
} // namespace sx::networkd

namespace {
// Parse credentials once, before opening sockets or modifying host state.
uid_t parse_uid(const char* argument) {
    if(!argument) {
        return geteuid();
    }
    const std::string value(argument);
    const bool numeric =
        !value.empty() && value.find_first_not_of("0123456789") == std::string::npos;
    if(!numeric) {
        throw std::runtime_error("invalid UID");
    }
    const auto parsed = std::stoull(value);
    if(parsed >= static_cast<unsigned long long>(static_cast<uid_t>(-1))) {
        throw std::runtime_error("invalid UID");
    }
    return static_cast<uid_t>(parsed);
}

constexpr const char* usage =
    "Usage: smithproxy-networkd ARCHIVE SOCKET [ALLOWED_UID]\n"
    "       smithproxy-networkd --host ARCHIVE SOCKET [ALLOWED_UID]\n"
    "       smithproxy-networkd --tenant NAME CONFIG_DIR SOCKET [ALLOWED_UID]\n"
    "       smithproxy-networkd {--reload|--check|--pause|--resume} SOCKET\n";
} // namespace

// Standalone mode remains available for isolated tests and explicit manual deployments.
int main(int argc, char** argv) {
    using namespace sx::networkd;
    const std::string command = argc > 1 ? argv[1] : "";
    const bool control_command = command == "--reload" || command == "--check" ||
                                 command == "--pause" || command == "--resume";
    try {
        if(argc == 3 && control_command) {
            client daemon(argv[2]);
            const bool success = command == "--reload"  ? daemon.reload()
                                 : command == "--check" ? daemon.check()
                                 : command == "--pause" ? daemon.pause()
                                                        : daemon.resume();
            if(success) {
                return 0;
            }
            std::cerr << "networkd control: " << daemon.last_error() << '\n';
            return 1;
        }
        if(command == "--host" && (argc == 4 || argc == 5)) {
            run([&] { return load_host_config(argv[2]); }, argv[3],
                parse_uid(argc == 5 ? argv[4] : nullptr), daemon_role::host);
        } else if(command == "--tenant" && (argc == 5 || argc == 6)) {
            run([&] { return load_tenant_config(argv[3], argv[2]); }, argv[4],
                parse_uid(argc == 6 ? argv[5] : nullptr), daemon_role::tenant);
        } else if(!command.empty() && command.front() != '-' && (argc == 3 || argc == 4)) {
            run([&] { return load_config(argv[1]); }, argv[2],
                parse_uid(argc == 4 ? argv[3] : nullptr), daemon_role::standalone);
        } else {
            std::cerr << usage;
            return command == "--help" ? 0 : 2;
        }
        return 0;
    } catch(const std::exception& error) {
        std::cerr << "networkd: " << error.what() << '\n';
        return 1;
    }
}
