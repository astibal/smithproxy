#include "worker_log.hpp"
#include "nft_backend.hpp"
#include "routing.hpp"
#include "control.hpp"
#include "client.hpp"
#include "interfaces.hpp"
#include "channel.hpp"
#include <sys/random.h>
#include <arpa/inet.h>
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
#include <sstream>
#include <stdexcept>
#include <memory>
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

// Coalesce bursts of topology notifications, with a periodic recovery rescan.
bool refresh_topology(topology_monitor& monitor, short events, nft_backend& firewall,
                      const configuration& configured, bool& topology_pending,
                      clock::time_point& refresh_at, event_buffer& event_log) {
    if(events & (POLLERR | POLLHUP | POLLNVAL)) {
        throw std::runtime_error("topology monitor unavailable");
    }
    if((events & POLLIN) && monitor.drain() && !topology_pending) {
        worker_log::debug("interfaces", "topology change, scheduling refresh in 200 ms");
        topology_pending = true;
        refresh_at = clock::now() + std::chrono::milliseconds(200);
    }
    if(clock::now() >= refresh_at) {
        try {
            worker_log::debug("interfaces", "refresh source=%s", topology_pending ? "netlink" : "periodic");
            firewall.configure(configured);
        } catch(const std::exception& error) {
            event_log.append(event_level::error, std::string("topology update failed: ") + error.what());
            std::cerr << "topology update failed: " << error.what() << '\n';
        }
        topology_pending = false;
        refresh_at = clock::now() + std::chrono::seconds(30);
        return true;
    }
    return false;
}

bool check_health(const control_actions& actions, std::string& previous_health,
                  clock::time_point& health_at, event_buffer& event_log) {
    if(clock::now() >= health_at) {
        std::string health;
        try {
            actions.check();
        } catch(const std::exception& error) {
            health = error.what();
        }
        worker_log::debug("health", "kernel check: %s", health.empty() ? "OK" : health.c_str());
        if(health != previous_health) {
            event_log.append(health.empty() ? event_level::info : event_level::warning,
                             health.empty() ? "network state recovered" : "network state drift: " + health);
            std::cerr << (health.empty() ? "network state recovered"
                                         : "network state drift: " + health)
                      << '\n';
            previous_health = std::move(health);
        }
        health_at = clock::now() + std::chrono::seconds(30);
        return true;
    }
    return false;
}

// Allocate network resources only after an enabled document has passed validation.
// Destruction releases owned nftables state before removing the routing prerequisites.
struct active_network {
    topology_monitor monitor;
    host_network routing;
    nft_backend firewall;
    configuration current;
    bool topology_pending = false;
    clock::time_point refresh_at = clock::now() + std::chrono::seconds(30);

    std::string health;
    bool checked = false;
    std::uint64_t refreshes = 0, health_checks = 0;

    // Report the last health sample. Status never forces a kernel dump.
    std::string inspect(operation op) {
        if(op >= operation_routing_list && op <= operation_sysctl_check) {
            return routing.inspect(op, current);
        }
        if(op == operation_stats) {
            return firewall.inspect(op, current) + "\n  Topology refreshes: " + std::to_string(refreshes) +
                   "\n  Health checks: " + std::to_string(health_checks);
        }
        if(op != operation_status) return firewall.inspect(op, current);

        std::ostringstream out;
        out << "Worker\n  PID: " << getpid() << "\n  Health: " << (!checked ? "UNKNOWN" : health.empty() ? "OK" : health)
            << "\n  Monitoring interfaces: rtnetlink (200 ms debounce, 30 s rescan)"
            << "\n\nRouting\n  Management: " << (current.tproxy && current.manage_routing ? "managed" : "unmanaged")
            << "\n  Priority: " << current.routing_priority << "\n  Table: " << current.routing_table
            << "\n  Mark: 0x" << std::hex << current.mark << "/0x" << current.mask
            << "\n\nInterfaces\n  Configured interfaces:";
        for(const auto& name : current.interfaces) out << ' ' << name;
        out << "\n\n" << firewall.inspect(op, current);
        return out.str();
    }

    void apply(configuration next, bool force = false) {
        routing.configure(next, [&] { firewall.configure(next, force); });
        checked = false;
        current = std::move(next);
    }
};

// Disabled configurations release the previous generation. A failed replacement
// retains the last successfully applied generation and returns an error to Core.
void configure(std::unique_ptr<active_network>& active, configuration next) {
    if(!next.active()) {
        active.reset();
        return;
    }
    if(!active) {
        auto initial = std::make_unique<active_network>();
        initial->apply(std::move(next));
        active = std::move(initial);
        return;
    }
    next.paused = active->current.paused;
    // Reconcile missing routes even when the document itself is unchanged.
    active->apply(std::move(next));
}

template<class T>
void reply(int fd, const T& response) {
    const auto count = ::send(fd, &response, sizeof(response), MSG_NOSIGNAL | MSG_DONTWAIT);
    if(count != sizeof(response)) throw std::runtime_error("cannot send NetworkD acknowledgement");
}

// Read the complete candidate before dispatch. Invalid framing closes the
// private channel rather than interpreting leftover chunks as control records.
bool dispatch(int fd, worker_log& log, std::unique_ptr<active_network>& active, event_buffer& events) {
    wire_request request{};
    const auto bytes = ::recv(fd, &request, sizeof(request), MSG_TRUNC);
    if(bytes == 0) return false;
    if(bytes != sizeof(request)) throw std::runtime_error("invalid NetworkD packet");

    const auto operation = ntohs(request.operation);
    if(operation == operation_event_read) {
        reply(fd, handle_event_request(request, events));
        return true;
    }

    config_documents docs;
    if(operation == operation_reload || operation == operation_reload_paused) {
        docs.main = channel::receive_document(fd);
        docs.network = channel::receive_document(fd);
    }

    const auto require_active = [&]() -> active_network& {
        if(!active) throw std::runtime_error("network disabled");
        return *active;
    };
    control_actions actions;
    actions.reload = [&] {
        // The listener projection is generated by Core and contains only scalars.
        // Never resolve an include from a message in the privileged child.
        if(docs.main.find("@include") != std::string::npos) {
            throw std::runtime_error("invalid listener projection");
        }

        worker_log::debug("lifecycle", "received configuration, network.cfg bytes=%zu", docs.network.size());
        auto next = parse_config_files(docs);
        next.paused = operation == operation_reload_paused;
        configure(active, std::move(next));
        events.append(event_level::info, active ? "network applied" : "network disabled");
    };
    actions.check = [&] {
        auto& state = require_active();
        state.routing.check(state.current);
        state.firewall.check();
    };
    actions.pause = [&](bool paused) {
        auto& state = require_active();
        auto next = state.current;
        next.paused = paused;
        state.apply(std::move(next));
        worker_log::debug("lifecycle", "interception %s", paused ? "paused" : "resumed");
    };
    actions.apply = [&](const tuple& flow, unsigned ttl) {
        require_active().firewall.blackhole(flow, ttl);
    };

    std::string report;
    actions.diagnose = [&](sx::networkd::operation op) {
        if(op == operation_debug_read || op == operation_debug_off) {
            report = log.drain(op == operation_debug_read);
            return;
        }

        auto& state = require_active();
        if(op == operation_rebuild) {
            state.apply(state.current, true);
            return;
        }

        report = state.inspect(op);
        if(report.empty()) report = "No entries";
        if(report.size() > diagnostic_limit) throw std::invalid_argument("network report exceeds 512 KiB");
    };

    const auto response = handle_request(request, actions);
    if(!diagnostic_request(operation)) {
        worker_log::debug("ipc", "operation=%u status=%u", unsigned(operation), unsigned(ntohs(response.status)));
    }
    if(ntohs(response.status) != status_ok) {
        const bool reload = operation == operation_reload || operation == operation_reload_paused;
        if(reload) worker_log::warn("lifecycle", response.message);
        else events.append(event_level::error, response.message);
    }
    reply(fd, response);
    if(diagnostic_request(operation) && ntohs(response.status) == status_ok) {
        channel::send_document(fd, report);
    }
    return true;
}

// The socket lifetime is the parent lease. EOF and termination signals take
// the normal destruction path, including route cleanup. No pathname is bound.
void run(int fd) {
    int type = 0;
    socklen_t length = sizeof(type);
    if(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0 || type != SOCK_SEQPACKET) {
        throw std::runtime_error("expected inherited SOCK_SEQPACKET channel");
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT);
    if(sigprocmask(SIG_BLOCK, &signals, nullptr) < 0) throw std::runtime_error("signal mask failed");
    descriptor signal_fd(signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK));
    if(signal_fd.fd < 0) throw std::runtime_error("cannot open signal descriptor");

    std::array<std::uint8_t, 16> generation{};
    if(::getrandom(generation.data(), generation.size(), 0) != sizeof(generation)) {
        throw std::runtime_error("event generation failed");
    }
    event_buffer events(generation);
    worker_log log(events);
    std::unique_ptr<active_network> active;
    auto health_at = clock::now() + std::chrono::seconds(30);
    control_actions checks;
    checks.check = [&] {
        active->routing.check(active->current);
        active->firewall.check();
    };

    for(;;) {
        pollfd fds[] = {{fd, POLLIN, 0}, {signal_fd.fd, POLLIN, 0},
                        {active ? active->monitor.fd() : -1, POLLIN, 0}};
        const int ready = ::poll(fds, 3, active ? 200 : -1);
        if(ready < 0 && errno == EINTR) continue;
        if(ready < 0) throw std::runtime_error("NetworkD poll failed");

        const bool disconnected = fds[0].revents & (POLLERR | POLLHUP | POLLNVAL);
        if(disconnected || fds[1].revents) break;

        if(active) {
            const bool refreshed = refresh_topology(active->monitor, fds[2].revents, active->firewall,
                active->current, active->topology_pending, active->refresh_at, events);
            if(refreshed) ++active->refreshes;

            if(!active->checked) health_at = clock::now();
            if(check_health(checks, active->health, health_at, events)) {
                ++active->health_checks;
                active->checked = true;
            }
        }
        if((fds[0].revents & POLLIN) && !dispatch(fd, log, active, events)) break;
    }
}
} // namespace
} // namespace sx::networkd

int main(int argc, char** argv) {
    if(argc != 2 || std::string(argv[1]) != "--broker") {
        std::cerr << "NetworkD requires a private channel from Smithproxy\n";
        return 2;
    }
    try {
        sx::networkd::run(3);
        return 0;
    } catch(const std::exception& error) {
        std::cerr << "NetworkD: " << error.what() << '\n';
        return 1;
    }
}
