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
void refresh_topology(topology_monitor& monitor, short events, nft_backend& firewall,
                      const configuration& configured, bool& topology_pending,
                      clock::time_point& refresh_at, event_buffer& event_log) {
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
            event_log.append(event_level::error, std::string("topology update failed: ") + error.what());
            std::cerr << "topology update failed: " << error.what() << '\n';
        }
        topology_pending = false;
        refresh_at = clock::now() + std::chrono::seconds(30);
    }
}

void check_health(const control_actions& actions, std::string& previous_health,
                  clock::time_point& health_at, event_buffer& event_log) {
    if(clock::now() >= health_at) {
        std::string health;
        try {
            actions.check();
        } catch(const std::exception& error) {
            health = error.what();
        }
        if(health != previous_health) {
            event_log.append(health.empty() ? event_level::info : event_level::warning,
                             health.empty() ? "network state recovered" : "network state drift: " + health);
            std::cerr << (health.empty() ? "network state recovered"
                                         : "network state drift: " + health)
                      << '\n';
            previous_health = std::move(health);
        }
        health_at = clock::now() + std::chrono::seconds(30);
    }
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

    void apply(configuration next) {
        routing.configure(next, [&] { firewall.configure(next); });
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
bool dispatch(int fd, std::unique_ptr<active_network>& active, event_buffer& events) {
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
    if(operation == operation_reload) {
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

        configure(active, parse_config_files(docs));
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
    };
    actions.apply = [&](const tuple& flow, unsigned ttl) {
        require_active().firewall.blackhole(flow, ttl);
    };

    const auto response = handle_request(request, actions);
    if(ntohs(response.status) != status_ok) events.append(event_level::error, response.message);
    reply(fd, response);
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
    std::unique_ptr<active_network> active;
    std::string health;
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
            refresh_topology(active->monitor, fds[2].revents, active->firewall, active->current,
                             active->topology_pending, active->refresh_at, events);
            check_health(checks, health, health_at, events);
        }
        if((fds[0].revents & POLLIN) && !dispatch(fd, active, events)) break;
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
