#include "worker_log.hpp"
#include "routing.hpp"
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <arpa/inet.h>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace sx::networkd {
namespace {
using message = std::vector<unsigned char>;

// Construct aligned rtnetlink records without depending on another shared library.
template <typename T> message request(unsigned type, unsigned flags, const T& payload) {
    message bytes(NLMSG_SPACE(sizeof(T)));
    auto* header = reinterpret_cast<nlmsghdr*>(bytes.data());
    header->nlmsg_len = NLMSG_LENGTH(sizeof(T));
    header->nlmsg_type = type;
    header->nlmsg_flags = NLM_F_REQUEST | flags;
    header->nlmsg_seq = 1;
    std::memcpy(NLMSG_DATA(header), &payload, sizeof(payload));
    return bytes;
}

// Append a scalar routing attribute, preserving netlink alignment.
template<typename T> void attribute(message& bytes, unsigned type, T value) {
    const auto offset = NLMSG_ALIGN(bytes.size());
    bytes.resize(offset + RTA_SPACE(sizeof(value)));
    auto* field = reinterpret_cast<rtattr*>(bytes.data() + offset);
    field->rta_type = type;
    field->rta_len = RTA_LENGTH(sizeof(value));
    std::memcpy(RTA_DATA(field), &value, sizeof(value));
    reinterpret_cast<nlmsghdr*>(bytes.data())->nlmsg_len = bytes.size();
}

// Each operation owns a socket and a single deadline, including multipart dumps.
std::vector<message> exchange(const message& outgoing) {
    struct socket_guard {
        int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);

        ~socket_guard() {
            if(fd >= 0) {
                ::close(fd);
            }
        }
    } socket;

    if(socket.fd < 0) {
        throw std::system_error(errno, std::generic_category(), "routing socket");
    }
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if(::sendto(socket.fd, outgoing.data(), outgoing.size(), 0,
                reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        throw std::system_error(errno, std::generic_category(), "routing request");
    }
    std::vector<message> records;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    for(;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now())
                              .count();
        if(left <= 0) {
            throw std::runtime_error("routing acknowledgement timeout");
        }
        pollfd descriptor{socket.fd, POLLIN, 0};
        const int ready = ::poll(&descriptor, 1, static_cast<int>(left));
        const bool interrupted = ready < 0 && errno == EINTR;
        if(interrupted) {
            continue;
        }
        const bool readable = ready > 0 && (descriptor.revents & POLLIN);
        if(!readable) {
            throw std::runtime_error("routing reply unavailable");
        }
        alignas(nlmsghdr) std::array<unsigned char, 65536> buffer{};
        sockaddr_nl sender{};
        iovec io{buffer.data(), buffer.size()};
        msghdr incoming{};
        incoming.msg_name = &sender;
        incoming.msg_namelen = sizeof(sender);
        incoming.msg_iov = &io;
        incoming.msg_iovlen = 1;
        const int count = ::recvmsg(socket.fd, &incoming, 0);
        const bool retry = count < 0 && (errno == EINTR || errno == EAGAIN);
        if(retry) {
            continue;
        }
        const bool truncated = incoming.msg_flags & MSG_TRUNC;
        if(count <= 0 || truncated || sender.nl_pid != 0) {
            throw std::runtime_error("invalid routing reply");
        }
        int remaining = count;
        for(auto* header = reinterpret_cast<nlmsghdr*>(buffer.data()); NLMSG_OK(header, remaining);
            header = NLMSG_NEXT(header, remaining)) {
            if(header->nlmsg_seq != 1) {
                continue;
            }
            const bool interrupted_dump = header->nlmsg_flags & NLM_F_DUMP_INTR;
            if(interrupted_dump) {
                throw std::runtime_error("routing dump changed during read");
            }
            if(header->nlmsg_type == NLMSG_ERROR) {
                if(NLMSG_PAYLOAD(header, 0) < sizeof(nlmsgerr)) {
                    throw std::runtime_error("short routing acknowledgement");
                }
                const auto* error = static_cast<const nlmsgerr*>(NLMSG_DATA(header));
                if(error->error) {
                    throw std::system_error(-error->error, std::generic_category(),
                                            "routing operation");
                }
                return records;
            }
            if(header->nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if(NLMSG_PAYLOAD(header, 0) >= sizeof(error)) {
                    std::memcpy(&error, NLMSG_DATA(header), sizeof(error));
                }
                if(error) {
                    throw std::system_error(-error, std::generic_category(), "routing dump");
                }
                return records;
            }
            const auto* start = reinterpret_cast<const unsigned char*>(header);
            records.emplace_back(start, start + header->nlmsg_len);
            if(records.size() > 65536) {
                throw std::runtime_error("routing dump too large");
            }
        }
        if(remaining) {
            throw std::runtime_error("malformed routing dump");
        }
    }
}

// Compare routing attributes independent of their order in the kernel dump.
template <typename T> std::vector<std::pair<unsigned, message>> attributes(const message& bytes) {
    if(bytes.size() < NLMSG_LENGTH(sizeof(T))) {
        throw std::runtime_error("short routing record");
    }
    int remaining = bytes.size() - NLMSG_LENGTH(sizeof(T));
    auto* field = reinterpret_cast<const rtattr*>(bytes.data() + NLMSG_LENGTH(sizeof(T)));
    std::vector<std::pair<unsigned, message>> result;
    for(; RTA_OK(field, remaining); field = RTA_NEXT(field, remaining)) {
        const auto* data = static_cast<const unsigned char*>(RTA_DATA(field));
        result.emplace_back(field->rta_type, message(data, data + RTA_PAYLOAD(field)));
    }
    if(remaining) {
        throw std::runtime_error("malformed routing attributes");
    }
    return result;
}

template <typename T>
std::uint32_t value(const message& bytes, unsigned key, std::uint32_t fallback = 0) {
    for(const auto& [type, data] : attributes<T>(bytes)) {
        if(type == key) {
            if(data.size() != sizeof(std::uint32_t)) {
                throw std::runtime_error("invalid routing scalar");
            }
            std::uint32_t result;
            std::memcpy(&result, data.data(), sizeof(result));
            return result;
        }
    }
    return fallback;
}

// Only exact, unconstrained mark lookups may be borrowed from existing setup.
bool same_rule(const message& actual, const message& wanted) {
    const auto& a = *reinterpret_cast<const fib_rule_hdr*>(actual.data() + NLMSG_HDRLEN);
    const auto& b = *reinterpret_cast<const fib_rule_hdr*>(wanted.data() + NLMSG_HDRLEN);
    if(a.family != b.family || a.src_len || a.dst_len || a.tos || a.flags ||
       a.action != FR_ACT_TO_TBL) {
        return false;
    }
    for(auto key : {FRA_PRIORITY, FRA_FWMARK, FRA_FWMASK, FRA_TABLE}) {
        if(value<fib_rule_hdr>(actual, key, key == FRA_TABLE ? a.table : 0) !=
           value<fib_rule_hdr>(wanted, key, key == FRA_TABLE ? b.table : 0)) {
            return false;
        }
    }
    for(const auto& [type, data] : attributes<fib_rule_hdr>(actual)) {
        if(type != FRA_PRIORITY && type != FRA_FWMARK && type != FRA_FWMASK && type != FRA_TABLE &&
           type != FRA_PROTOCOL && type != FRA_SUPPRESS_PREFIXLEN) {
            return false;
        }
        if(type == FRA_SUPPRESS_PREFIXLEN && value<fib_rule_hdr>(actual, type) != UINT32_MAX) {
            return false;
        }
    }
    return true;
}

// A dedicated table must contain only the expected local default route.
bool same_route(const message& actual, const message& wanted) {
    const auto& a = *reinterpret_cast<const rtmsg*>(actual.data() + NLMSG_HDRLEN);
    const auto& b = *reinterpret_cast<const rtmsg*>(wanted.data() + NLMSG_HDRLEN);
    if(a.rtm_family != b.rtm_family || a.rtm_dst_len || a.rtm_src_len || a.rtm_tos ||
       a.rtm_type != RTN_LOCAL || a.rtm_scope != b.rtm_scope) {
        return false;
    }
    if(value<rtmsg>(actual, RTA_OIF) != value<rtmsg>(wanted, RTA_OIF)) {
        return false;
    }
    for(const auto& [type, data] : attributes<rtmsg>(actual)) {
        const bool metadata = type == RTA_TABLE || type == RTA_OIF || type == RTA_CACHEINFO ||
                              type == RTA_PREF || type == RTA_PRIORITY;
        const bool zero_destination =
            type == RTA_DST &&
            std::all_of(data.begin(), data.end(), [](auto byte) { return byte == 0; });
        if(!metadata && !zero_destination) {
            return false;
        }
    }
    return true;
}

// SIGKILL leaves policy routes in the kernel. A private runtime marker lets
// the next broker reclaim only exact entries we installed in this namespace.
// The protocol tag also protects an administrator's later replacement.
constexpr std::uint8_t networkd_protocol = 243;

std::string marker(const message& item) {
    // The procfs link contains the namespace inode. Reading it avoids following
    // the link to a disconnected nsfs path under AppArmor.
    const auto identity = std::filesystem::read_symlink("/proc/self/ns/net").string();
    const bool namespace_link = identity.size() > 6 && identity.compare(0, 5, "net:[") == 0 &&
                                identity.back() == ']';
    if(!namespace_link) {
        throw std::runtime_error("invalid network namespace link");
    }
    const auto inode = identity.substr(5, identity.size() - 6);
    if(inode.empty() || inode.find_first_not_of("0123456789") != std::string::npos) {
        throw std::runtime_error("invalid network namespace inode");
    }
    auto path = "/run/smithproxy-networkd-" + inode + "-";
    // The request is generated locally and includes the family and all selectors.
    constexpr char hex[] = "0123456789abcdef";
    for(auto byte : item) {
        path += hex[byte >> 4];
        path += hex[byte & 15];
    }
    return path;
}

void remember(const message& item) {
    const auto path = marker(item);
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if(fd >= 0) {
        ::close(fd);
        return;
    }

    // Unprivileged user namespaces may have no writable /run. Normal cleanup
    // still uses the in-memory ownership list in this case.
    worker_log::warn("routing", "cannot persist ownership in /run, crash recovery limited");
    std::cerr << "NetworkD cannot record routing ownership in /run: " << strerror(errno) << '\n';
}

// Build the two-family local-delivery routes and their fwmark policy rules.
std::vector<message> desired_routes(const configuration& config) {
    std::vector<message> result;
    const auto loopback = if_nametoindex("lo");
    if(!loopback) {
        throw std::runtime_error("loopback interface missing");
    }
    for(int family : {AF_INET, AF_INET6}) {
        rtmsg route{};
        route.rtm_family = family;
        route.rtm_protocol = networkd_protocol;
        route.rtm_scope = family == AF_INET ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE;
        route.rtm_type = RTN_LOCAL;
        auto bytes = request(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, route);
        attribute(bytes, RTA_TABLE, config.routing_table);
        attribute(bytes, RTA_OIF, loopback);
        result.push_back(std::move(bytes));
        fib_rule_hdr rule{};
        rule.family = family;
        rule.action = FR_ACT_TO_TBL;
        bytes = request(RTM_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, rule);
        attribute(bytes, FRA_PROTOCOL, networkd_protocol);
        attribute(bytes, FRA_TABLE, config.routing_table);
        attribute(bytes, FRA_PRIORITY, config.routing_priority);
        attribute(bytes, FRA_FWMARK, config.mark);
        attribute(bytes, FRA_FWMASK, config.mask);
        result.push_back(std::move(bytes));
    }
    return result;
}

// Reject collisions instead of replacing another application's routing state.
bool present(const message& wanted, const configuration& config, bool* tagged = nullptr) {
    const bool rule = reinterpret_cast<const nlmsghdr*>(wanted.data())->nlmsg_type == RTM_NEWRULE;
    rtmsg route_query{};
    fib_rule_hdr rule_query{};
    route_query.rtm_family = wanted[NLMSG_HDRLEN];
    rule_query.family = route_query.rtm_family;
    const auto records = exchange(rule ? request(RTM_GETRULE, NLM_F_DUMP, rule_query)
                                       : request(RTM_GETROUTE, NLM_F_DUMP, route_query));
    bool found = false;
    for(const auto& record : records) {
        if(rule) {
            if(value<fib_rule_hdr>(record, FRA_PRIORITY) !=
               static_cast<std::uint32_t>(config.routing_priority)) {
                continue;
            }
            if(found || !same_rule(record, wanted)) {
                worker_log::warn("routing", "policy priority already occupied, preserving existing rule");
                throw std::runtime_error("routing priority occupied by another rule");
            }
        } else {
            if(record.size() < NLMSG_LENGTH(sizeof(rtmsg))) {
                throw std::runtime_error("short route");
            }
            const auto* payload = reinterpret_cast<const rtmsg*>(record.data() + NLMSG_HDRLEN);
            if(value<rtmsg>(record, RTA_TABLE, payload->rtm_table) !=
               static_cast<std::uint32_t>(config.routing_table)) {
                continue;
            }
            if(found || !same_route(record, wanted)) {
                worker_log::warn("routing", "foreign route in configured table, refusing replacement");
                throw std::runtime_error("routing table contains foreign routes");
            }
        }
        if(tagged && rule) {
            for(const auto& [type, data] : attributes<fib_rule_hdr>(record)) {
                if(type == FRA_PROTOCOL) {
                    *tagged = data.size() == 1 && data.front() == networkd_protocol;
                }
            }
        } else if(tagged) {
            *tagged = reinterpret_cast<const rtmsg*>(record.data() + NLMSG_HDRLEN)->rtm_protocol ==
                      networkd_protocol;
        }
        found = true;
    }
    return found;
}

// Delete an exact entry, never a whole table or an unconstrained policy rule.
void remove(const message& added) {
    auto bytes = added;
    auto* header = reinterpret_cast<nlmsghdr*>(bytes.data());
    header->nlmsg_type = header->nlmsg_type == RTM_NEWROUTE ? RTM_DELROUTE : RTM_DELRULE;
    header->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    exchange(bytes);
    ::unlink(marker(added).c_str());
}

// Limit sysctl writes to the known network prerequisites and legacy TCP tuning.
std::vector<std::pair<std::string, int>> desired_sysctls(const configuration& config) {
    std::vector<std::pair<std::string, int>> result{
        {"net/ipv4/ip_forward", config.forwarding},
        {"net/ipv4/ip_nonlocal_bind", config.nonlocal_bind},
        {"net/ipv4/tcp_syn_retries", config.tcp_syn_retries},
        {"net/ipv6/conf/all/forwarding", config.forwarding},
        {"net/ipv6/ip_nonlocal_bind", config.nonlocal_bind}};
    // This legacy no-op is absent on newer kernels; absence is not a failed prerequisite.
    if(::access("/proc/sys/net/ipv4/tcp_low_latency", F_OK) == 0) {
        result.emplace_back("net/ipv4/tcp_low_latency", config.tcp_low_latency);
    } else if(errno != ENOENT) {
        throw std::runtime_error("cannot inspect legacy tcp_low_latency sysctl");
    }
    return result;
}

// Read back the live value rather than relying on a cached startup snapshot.
int read_sysctl(const std::string& key) {
    std::ifstream file("/proc/sys/" + key);
    int result;
    if(!(file >> result)) {
        throw std::runtime_error("cannot read sysctl " + key);
    }
    return result;
}

// Verify each write; a partial or rejected update cannot produce a success ACK.
void write_sysctl(const std::string& key, int value) {
    std::ofstream file("/proc/sys/" + key);
    file << value << '\n';
    file.close();
    if(!file || read_sysctl(key) != value) {
        throw std::runtime_error("cannot apply sysctl " + key);
    }
}
} // namespace

struct host_network::state {
    std::vector<message> owned;
    std::unique_ptr<configuration> active;
};

// Keep routing ownership independent of the nftables socket lifetime.
host_network::host_network() : state_(std::make_unique<state>()) {}

// Preserve global sysctls, matching sx_network stop semantics. Only our routes go away.
host_network::~host_network() {
    for(auto it = state_->owned.rbegin(); it != state_->owned.rend(); ++it) {
        try {
            bool tagged = false;
            if(present(*it, *state_->active, &tagged) && tagged) {
                remove(*it);
            } else {
                ::unlink(marker(*it).c_str());
            }
        } catch(const std::exception& error) {
            worker_log::warn("routing", "routing cleanup failed, verify host state");
            std::cerr << "routing cleanup: " << error.what() << '\n';
        }
    }
}

// Prepare dependencies, publish the firewall, then retain successful ownership.
void host_network::configure(const configuration& config, const std::function<void()>& commit) {
    if(state_->active) {
        const auto& old = *state_->active;
        const bool routing_changed = old.routing_table != config.routing_table ||
                                     old.routing_priority != config.routing_priority ||
                                     old.mark != config.mark || old.mask != config.mask ||
                                     old.manage_routing != config.manage_routing;
        if(routing_changed) {
            throw std::runtime_error("changing routing identifiers requires a restart");
        }
    }
    std::vector<message> added;
    std::vector<message> recovered;
    std::vector<std::pair<std::string, int>> changed;
    auto next = std::make_unique<configuration>(config);
    try {
        if(config.tproxy && config.manage_routing) {
            worker_log::debug("routing", "table=%d priority=%d fwmark=0x%x/0x%x",
                              config.routing_table, config.routing_priority, config.mark, config.mask);
            const auto wanted = desired_routes(config);
            std::vector<message> missing;
            for(const auto& item : wanted) {
                bool tagged = false;
                const bool exists = present(item, config, &tagged);
                const auto* header = reinterpret_cast<const nlmsghdr*>(item.data());
                worker_log::debug("routing", "IPv%d %s: %s", item[NLMSG_HDRLEN] == AF_INET ? 4 : 6,
                                  header->nlmsg_type == RTM_NEWRULE ? "policy rule" : "local route",
                                  exists ? "already present" : "installing");
                if(!exists) {
                    missing.push_back(item);
                } else if(!state_->active && tagged && ::access(marker(item).c_str(), F_OK) == 0) {
                    recovered.push_back(item);
                }
            }
            added.reserve(missing.size());
            for(auto& item : missing) {
                exchange(item);
                added.push_back(std::move(item));
                remember(added.back());
            }
        }
        if(config.tproxy && config.manage_sysctls) {
            const auto desired = desired_sysctls(config);
            // Snapshot before ip_forward can reset other network defaults.
            for(const auto& [key, value] : desired) {
                changed.emplace_back(key, read_sysctl(key));
            }
            for(const auto& [key, value] : desired) {
                if(read_sysctl(key) != value) {
                    worker_log::debug("routing", "setting %s=%d", key.c_str(), value);
                    write_sysctl(key, value);
                }
            }
        }
        state_->owned.reserve(state_->owned.size() + added.size() + recovered.size());
        commit();
    } catch(...) {
        worker_log::debug("routing", "rolling back %zu new entries, %zu tracked sysctls",
                          added.size(), changed.size());
        // Restore forwarding first, then the other tracked knobs it can reset.
        // This is best effort: Linux offers no transaction across sysctls and nftables.
        for(const auto& [key, value] : changed) {
            try {
                if(read_sysctl(key) != value) {
                    write_sysctl(key, value);
                }
            } catch(const std::exception& error) {
                worker_log::warn("routing", "sysctl rollback failed, verify host state");
                std::cerr << "sysctl rollback: " << error.what() << '\n';
            }
        }
        for(auto it = added.rbegin(); it != added.rend(); ++it) {
            try {
                remove(*it);
            } catch(const std::exception& error) {
                worker_log::warn("routing", "routing rollback failed, verify host state");
                std::cerr << "routing rollback: " << error.what() << '\n';
            }
        }
        throw;
    }
    for(auto& item : recovered) {
        state_->owned.push_back(std::move(item));
    }
    for(auto& item : added) {
        if(std::find(state_->owned.begin(), state_->owned.end(), item) == state_->owned.end()) {
            state_->owned.push_back(std::move(item));
        }
    }
    state_->active = std::move(next);
}

namespace {
// Print enough identity to find a conflicting entry with ip rule / ip route.
std::string describe_route(const message& item, bool rule) {
    std::ostringstream out;
    out << (item.at(NLMSG_HDRLEN) == AF_INET ? "IPv4 " : "IPv6 ");
    if(rule) {
        const auto& header = *reinterpret_cast<const fib_rule_hdr*>(item.data() + NLMSG_HDRLEN);
        const auto table = value<fib_rule_hdr>(item, FRA_TABLE, header.table);
        out << "rule priority " << value<fib_rule_hdr>(item, FRA_PRIORITY)
            << " fwmark 0x" << std::hex << value<fib_rule_hdr>(item, FRA_FWMARK)
            << "/0x" << value<fib_rule_hdr>(item, FRA_FWMASK, UINT32_MAX)
            << std::dec << " lookup " << table;
    } else {
        const auto& route = *reinterpret_cast<const rtmsg*>(item.data() + NLMSG_HDRLEN);
        char address[INET6_ADDRSTRLEN]{};
        for(const auto& [type, bytes] : attributes<rtmsg>(item)) {
            const std::size_t width = route.rtm_family == AF_INET ? 4 : 16;
            if(type == RTA_DST && bytes.size() == width)
                inet_ntop(route.rtm_family, bytes.data(), address, sizeof(address));
        }
        out << "route table " << value<rtmsg>(item, RTA_TABLE, route.rtm_table)
            << " " << (route.rtm_type == RTN_LOCAL ? "local " : "")
            << (address[0] ? address : "default") << "/" << unsigned(route.rtm_dst_len)
            << " ifindex " << value<rtmsg>(item, RTA_OIF);
    }
    return out.str();
}

// Only compare mark selectors. Other selectors can make an overlap harmless.
bool overlapping_mark(const message& record, const configuration& config) {
    const auto mask = value<fib_rule_hdr>(record, FRA_FWMASK, UINT32_MAX);
    const auto mark = value<fib_rule_hdr>(record, FRA_FWMARK);
    bool marked = false;
    for(const auto& field : attributes<fib_rule_hdr>(record)) {
        if(field.first == FRA_FWMARK || field.first == FRA_FWMASK) marked = true;
    }
    return marked && ((mark ^ config.mark) & mask & config.mask) == 0;
}
} // namespace

// Compare one kernel dump per family and object type; never claim or repair it.
std::string host_network::inspect(operation op, const configuration& config) const {
    std::ostringstream out;
    if(op == operation_sysctl_list || op == operation_sysctl_check) {
        if(!config.tproxy || !config.manage_sysctls) return "Sysctls: unmanaged";
        for(const auto& [name, expected] : desired_sysctls(config)) {
            const int live = read_sysctl(name);
            if(live != expected || op == operation_sysctl_list) {
                out << name << " expected=" << expected << " actual=" << live
                    << (live == expected ? " OK\n" : " MISMATCH\n");
            }
        }
        return out.str().empty() ? "Sysctls: OK" : out.str();
    }

    if(!config.tproxy || !config.manage_routing) return "Routing: unmanaged";
    for(const auto& wanted : desired_routes(config)) {
        const auto* header = reinterpret_cast<const nlmsghdr*>(wanted.data());
        const bool rule = header->nlmsg_type == RTM_NEWRULE;
        if(op == operation_routing_generated) {
            out << describe_route(wanted, rule) << '\n';
            continue;
        }

        rtmsg route_query{};
        fib_rule_hdr rule_query{};
        rule_query.family = route_query.rtm_family = wanted[NLMSG_HDRLEN];
        const auto records = exchange(rule ? request(RTM_GETRULE, NLM_F_DUMP, rule_query)
                                           : request(RTM_GETROUTE, NLM_F_DUMP, route_query));
        bool found = false;
        for(const auto& item : records) {
            if(item.size() < NLMSG_LENGTH(sizeof(rtmsg))) throw std::runtime_error("short routing record");
            if(rule) {
                const auto priority = value<fib_rule_hdr>(item, FRA_PRIORITY);
                if(priority != static_cast<unsigned>(config.routing_priority)) {
                    if(overlapping_mark(item, config)) out << "possible overlap: " << describe_route(item, true) << '\n';
                    continue;
                }
            } else {
                const auto& route = *reinterpret_cast<const rtmsg*>(item.data() + NLMSG_HDRLEN);
                const auto table = value<rtmsg>(item, RTA_TABLE, route.rtm_table);
                if(table != static_cast<unsigned>(config.routing_table)) continue;
            }

            const bool matches = rule ? same_rule(item, wanted) : same_route(item, wanted);
            if(found || !matches) {
                out << "+ conflict: " << describe_route(item, rule) << '\n';
                continue;
            }
            found = true;
            if(op == operation_routing_list) {
                const auto& owned = state_->owned;
                const bool ours = std::find(owned.begin(), owned.end(), wanted) != owned.end();
                out << describe_route(item, rule) << (ours ? " owned\n" : " shared\n");
            }
        }
        if(!found) out << "- missing: " << describe_route(wanted, rule) << '\n';
    }
    return out.str().empty() ? "Routing: OK" : out.str();
}

// Report drift without recreating state or changing shared host settings.
void host_network::check(const configuration& config) const {
    if(config.tproxy && config.manage_routing) {
        for(const auto& item : desired_routes(config)) {
            if(!present(item, config)) {
                throw std::runtime_error("missing TPROXY route or policy rule");
            }
        }
    }
    if(config.tproxy && config.manage_sysctls) {
        for(const auto& [key, value] : desired_sysctls(config)) {
            if(read_sysctl(key) != value) {
                throw std::runtime_error("sysctl drift: " + key);
            }
        }
    }
}
} // namespace sx::networkd
