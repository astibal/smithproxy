#include "worker_log.hpp"
#include "interfaces.hpp"
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <set>
#include <stdexcept>

namespace sx::networkd {
namespace {
// Normalize mapped IPv4 before comparing addresses from different sources.
std::string address_key(const std::string& text) {
    in_addr ipv4{};
    in6_addr ipv6{};
    std::array<char, INET6_ADDRSTRLEN> normalized{};
    if(text.find('\0') != std::string::npos) {
        throw std::runtime_error("invalid address in local-address check");
    }
    if(inet_pton(AF_INET, text.c_str(), &ipv4) == 1) {
        inet_ntop(AF_INET, &ipv4, normalized.data(), normalized.size());
    } else if(inet_pton(AF_INET6, text.c_str(), &ipv6) == 1) {
        if(IN6_IS_ADDR_V4MAPPED(&ipv6)) {
            inet_ntop(AF_INET, ipv6.s6_addr + 12, normalized.data(), normalized.size());
        } else {
            inet_ntop(AF_INET6, &ipv6, normalized.data(), normalized.size());
        }
    } else {
        throw std::runtime_error("invalid address in local-address check");
    }
    return normalized.data();
}

// Own a temporary socket, including cleanup when setup or parsing throws.
struct descriptor {
    int fd;

    ~descriptor() {
        if(fd >= 0) {
            ::close(fd);
        }
    }
};

// Collect outgoing interface indices from one default route, including ECMP.
void collect_default_interfaces(const nlmsghdr* header, std::set<unsigned>& result) {
    const auto* route = static_cast<rtmsg*>(NLMSG_DATA(header));
    const bool default_unicast_route = route->rtm_dst_len == 0 && route->rtm_type == RTN_UNICAST;
    if(!default_unicast_route) {
        return;
    }
    const bool ip_route = route->rtm_family == AF_INET || route->rtm_family == AF_INET6;
    if(!ip_route) {
        return;
    }
    int length = RTM_PAYLOAD(header);
    for(auto* attribute = RTM_RTA(route); RTA_OK(attribute, length);
        attribute = RTA_NEXT(attribute, length)) {
        if(attribute->rta_type == RTA_OIF && RTA_PAYLOAD(attribute) >= sizeof(unsigned)) {
            unsigned index;
            std::memcpy(&index, RTA_DATA(attribute), sizeof(index));
            result.insert(index);
        }
        if(attribute->rta_type == RTA_MULTIPATH) {
            int left = RTA_PAYLOAD(attribute);
            for(auto* next_hop = static_cast<rtnexthop*>(RTA_DATA(attribute));
                RTNH_OK(next_hop, left); next_hop = RTNH_NEXT(next_hop)) {
                result.insert(next_hop->rtnh_ifindex);
                left -= RTNH_ALIGN(next_hop->rtnh_len);
            }
        }
    }
}

// Read a complete IPv4/IPv6 default-route snapshot; reject partial dumps.
std::set<unsigned> default_interfaces() {
    descriptor route_socket{::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)};
    if(route_socket.fd < 0) {
        throw std::runtime_error("cannot read default routes");
    }
    timeval timeout{2, 0};
    if(setsockopt(route_socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
        throw std::runtime_error("cannot set route dump timeout");
    }

    struct {
        nlmsghdr header;
        rtmsg route;
    } request{};

    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    request.header.nlmsg_type = RTM_GETROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = 1;
    request.route.rtm_family = AF_UNSPEC;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if(sendto(route_socket.fd, &request, request.header.nlmsg_len, 0,
              reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        throw std::runtime_error("route dump request failed");
    }

    std::set<unsigned> result;
    for(unsigned batch = 0; batch < 4096; ++batch) {
        alignas(nlmsghdr) std::array<char, 65536> bytes{};
        const auto received = recv(route_socket.fd, bytes.data(), bytes.size(), MSG_TRUNC);
        if(received < 0 && errno == EINTR) {
            continue;
        }
        if(received <= 0 || static_cast<std::size_t>(received) > bytes.size()) {
            throw std::runtime_error("incomplete route dump");
        }
        int remaining = static_cast<int>(received);
        for(auto* header = reinterpret_cast<nlmsghdr*>(bytes.data()); NLMSG_OK(header, remaining);
            header = NLMSG_NEXT(header, remaining)) {
            if(header->nlmsg_seq != 1) {
                continue;
            }
            const bool dump_interrupted = (header->nlmsg_flags & NLM_F_DUMP_INTR) != 0;
            if(dump_interrupted) {
                throw std::runtime_error("route dump interrupted; retry reload");
            }
            if(header->nlmsg_type == NLMSG_DONE) {
                return result;
            }
            if(header->nlmsg_type == NLMSG_ERROR) {
                throw std::runtime_error("route dump rejected");
            }
            if(header->nlmsg_type != RTM_NEWROUTE ||
               header->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) {
                continue;
            }
            collect_default_interfaces(header, result);
        }
        if(remaining) {
            throw std::runtime_error("malformed route dump");
        }
    }
    throw std::runtime_error("route dump exceeds limit");
}
} // namespace

// Expand *, - and + against current topology without assigning interface roles.
// Explicit interface names remain valid even while their links are absent.
std::vector<std::string> resolve_interfaces(const std::vector<std::string>& selectors) {
    const bool automatic = selectors.size() == 1 &&
                           (selectors[0] == "*" || selectors[0] == "-" || selectors[0] == "+");
    if(!automatic) {
        return selectors;
    }
    ifaddrs* raw = nullptr;
    if(getifaddrs(&raw) != 0) {
        throw std::runtime_error("cannot enumerate interfaces");
    }
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(raw, freeifaddrs);
    const auto defaults = selectors[0] == "*" ? std::set<unsigned>{} : default_interfaces();

    std::set<std::string> selected;
    for(auto* interface = raw; interface; interface = interface->ifa_next) {
        const bool loopback = (interface->ifa_flags & IFF_LOOPBACK) != 0;
        if(!interface->ifa_addr || loopback) {
            continue;
        }

        const int af = interface->ifa_addr->sa_family;
        if(af != AF_INET && af != AF_INET6) {
            continue;
        }
        const bool default_route = defaults.count(if_nametoindex(interface->ifa_name)) != 0;

        const bool include = selectors[0] == "*" || (selectors[0] == "-" && !default_route) ||
                             (selectors[0] == "+" && default_route);
        if(include) {
            selected.insert(interface->ifa_name);
        }
    }
    return {selected.begin(), selected.end()};
}

// Include all assigned addresses regardless of interception selectors or link state.
std::vector<std::string> local_interface_addresses() {
    ifaddrs* raw = nullptr;
    if(getifaddrs(&raw) != 0) {
        throw std::runtime_error("cannot read local addresses; refusing blackhole update");
    }
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(raw, freeifaddrs);
    std::set<std::string> addresses;
    for(auto* interface = raw; interface; interface = interface->ifa_next) {
        if(!interface->ifa_addr) {
            continue;
        }
        const int family = interface->ifa_addr->sa_family;
        const void* bytes = nullptr;
        if(family == AF_INET) {
            bytes = &reinterpret_cast<const sockaddr_in*>(interface->ifa_addr)->sin_addr;
        } else if(family == AF_INET6) {
            bytes = &reinterpret_cast<const sockaddr_in6*>(interface->ifa_addr)->sin6_addr;
        } else {
            continue;
        }
        std::array<char, INET6_ADDRSTRLEN> text{};
        if(!inet_ntop(family, bytes, text.data(), text.size())) {
            throw std::runtime_error("cannot decode local address; refusing blackhole update");
        }
        addresses.insert(address_key(text.data()));
    }
    return {addresses.begin(), addresses.end()};
}

// Protect loopback ranges even when that particular address is not explicitly assigned.
bool local_address(const std::string& address, const std::vector<std::string>& local_addresses) {
    const auto key = address_key(address);
    const bool loopback = key == "::1" || key.compare(0, 4, "127.") == 0;
    if(loopback) {
        return true;
    }
    for(const auto& local : local_addresses) {
        if(key == address_key(local)) {
            return true;
        }
    }
    return false;
}

// Subscribe before the initial snapshot so changes during that read are queued.
topology_monitor::topology_monitor() {
    descriptor socket{::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE)};
    if(socket.fd < 0) {
        throw std::runtime_error("cannot open topology monitor");
    }
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE |
                        RTMGRP_IPV6_ROUTE | RTMGRP_IPV4_RULE;
    if(::bind(socket.fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        throw std::runtime_error("cannot subscribe topology monitor");
    }

    // IPv6 rule notifications use a membership ID rather than the legacy mask.
    const int group = RTNLGRP_IPV6_RULE;
    if(::setsockopt(socket.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof(group)) < 0) {
        throw std::runtime_error("cannot subscribe IPv6 routing rules");
    }
    fd_ = socket.fd;
    socket.fd = -1;
}

// Release the netlink subscription owned by this monitor.
topology_monitor::~topology_monitor() {
    if(fd_ >= 0) {
        ::close(fd_);
    }
}

// Consume topology notifications; lost events also request a full rescan.
bool topology_monitor::drain() {
    bool changed = false;
    for(unsigned batch = 0; batch < 256; ++batch) {
        alignas(nlmsghdr) std::array<char, 65536> bytes{};
        sockaddr_nl sender{};
        socklen_t sender_size = sizeof(sender);
        const auto received = ::recvfrom(fd_, bytes.data(), bytes.size(), MSG_TRUNC,
                                         reinterpret_cast<sockaddr*>(&sender), &sender_size);
        if(received < 0) {
            const int error = errno;
            const bool would_block = error == EAGAIN || error == EWOULDBLOCK;
            const bool interrupted = error == EINTR;
            const bool events_lost = error == ENOBUFS;
            if(would_block) {
                return changed;
            }
            if(interrupted) {
                continue;
            }
            if(events_lost) {
                worker_log::warn("interfaces", "netlink receive buffer overflow, rescanning topology");
                changed = true;
                continue;
            }
            throw std::runtime_error("topology monitor receive failed");
        }

        const bool kernel_sender =
            sender_size == sizeof(sender) && sender.nl_family == AF_NETLINK && sender.nl_pid == 0;
        if(!kernel_sender) {
            continue;
        }
        const bool truncated = static_cast<std::size_t>(received) > bytes.size();
        if(received == 0 || truncated) {
            worker_log::warn("interfaces", "incomplete netlink datagram, rescanning topology");
            changed = true;
            continue;
        }

        int remaining = static_cast<int>(received);
        for(auto* header = reinterpret_cast<nlmsghdr*>(bytes.data()); NLMSG_OK(header, remaining);
            header = NLMSG_NEXT(header, remaining)) {
            switch(header->nlmsg_type) {
            case RTM_NEWLINK:
            case RTM_DELLINK: {
                const bool added = header->nlmsg_type == RTM_NEWLINK;
                if(header->nlmsg_len >= NLMSG_LENGTH(sizeof(ifinfomsg))) {
                    auto* link = static_cast<ifinfomsg*>(NLMSG_DATA(header));
                    int size = IFLA_PAYLOAD(header);
                    const char* name = "?";
                    for(auto* attr = IFLA_RTA(link); RTA_OK(attr, size); attr = RTA_NEXT(attr, size)) {
                        if(attr->rta_type == IFLA_IFNAME && std::memchr(RTA_DATA(attr), 0, RTA_PAYLOAD(attr))) {
                            name = static_cast<const char*>(RTA_DATA(attr));
                        }
                    }
                    worker_log::debug("interfaces", "%s %s ifindex=%d",
                                      added ? "RTM_NEWLINK" : "RTM_DELLINK", name, link->ifi_index);
                }
                changed = true;
                break;
            }
            case RTM_NEWADDR:
            case RTM_DELADDR:
            case RTM_NEWROUTE:
            case RTM_DELROUTE:
            case RTM_NEWRULE:
            case RTM_DELRULE:
                worker_log::debug("interfaces", "address or routing change, rtnetlink type=%u",
                                  unsigned(header->nlmsg_type));
                changed = true;
                break;
            case NLMSG_OVERRUN:
            case NLMSG_ERROR:
                worker_log::warn("interfaces", "netlink error or overrun, rescanning topology");
                changed = true;
                break;
            default:
                break;
            }
        }
        if(remaining != 0) {
            changed = true;
        }
    }
    // Bound work per poll iteration, even during a continuous event stream.
    return true;
}
} // namespace sx::networkd
