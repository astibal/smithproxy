#include "editor.hpp"
#include <service/cfgapi/cfg_serialization.hpp>
#include <libconfig.h++>
#include <stdexcept>
#include <set>

namespace sx::networkd {
bool network_editable(const std::string& key) {
    static const std::set<std::string> editable{"enabled",
                                                "interfaces",
                                                "placement",
                                                "tcp_all",
                                                "udp_all",
                                                "ipv6_udp",
                                                "tcp_ports",
                                                "tls_ports",
                                                "udp_ports",
                                                "dtls_ports",
                                                "drop_udp_ports",
                                                "redirect_exempt_lan",
                                                "redirect_exempt_uids",
                                                "redirect_tcp_port",
                                                "redirect_tls_port",
                                                "redirect_dns_port",
                                                "bypass",
                                                "blackhole_max_ttl_ms",
                                                "mark",
                                                "mask",
                                                "routing_table",
                                                "routing_priority",
                                                "manage_routing",
                                                "manage_sysctls",
                                                "forwarding",
                                                "nonlocal_bind",
                                                "tcp_low_latency",
                                                "tcp_syn_retries"};
    return editable.count(key) != 0;
}

void mount_network(libconfig::Config& tree, const std::string& document) {
    libconfig::Config source;
    source.readString(document);
    auto& root = tree.getRoot();
    if(root.exists("network")) {
        throw std::invalid_argument("network must be stored in network.cfg");
    }
    cfgapi_detail::copy_value(source.lookup("network"), root.add("network", libconfig::Setting::TypeGroup));

    // Expose an empty optional collection for CLI navigation. Persistence below
    // omits it again when the user has not added any entries.
    auto& network = root.lookup("network");

    if(!network.exists("bypass")) {
        network.add("bypass", libconfig::Setting::TypeList);
    }
}

// Preserve opaque sibling fields and avoid rewriting an unchanged document.
std::string network_document(const libconfig::Config& tree, const std::string& original) {
    libconfig::Config document;
    document.readString(original);
    const bool had_bypass = document.exists("network.bypass");
    const auto before = cfgapi_detail::serialize_config(document);
    auto& section = document.lookup("network");
    while(section.getLength()) {
        section.remove(0U);
    }
    cfgapi_detail::copy_value(tree.lookup("network"), section);
    const bool empty_virtual_bypass = !had_bypass && section.exists("bypass") &&
                                     section["bypass"].isList() && section["bypass"].getLength() == 0;

    if(empty_virtual_bypass) {
        section.remove("bypass");
    }
    const auto after = cfgapi_detail::serialize_config(document);

    if(!before || !after) {
        throw std::runtime_error("cannot serialize network document");
    }
    return *before == *after ? original : *after;
}

} // namespace sx::networkd
