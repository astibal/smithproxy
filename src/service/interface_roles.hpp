#pragma once

#include <service/network_context.hpp>

#include <arpa/inet.h>
#include <charconv>
#include <libconfig.h++>
#include <stdexcept>

namespace sx::net {
namespace detail {

inline void parse_interface_address(const std::string& value, InterfaceRoleRule& rule) {
    const auto slash = value.find('/');
    const auto address = value.substr(0, slash);

    int maximum_prefix;
    if(::inet_pton(AF_INET, address.c_str(), rule.network.data()) == 1) {
        rule.family = AF_INET;
        maximum_prefix = 32;
    }
    else if(::inet_pton(AF_INET6, address.c_str(), rule.network.data()) == 1) {
        rule.family = AF_INET6;
        maximum_prefix = 128;
    }
    else {
        throw std::invalid_argument("invalid if_address IP");
    }

    rule.prefix = maximum_prefix;
    if(slash != std::string::npos) {
        const auto* begin = value.data() + slash + 1;
        const auto* end = value.data() + value.size();
        const auto parsed = std::from_chars(begin, end, rule.prefix);
        if(parsed.ec != std::errc{} || parsed.ptr != end ||
           rule.prefix < 0 || rule.prefix > maximum_prefix) {
            throw std::invalid_argument("invalid if_address prefix");
        }
    }

    rule.if_address = value;
}

// Add an explicitly empty rule. It remains inert while an administrator fills
// its fields through the ordinary ordered-list CLI workflow.
inline bool add_interface_role_template(libconfig::Setting& list) {
    using Setting = libconfig::Setting;
    if(list.getType() != Setting::TypeList) return false;

    auto& item = list.add(Setting::TypeGroup);
    item.add("description", Setting::TypeString) = "";
    item.add("match_type", Setting::TypeString) = "";
    item.add("match", Setting::TypeString) = "";
    item.add("role", Setting::TypeString) = "";
    return true;
}

inline InterfaceRoleRule parse_interface_role(const libconfig::Setting& item) {
    using Setting = libconfig::Setting;
    if(item.getType() != Setting::TypeGroup) {
        throw std::invalid_argument("interface rule must be a group");
    }

    const bool legacy_format = item.exists("match") &&
                               item["match"].getType() == Setting::TypeGroup;

    if(legacy_format) {
        for(int i = 0; i < item.getLength(); ++i) {
            const std::string name = item[i].getName();
            if(name != "match" && name != "role") {
                throw std::invalid_argument("unknown legacy interface rule field: " + name);
            }
        }

        InterfaceRoleRule rule;
        item.lookupValue("role", rule.role);

        const auto& match = item["match"];
        for(int i = 0; i < match.getLength(); ++i) {
            const std::string name = match[i].getName();
            if(name != "if_name" && name != "if_address") {
                throw std::invalid_argument("unknown legacy interface selector: " + name);
            }
            if(match[i].getType() != Setting::TypeString) {
                throw std::invalid_argument("legacy interface selectors must be strings");
            }
        }

        match.lookupValue("if_name", rule.if_name);
        std::string address;
        match.lookupValue("if_address", address);
        if(!address.empty()) {
            detail::parse_interface_address(address, rule);
        }

        const bool has_name = !rule.if_name.empty();
        const bool has_address = !rule.if_address.empty();
        if(rule.role.empty() || (!has_name && !has_address)) {
            throw std::invalid_argument("legacy interface rule requires a selector and role");
        }
        rule.legacy_combined_match = has_name && has_address;
        rule.active = true;

        if(!rule.legacy_combined_match) {
            rule.match_type = has_name ? "if_name" : has_address ? "if_address" : "";
            rule.match = has_name ? rule.if_name : rule.if_address;
        }
        return rule;
    }

    for(int i = 0; i < item.getLength(); ++i) {
        const std::string name = item[i].getName();
        const bool known_field = name == "description" ||
                                 name == "match_type" ||
                                 name == "match" ||
                                 name == "role";
        if(!known_field) {
            throw std::invalid_argument("unknown interface rule field: " + name);
        }
        if(item[i].getType() != Setting::TypeString) {
            throw std::invalid_argument("interface rule fields must be strings");
        }
    }

    InterfaceRoleRule rule;
    item.lookupValue("description", rule.description);
    item.lookupValue("match_type", rule.match_type);
    item.lookupValue("match", rule.match);
    item.lookupValue("role", rule.role);

    const bool known_match_type = rule.match_type.empty() ||
                                  rule.match_type == "if_name" ||
                                  rule.match_type == "if_address";
    if(!known_match_type) {
        throw std::invalid_argument("unknown interface match type: " + rule.match_type);
    }

    const bool incomplete = rule.match_type.empty() ||
                            rule.match.empty() ||
                            rule.role.empty();
    if(incomplete) return rule;

    if(rule.match_type == "if_name") {
        rule.if_name = rule.match;
    }
    else if(rule.match_type == "if_address") {
        parse_interface_address(rule.match, rule);
    }
    rule.active = true;
    return rule;
}

} // namespace detail

// Pure candidate parsing: no singleton access, sockets, or runtime mutations.
inline std::vector<InterfaceRoleRule> parse_interface_roles(const libconfig::Setting& settings) {
    if(!settings.exists("interfaces")) {
        return {};
    }

    const auto& list = settings["interfaces"];
    if(list.getType() != libconfig::Setting::TypeList) {
        throw std::invalid_argument("settings.interfaces must be an ordered list");
    }

    std::vector<InterfaceRoleRule> rules;
    rules.reserve(list.getLength());
    for(int i = 0; i < list.getLength(); ++i) {
        rules.push_back(detail::parse_interface_role(list[i]));
    }
    return rules;
}

inline void save_interface_roles(libconfig::Setting& settings, const std::vector<InterfaceRoleRule>& rules) {
    using Setting = libconfig::Setting;
    auto& list = settings.add("interfaces", Setting::TypeList);
    for(const auto& rule : rules) {
        auto& item = list.add(Setting::TypeGroup);
        if(rule.legacy_combined_match) {
            auto& match = item.add("match", Setting::TypeGroup);
            match.add("if_name", Setting::TypeString) = rule.if_name;
            match.add("if_address", Setting::TypeString) = rule.if_address;
            item.add("role", Setting::TypeString) = rule.role;
            continue;
        }
        item.add("description", Setting::TypeString) = rule.description;
        item.add("match_type", Setting::TypeString) = rule.match_type;
        item.add("match", Setting::TypeString) = rule.match;
        item.add("role", Setting::TypeString) = rule.role;
    }
}

} // namespace sx::net
