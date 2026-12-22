#pragma once

#include <libconfig.h++>

#include <string>

namespace cfgapi_detail {

// Build the complete editable shape used by both CLI and GUI transactions.
inline libconfig::Setting& add_tls_ca_config(libconfig::Setting& collection,
                                             const std::string& name) {
    auto& item = collection.add(name, libconfig::Setting::TypeGroup);
    item.add("path", libconfig::Setting::TypeString) = "";
    return item;
}

// Preserve the currently inert TLS authority definitions when Smithproxy
// serializes its running configuration. Runtime CA loading is intentionally
// separate; this function only keeps the administrator-owned configuration.
inline int serialize_tls_ca_config(const libconfig::Setting& source_root,
                                   libconfig::Config& destination) {
    auto& output = destination.getRoot().add("tls_ca", libconfig::Setting::TypeGroup);
    if(!source_root.exists("tls_ca")) return 0;

    const auto& authorities = source_root["tls_ca"];
    int saved = 0;

    for(int index = 0; index < authorities.getLength(); ++index) {
        const auto& authority = authorities[index];
        const char* name = authority.getName();
        if(!name) continue;

        auto& item = output.add(name, libconfig::Setting::TypeGroup);
        if(authority.exists("path")) {
            item.add("path", libconfig::Setting::TypeString) =
                static_cast<const char*>(authority["path"]);
        }
        ++saved;
    }

    return saved;
}

} // namespace cfgapi_detail
