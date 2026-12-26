// Offline archive operations never run in the privileged network child.
#include "config.hpp"
#include "migration.hpp"
#include <service/cfgapi/cfg_archive.hpp>
#include <iostream>

namespace sx::networkd {
// Never fall back to an embedded section or a loose file outside the archive.
config_documents read_config_documents(const std::string& path) {
    const auto archive = sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), {path, "", std::nullopt, path});
    if(!archive.archive().contains("network.cfg")) {
        throw std::runtime_error("missing network.cfg; migrate startup settings explicitly");
    }
    return {std::string(archive.main_config()), archive.archive().at("network.cfg").data};
}

} // namespace sx::networkd

int main(int argc, char** argv) {
    using namespace sx::networkd;
    try {
        const std::string command = argc > 1 ? argv[1] : "";
        if(argc == 3 && command == "--migration-preview") {
            std::cout << migration_preview_archive(argv[2]);
        } else if(argc == 3 && command == "--migrate-config") {
            const bool changed = migrate_config_archive(argv[2]);
            std::cout << (changed ? "network.cfg added; previous archive saved as .previous.bak.cftar\n"
                                  : "network.cfg already exists and is valid; unchanged\n");
        } else if(argc == 3 && (command == "--validate-config" || command == "--validate")) {
            parse_config_files(read_config_documents(argv[2]));
            std::cout << "Networkd configuration is valid\n";
        } else {
            std::cerr << "Usage: smithproxy-network-config --validate|--migration-preview|--migrate-config ARCHIVE\n";
            return 2;
        }
    } catch(const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
