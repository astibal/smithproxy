#pragma once
#include <string>

namespace sx::cfg {
class CfgArchiveSession;
}

namespace sx::networkd {
// Convert literal legacy startup assignments without executing shell code.
// Returns the separate network.cfg document; neither input nor running services change.
std::string migration_preview(const std::string& main, const std::string& startup);
std::string migration_preview_archive(const std::string& path);
// Publish one prepared network.cfg through CFtar's locked, recoverable save.
// Existing valid files are preserved unchanged; true means a new file was added.
bool migrate_config_session(sx::cfg::CfgArchiveSession& session);
bool migrate_config_archive(const std::string& path);
} // namespace sx::networkd
