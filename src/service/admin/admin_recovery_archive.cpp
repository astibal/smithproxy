#include "admin_recovery_archive.hpp"

#include "admin_config.hpp"
#include "admin_recovery.hpp"

#include <service/cfgapi/cfg_archive.hpp>
#include <service/cfgapi/cfg_archive_session.hpp>

#include <stdexcept>

namespace sx::admin {

AdminRecoveryArchiveResult recover_admin_archive(
    const std::string& archive_path,
    const std::string_view admin_password) {
    auto session = sx::cfg::CfgArchiveSession::open(
        sx::cfg::smithproxy_schema(), archive_path);

    AdminRecoverySource source = AdminRecoverySource::missing;
    Admins current;
    if(session.archive().contains(config_path)) {
        try {
            current = Admins::parse(session.entry(config_path).data);
            source = AdminRecoverySource::preserved;
        }
        catch(const std::invalid_argument&) {
            // A corrupted credential document must not make the documented
            // offline recovery path unusable. No identities can be trusted or
            // preserved when the complete strict parse fails.
            source = AdminRecoverySource::invalid;
        }
    }

    const auto recovered = recover_admins(current, admin_password);
    session.put(std::string(config_path), recovered.serialize());
    session.save();
    return {source, recovered.administrators().size()};
}

} // namespace sx::admin
