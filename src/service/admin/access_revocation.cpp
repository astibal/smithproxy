#include "access_revocation.hpp"

#include "cli_tickets.hpp"

#include <log/logger.hpp>
#include <service/cmd/cmdserver.hpp>
#include <service/httpd/httpd.hpp>

namespace sx::admin {

void revoke_administrator_access(const std::string_view administrator) {
    const auto http_sessions =
        sx::webserver::HttpSessions::revoke_administrator_sessions(administrator);
    const auto cli_sessions =
        revoke_administrator_cli_sessions(administrator);
    const auto cli_tickets =
        CliTickets::instance().revoke(administrator);

    Log::get()->events().insert(
        socle::log::level::NOT,
        "administrator %.*s access revoked: HTTP sessions=%zu CLI sessions=%zu "
        "CLI tickets=%zu",
        static_cast<int>(administrator.size()), administrator.data(),
        http_sessions, cli_sessions, cli_tickets);
}

} // namespace sx::admin
