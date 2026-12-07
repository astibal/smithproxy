#include "cli_session_registry.hpp"

#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <sys/socket.h>
#include <utility>

namespace {

// Internal records retain the live descriptor needed for revocation. Public
// snapshots deliberately omit it so diagnostics cannot turn into socket owners.
struct ActiveAdministratorSession {
    std::string administrator;
    std::string source;
    std::string broker;
    sx::comm::cli::Transport transport;
    std::chrono::system_clock::time_point connected_at;
    int socket {-1};
};

std::mutex active_sessions_lock;
std::vector<ActiveAdministratorSession> active_sessions;

} // namespace

namespace sx::admin {

AdministratorCliSessionRegistration::AdministratorCliSessionRegistration(
    std::string administrator,
    std::string source,
    std::string broker,
    const sx::comm::cli::Transport transport,
    const int socket)
    : administrator_(std::move(administrator)), socket_(socket) {
    // Every registered CLI session has already passed the authenticated-admin
    // gate. Reject an empty identity instead of silently creating an
    // untracked session if a future caller violates that invariant.
    if(administrator_.empty()) {
        throw std::invalid_argument("CLI session administrator is empty");
    }
    const auto guard = std::scoped_lock(active_sessions_lock);
    active_sessions.push_back({
        administrator_, std::move(source), std::move(broker), transport,
        std::chrono::system_clock::now(), socket_,
    });
}

AdministratorCliSessionRegistration::~AdministratorCliSessionRegistration() {
    const auto guard = std::scoped_lock(active_sessions_lock);
    // Match both identity and descriptor: either value alone may be reused
    // after a session closes, while their pair identifies this registration.
    const auto removed = std::remove_if(
        active_sessions.begin(), active_sessions.end(),
        [this](const auto& session) {
            return session.socket == socket_ &&
                session.administrator == administrator_;
        });
    active_sessions.erase(removed, active_sessions.end());
}

std::size_t revoke_administrator_cli_sessions(
    const std::string_view administrator) {
    const auto guard = std::scoped_lock(active_sessions_lock);
    std::size_t revoked = 0;
    // shutdown() wakes the relay without stealing descriptor ownership from
    // its worker. Normal session cleanup then removes the registry entry.
    for(const auto& session : active_sessions) {
        if(session.administrator != administrator) continue;
        if(::shutdown(session.socket, SHUT_RDWR) == 0) ++revoked;
    }
    return revoked;
}

std::vector<AdministratorCliSessionSnapshot> administrator_cli_sessions() {
    const auto guard = std::scoped_lock(active_sessions_lock);
    // Copy under the lock and return independent values. Callers may sort or
    // render the result while sessions connect and disconnect concurrently.
    std::vector<AdministratorCliSessionSnapshot> result;
    result.reserve(active_sessions.size());
    for(const auto& session : active_sessions) {
        result.push_back({
            session.administrator,
            session.source,
            session.broker,
            session.transport,
            session.connected_at,
        });
    }
    return result;
}

} // namespace sx::admin
