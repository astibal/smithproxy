#pragma once

#include <chrono>
#include <string>
#include <string_view>
#include <vector>

#include <service/cli/cli_broker.hpp>

namespace sx::admin {

// Value-only diagnostic view of one live registry entry. It mirrors the
// registration below without exposing or owning its revocation socket.
struct AdministratorCliSessionSnapshot {
    std::string administrator;
    std::string source;
    std::string broker;
    sx::comm::cli::Transport transport;
    std::chrono::system_clock::time_point connected_at;
};

// RAII registration for one authenticated CLI session. Construction publishes
// diagnostic/revocation metadata; destruction removes it before the socket can
// be reused for another connection.
class AdministratorCliSessionRegistration {
public:
    // The registry borrows socket for shutdown-based revocation only. The CLI
    // session remains its owner and controls the descriptor lifetime.
    AdministratorCliSessionRegistration(
        std::string administrator,
        std::string source,
        std::string broker,
        sx::comm::cli::Transport transport,
        int socket);
    ~AdministratorCliSessionRegistration();

    AdministratorCliSessionRegistration(
        const AdministratorCliSessionRegistration&) = delete;
    AdministratorCliSessionRegistration& operator=(
        const AdministratorCliSessionRegistration&) = delete;

private:
    std::string administrator_;
    int socket_ {-1};
};

// Returns a value-only snapshot so diagnostics never retain registry storage
// or hold its mutex while formatting output.
std::vector<AdministratorCliSessionSnapshot> administrator_cli_sessions();

// Interrupts every live CLI session for one administrator. Entries remain in
// the registry until their owning session unwinds and destroys its guard.
std::size_t revoke_administrator_cli_sessions(std::string_view administrator);

} // namespace sx::admin
