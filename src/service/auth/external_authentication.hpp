#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <sys/types.h>

namespace sx::auth {

struct RuntimeCredentialDiagnostics {
    bool enabled {false};
    bool worker_running {false};
    std::filesystem::path current_path;
    std::filesystem::path previous_path;
    bool current_present {false};
    bool previous_present {false};
};

struct ExternalAuthenticationDiagnostics {
    bool provider_running {false};
    std::filesystem::path socket_path;
    bool socket_running {false};
    std::uint64_t invalid_socket_requests {0};
    RuntimeCredentialDiagnostics management_api;
    RuntimeCredentialDiagnostics gateway;
};

// Return the tenant-aware local endpoint shared by Core and the SSH frontend.
std::filesystem::path admin_auth_socket_path(unsigned int tenant_index);

// Create and secure the endpoint directory for the identity that will own the
// Core process after privilege separation.
bool prepare_admin_auth_socket_directory(
    const std::filesystem::path& socket_path,
    uid_t owner_uid,
    gid_t owner_gid);

// Starts the Core-owned runtime credentials and local administrator
// authentication endpoint. A disabled management GUI is a process-level
// override for GUI and gateway credentials only; the local administrator
// socket remains available to SSH and other trusted local clients.
// Repeated calls are harmless.
void manage_external_authentication(
    bool gui_enabled = true,
    std::optional<std::filesystem::path> admin_socket_path = std::nullopt);

// Stops every external authentication worker before configuration and crypto
// services are dismantled. Repeated calls are harmless.
void stop_external_authentication() noexcept;

// Returns a secret-free process snapshot for CLI diagnostics. Paths and
// generation presence are reported, never credential contents.
ExternalAuthenticationDiagnostics external_authentication_diagnostics();

} // namespace sx::auth
