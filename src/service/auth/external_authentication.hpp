#pragma once

#include <filesystem>
#include <sys/types.h>

namespace sx::auth {

// Return the tenant-aware local endpoint shared by Core and the SSH frontend.
std::filesystem::path admin_auth_socket_path(unsigned int tenant_index);

// Create and secure the endpoint directory for the identity that will own the
// Core process after privilege separation.
bool prepare_admin_auth_socket_directory(
    unsigned int tenant_index, uid_t owner_uid, gid_t owner_gid);

// Starts the Core-owned runtime credentials and local administrator
// authentication endpoint. A disabled management GUI is a process-level
// override for GUI and gateway credentials only; the local administrator
// socket remains available to SSH and other trusted local clients.
// Repeated calls are harmless.
void manage_external_authentication(bool gui_enabled = true);

// Stops every external authentication worker before configuration and crypto
// services are dismantled. Repeated calls are harmless.
void stop_external_authentication() noexcept;

} // namespace sx::auth
