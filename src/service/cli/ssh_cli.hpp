#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <optional>
#include <unistd.h>

namespace sx::comm::stream {
class SharedStats;
}

namespace sx::comm::cli {

class RotatingComponentCredential;

inline constexpr char admin_host_key[] = "pki/admin/ssh/hostkeys/ed25519";

struct SshConfig {
    bool init_component_credential();

    std::string listen_address = "127.0.0.1";
    unsigned port_base = 2200;
    unsigned tenant_index = 0;
    std::string bind_interface;
    std::string auth_socket_path;
    uid_t auth_socket_uid = ::geteuid();
    std::string cli_socket_path;
    std::shared_ptr<RotatingComponentCredential> component_credential;
    // Runtime-only native resource; never serialized into settings.
    std::optional<std::string> host_key_pem;
    std::size_t max_sessions = 64;
    std::size_t max_sessions_per_ip = 8;
};

// One instance serves one tenant. The caller owns the worker and stop flag.
// Returns only after all sessions and the listener have been closed.
int run_ssh_listener(const SshConfig& config, const std::string& comm_path,
                     const std::atomic<bool>& stop, stream::SharedStats* stats = nullptr);

} // namespace sx::comm::cli
