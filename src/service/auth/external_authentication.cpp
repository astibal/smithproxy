#include "external_authentication.hpp"

#include "runtime_credentials.hpp"

#include <service/admin/auth_socket.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cli/cli_broker.hpp>
#include <service/daemon.hpp>
#include <service/httpd/httpd.hpp>

#include <cerrno>
#include <cstdlib>
#include <exception>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <sys/stat.h>
#include <unistd.h>

namespace sx::auth {
std::filesystem::path admin_auth_socket_path(const unsigned int tenant_index) {
    auto directory = std::filesystem::path("/run/smithproxy");
    if(tenant_index != 0U) {
        directory /= "tenant-" + std::to_string(tenant_index);
    }
    return directory / "admin-auth.sock";
}

bool prepare_admin_auth_socket_directory(
    const std::filesystem::path& socket_path,
    const uid_t owner_uid,
    const gid_t owner_gid) {
    const auto prepare = [owner_uid, owner_gid](const std::filesystem::path& directory) {
        std::error_code error;
        std::filesystem::create_directory(directory, error);
        if(error) {
            errno = error.value();
            return false;
        }

        struct stat metadata {};
        const bool directory_loaded = ::lstat(directory.c_str(), &metadata) == 0;
        const bool real_directory = directory_loaded && S_ISDIR(metadata.st_mode);
        if(!real_directory) {
            if(directory_loaded) errno = ENOTDIR;
            return false;
        }

        if(::geteuid() == 0 &&
           ::chown(directory.c_str(), owner_uid, owner_gid) != 0) {
            return false;
        }
        if(::chmod(directory.c_str(), 0750) != 0) return false;

        const bool metadata_reloaded = ::lstat(directory.c_str(), &metadata) == 0;
        const bool expected_owner = metadata_reloaded &&
            metadata.st_uid == owner_uid && metadata.st_gid == owner_gid;
        const bool safe_mode = metadata_reloaded && (metadata.st_mode & 0022) == 0;
        return expected_owner && safe_mode;
    };

    const auto directory = socket_path.parent_path();
    if(directory.empty()) {
        errno = EINVAL;
        return false;
    }

    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if(error) {
        errno = error.value();
        return false;
    }
    return prepare(directory);
}

namespace {

struct ExternalAuthenticationPolicy {
    GuiRuntimeCredentialPolicy runtime_credentials;
    std::filesystem::path admin_socket_path;
};

void report_runtime_credential(
    const bool warning,
    const std::string_view message) {
    DaemonFactory::instance()->get_log().event(
        warning ? WAR : INF,
        "GUI runtime credential: %.*s",
        static_cast<int>(message.size()),
        message.data());
}

void report_auth_socket(
    const bool warning,
    const std::string_view message) {
    DaemonFactory::instance()->get_log().event(
        warning ? WAR : INF,
        "Admin authentication socket: %.*s",
        static_cast<int>(message.size()),
        message.data());
}

void publish_management_api_credentials(
    const RuntimeCredentialSnapshot& snapshot) {
    // Accept both generations during the bounded overlap window. HttpSessions
    // performs the actual request-time API key authorization.
    std::set<std::string> accepted;
    if(snapshot.current) accepted.emplace(*snapshot.current);
    if(snapshot.previous) accepted.emplace(*snapshot.previous);
    sx::webserver::HttpSessions::replace_gui_runtime_keys(std::move(accepted));
}

void publish_gateway_credentials(const RuntimeCredentialSnapshot& snapshot) {

    sx::webserver::HttpSessions::GatewayCredentialGeneration generation;
    generation.current = snapshot.current;
    generation.previous = snapshot.previous;
    generation.previous_valid_until = snapshot.previous_valid_until;
    sx::webserver::HttpSessions::replace_gateway_credentials(std::move(generation));
}

void apply_environment_overrides(ExternalAuthenticationPolicy& policy) {
    const char* override_path = std::getenv("SMITHPROXY_GUI_RUNTIME_KEY_FILE");
    if(!override_path) override_path = std::getenv("SMITHPROXY_ADMIN_API_KEY_FILE");
    if(override_path) {
        auto& management_api = policy.runtime_credentials.management_api;
        // Environment may relocate an enabled credential, but gui.cfg owns
        // whether the management authentication mechanism exists at all.
        if(management_api.enabled) {
            management_api.current_path = override_path;
            management_api.previous_path = std::string(override_path) + ".previous";
        }
        ::unsetenv("SMITHPROXY_GUI_RUNTIME_KEY_FILE");
        ::unsetenv("SMITHPROXY_ADMIN_API_KEY_FILE");
    }
}

ExternalAuthenticationPolicy load_policy(
    const std::optional<std::filesystem::path>& admin_socket_path) {
    // GUI owns runtime API credential policy. The administrator socket uses
    // its explicit process override or the tenant-aware runtime path.
    const auto tenant_index = CfgFactory::get()->tenant_index;
    ExternalAuthenticationPolicy policy;
    policy.runtime_credentials = default_gui_runtime_credentials(tenant_index);
    policy.admin_socket_path = admin_socket_path.value_or(
        admin_auth_socket_path(tenant_index));
    if(CfgFactory::get()->using_native_archive()) {
        try {
            const auto gui_config = CfgFactory::get()->archive_config("gui.cfg");
            if(gui_config) {
                policy.runtime_credentials =
                    parse_gui_runtime_credentials(*gui_config, tenant_index);
            }
        }
        catch(const std::exception& error) {
            DaemonFactory::instance()->get_log().event(
                WAR,
                "GUI runtime credential policy is invalid; using secure defaults: %s",
                error.what());
        }
    }

    apply_environment_overrides(policy);
    return policy;
}

class AdminAuthProvider {
public:
    explicit AdminAuthProvider(ExternalAuthenticationPolicy policy):
        policy_(std::move(policy)),
        management_api_credential_(
            policy_.runtime_credentials.management_api,
            publish_management_api_credentials,
            report_runtime_credential),
        gateway_credential_(
            policy_.runtime_credentials.gateway,
            publish_gateway_credentials,
            report_runtime_credential),
        admin_auth_socket_(
            policy_.admin_socket_path,
            sx::admin::authenticate_password,
            [](const std::string_view username, const std::string_view password) {
                const auto result = CfgFactory::initialize_admin_password(
                    username, password);
                if(result.status == sx::admin::ChangeStatus::written) {
                    return sx::admin::InitialPasswordStatus::initialized;
                }
                if(result.status == sx::admin::ChangeStatus::persistence_error) {
                    return sx::admin::InitialPasswordStatus::unavailable;
                }
                return sx::admin::InitialPasswordStatus::rejected;
            },
            report_auth_socket,
            sx::admin::authorize_public_key,
            [](const pid_t peer_pid) {
                return sx::comm::cli::trusted_internal_broker_peer(peer_pid);
            }) {}

    ~AdminAuthProvider() { stop(); }

    void start() {
        // Reconcile synchronously so the API does not wait for the first worker
        // interval before receiving its accepted credential generations.
        management_api_credential_.reconcile();
        gateway_credential_.reconcile();
        management_api_credential_.start();
        gateway_credential_.start();

        const bool socket_started = admin_auth_socket_.start();
        if(!socket_started) {
            DaemonFactory::instance()->get_log().event(
                WAR,
                "local administrator authentication socket is unavailable");
        }
    }

    void stop() noexcept {
        // Stop new local authentication first, then retire credential workers.
        admin_auth_socket_.stop();
        management_api_credential_.stop();
        gateway_credential_.stop();
    }

    [[nodiscard]] ExternalAuthenticationDiagnostics diagnostics() const {
        // Inspect generation inodes without following a substituted symlink.
        const auto generation_present = [](const std::filesystem::path& path) {
            struct stat metadata {};
            return ::lstat(path.c_str(), &metadata) == 0 &&
                S_ISREG(metadata.st_mode);
        };
        const auto credential = [&generation_present](const RuntimeCredentialSpec& spec) {
            RuntimeCredentialDiagnostics result;
            result.enabled = spec.enabled;
            result.worker_running = true;
            result.current_path = spec.current_path;
            result.previous_path = spec.previous_path;
            result.current_present = generation_present(spec.current_path);
            result.previous_present = generation_present(spec.previous_path);
            return result;
        };

        ExternalAuthenticationDiagnostics result;
        result.provider_running = true;
        result.socket_path = policy_.admin_socket_path;
        result.socket_running = admin_auth_socket_.running();
        result.invalid_socket_requests = admin_auth_socket_.invalid_requests();
        result.management_api = credential(
            policy_.runtime_credentials.management_api);
        result.gateway = credential(policy_.runtime_credentials.gateway);
        return result;
    }

private:
    ExternalAuthenticationPolicy policy_;
    RuntimeCredentialPair management_api_credential_;
    RuntimeCredentialPair gateway_credential_;
    sx::admin::AuthSocket admin_auth_socket_;
};

std::mutex manager_mutex;
std::unique_ptr<AdminAuthProvider> provider;

} // namespace

void manage_external_authentication(
    const bool gui_enabled,
    std::optional<std::filesystem::path> admin_socket_path) {
    // Keep main() independent of credential and socket implementation details.
    // The singleton lifetime also makes repeated lifecycle calls harmless.
    auto lock = std::scoped_lock(manager_mutex);
    if(provider) {
        return;
    }

    auto policy = load_policy(admin_socket_path);
    if(!gui_enabled) {
        // Keep local administrator authentication available to SSH while
        // continuously withdrawing both GUI-facing credential generations.
        // Apply this after every config and environment input so --no-gui
        // remains the final process-level authority.
        policy.runtime_credentials.management_api.enabled = false;
        policy.runtime_credentials.gateway.enabled = false;
        DaemonFactory::instance()->get_log().event(
            INF,
            "management GUI disabled: GUI and gateway credentials are withdrawn; "
            "local administrator authentication remains available");
    }

    auto next = std::make_unique<AdminAuthProvider>(std::move(policy));
    next->start();
    provider = std::move(next);
}

void stop_external_authentication() noexcept {
    std::unique_ptr<AdminAuthProvider> active;
    {
        auto lock = std::scoped_lock(manager_mutex);
        active = std::move(provider);
    }
}

ExternalAuthenticationDiagnostics external_authentication_diagnostics() {
    auto lock = std::scoped_lock(manager_mutex);
    if(provider) return provider->diagnostics();

    ExternalAuthenticationDiagnostics result;
    result.socket_path = admin_auth_socket_path(CfgFactory::get()->tenant_index);
    return result;
}

} // namespace sx::auth
