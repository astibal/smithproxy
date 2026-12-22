#include <service/event_log.hpp>
#include <resources/default_templates.hpp>
#include <service/helper_log.hpp>
/*
    Smithproxy- transparent proxy with SSL inspection capabilities.
    Copyright (c) 2014, Ales Stibal <astib@mag0.net>, All rights reserved.

    Smithproxy is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Smithproxy is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Smithproxy.  If not, see <http://www.gnu.org/licenses/>.

    Linking Smithproxy statically or dynamically with other modules is
    making a combined work based on Smithproxy. Thus, the terms and
    conditions of the GNU General Public License cover the whole combination.

    In addition, as a special exception, the copyright holders of Smithproxy
    give you permission to combine Smithproxy with free software programs
    or libraries that are released under the GNU LGPL and with code
    included in the standard release of OpenSSL under the OpenSSL's license
    (or modified versions of such code, with unchanged license).
    You may copy and distribute such a system following the terms
    of the GNU GPL for Smithproxy and the licenses of the other code
    concerned, provided that you include the source code of that other code
    when and as the GNU GPL requires distribution of source code.

    Note that people who make modified versions of Smithproxy are not
    obligated to grant this special exception for their modified versions;
    it is their choice whether to do so. The GNU General Public License
    gives permission to release a modified version without this exception;
    this exception also makes it possible to release a modified version
    which carries forward this exception.
*/

#include <filesystem>

//#define MEM_DEBUG 1
#ifdef MEM_DEBUG
    #include <mcheck.h>
    #define SOCLE_MEM_PROFILE
#endif


#include <proxy/tls_observer.hpp>
#include <proxy/quic_observer.hpp>

#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/un.h>
#include <unistd.h>

#include <ostream>
#include <stdexcept>

#include <getopt.h>

#include <openssl/crypto.h>

#include <socle.hpp>
#include <privileged_socket.hpp>

#include <log/logger.hpp>

#include <sslcom.hpp>
#include <udpcom.hpp>
#include <display.hpp>

#include <main.hpp>
#include <status_build_info.hpp>

#include <libconfig.h++>

#include <service/auth/external_authentication.hpp>
#include <service/admin/admin_recovery_command.hpp>
#include <service/cli/local_console.hpp>
#include <service/cfgapi/cfg_pack.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <utils/tenants.hpp>
#include <service/daemon.hpp>
#include <service/privileged_file.hpp>
#include <service/network_context.hpp>
#include <service/gre_broker.hpp>
#include <service/cli/cli_broker.hpp>
#include <service/cli/ssh_identity.hpp>
#include <service/api/api_broker.hpp>
#include <service/auth/broker_client.hpp>
#include <service/webhook/webhook_broker.hpp>
#include <staticcontent.hpp>
#include <array>
#include <openssl/rand.h>
#include <smithlog.hpp>

#include <service/core/smithproxy.hpp>
#include <service/httpd/httpd.hpp>

#include <service/tpool.hpp>

namespace {

std::atomic<bool> gre_broker_failed{false};
std::atomic<bool> cli_broker_failed{false};
std::atomic<bool> api_broker_failed{false};

struct ProcessIdentity {
    uid_t uid{};
    gid_t gid{};
};

// Resolve the account that will own and be allowed to use local runtime sockets.
std::optional<ProcessIdentity> lookup_process_identity(const std::string& user) {
    long buffer_size = sysconf(_SC_GETPW_R_SIZE_MAX);
    if(buffer_size < 0) buffer_size = 16384;

    std::vector<char> buffer(static_cast<size_t>(buffer_size));
    passwd entry {};
    passwd* result = nullptr;
    const int lookup_result = getpwnam_r(
        user.c_str(), &entry, buffer.data(), buffer.size(), &result);
    if(lookup_result != 0 || result == nullptr) {
        errno = lookup_result != 0 ? lookup_result : ENOENT;
        return std::nullopt;
    }
    return ProcessIdentity{entry.pw_uid, entry.pw_gid};
}

// Prepare the local authentication endpoint before Core drops privileges.
// The runtime owner must be able to create and later replace its Unix socket.
bool prepare_admin_auth_directory(
    const std::optional<std::string>& run_as,
    const std::filesystem::path& socket_path) {
    ProcessIdentity owner{::geteuid(), ::getegid()};
    if(run_as) {
        const auto identity = lookup_process_identity(*run_as);
        if(!identity) return false;
        owner = *identity;
    }
    return sx::auth::prepare_admin_auth_socket_directory(
        socket_path, owner.uid, owner.gid);
}

int drop_process_identity(const std::string& run_as) {
    if(geteuid() != 0) {
        errno = EPERM;
        return -1;
    }

    const auto identity = lookup_process_identity(run_as);
    if(!identity) return -1;
    if(identity->uid == 0) {
        errno = EINVAL;
        return -1;
    }

    try {
        CfgFactory::get()->transfer_runtime_owner(identity->uid, identity->gid);
    }
    catch(const std::exception& error) {
        DaemonFactory::instance()->get_log().fat(
            "cannot prepare CFtar resources for core identity: %s", error.what());
        errno = EACCES;
        return -1;
    }

    if(initgroups(run_as.c_str(), identity->gid) != 0 ||
       setgid(identity->gid) != 0 ||
       setuid(identity->uid) != 0) {
        return -1;
    }
    if(geteuid() != identity->uid || getegid() != identity->gid) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

std::string cli_socket_path(const unsigned int tenant_index) {
    if(::geteuid() == 0) {
        return sx::comm::cli::local_console_paths(tenant_index).cli_socket.string();
    }

    // Preserve the per-user fallback for directly unprivileged launches.
    const std::string prefix = "/tmp/smithproxy-cli-" + std::to_string(::geteuid());
    if(tenant_index != 0U) {
        return prefix + "-tenant-" + std::to_string(tenant_index) + ".sock";
    }
    return prefix + ".sock";
}

// Reject paths that cannot be represented safely by a filesystem Unix socket.
bool valid_unix_socket_path(const std::string& path) {
    return !path.empty() && path.front() == '/' &&
        path.size() < sizeof(sockaddr_un::sun_path) &&
        path.find_first_of("\r\n") == std::string::npos;
}

std::optional<std::string> resolve_run_as(const std::optional<std::string>& command_line_user) {
    if(command_line_user) return command_line_user;
    if(const char* environment_user = std::getenv("SMITHPROXY_RUN_AS");
       environment_user != nullptr && *environment_user != '\0') {
        return std::string(environment_user);
    }
    return std::nullopt;
}

struct AdminHostKeyResult {
    std::optional<std::string> content;
    std::string error;
    bool created = false;
};

// Load the stable SSH server identity or publish it once through the same
// Core-owned CFtar transaction boundary as every other managed resource.
AdminHostKeyResult load_or_create_admin_host_key(const std::shared_ptr<CfgFactory>& config) {
    try {
        const auto resource = config->resolve_resource(sx::comm::cli::admin_host_key, "");
        if(resource.is_native()) return {resource.content(), {}, false};
    }
    catch(const std::exception&) {
        // A missing key is the expected first-start condition.
    }

    auto generated = sx::comm::cli::generate_admin_host_key();
    if(!generated) {
        return {{}, "Ed25519 key generation failed", false};
    }

    const auto write = CfgFactory::create_archive_resource_if_missing(
        sx::comm::cli::admin_host_key, std::move(*generated));
    if(!write.ok()) {
        const auto detail = write.detail.empty()
            ? "native configuration archive publication failed"
            : write.detail;
        return {{}, detail, false};
    }

    try {
        const auto resource = config->resolve_resource(sx::comm::cli::admin_host_key, "");
        if(resource.is_native()) return {resource.content(), {}, true};
    }
    catch(const std::exception& error) {
        return {{}, error.what(), false};
    }
    return {{}, "published host key is not a native resource", false};
}

// Optional administrative SSH must never prevent the proxy data plane from
// starting. Keep both the persistent event and foreground startup output clear.
int start_cli_without_ssh(sx::comm::cli::BrokerConfig local,
                          const std::string& reason) {
    DaemonFactory::instance()->get_log().err(
        "administrative SSH disabled: %s", reason.c_str());
    Log::get()->events().insert(
        WAR,
        "Administrative SSH did not start: %s; the proxy continues without SSH administration",
        reason.c_str());
    std::cerr << "Warning: proxy started without administrative SSH: "
              << reason << '.' << std::endl;
    return sx::comm::cli::start_internal_broker(std::move(local));
}

int prepare_cli_transport(const std::optional<std::string>& external_path,
                          const std::optional<std::string>& run_as,
                          const std::optional<std::string>& public_socket,
                          const std::filesystem::path& admin_auth_socket) {
    if(external_path) {
        return sx::comm::cli::prepare_external_ingress(*external_path);
    }

    const auto config = CfgFactory::get();

    sx::comm::cli::BrokerConfig local;

    const auto identity = run_as
        ? lookup_process_identity(*run_as)
        : std::optional<ProcessIdentity>{ProcessIdentity{::geteuid(), ::getegid()}};
    if(!identity) {
        DaemonFactory::instance()->get_log().fat(
            "cannot resolve CLI broker identity: %s", string_error().c_str());
        return -1;
    }

    local.unix_socket_path = public_socket.value_or(
        cli_socket_path(config->tenant_index));
    local.allowed_unix_uids = {0, identity->uid};
    local.unix_socket_owner = identity->uid;
    local.unix_socket_group = identity->gid;
    local.tcp_enabled = false;
    local.filesystem_admitted_unix_peers = true;

    if(!config->cli_ssh_enabled) {
        return sx::comm::cli::start_internal_broker(std::move(local));
    }

    // SSH has its own base port and tenant offset.
    auto ssh = config->cli_ssh;
    ssh.tenant_index = config->tenant_index;
    ssh.cli_socket_path = local.unix_socket_path;
    ssh.auth_socket_uid = identity->uid;
    ssh.auth_socket_path = admin_auth_socket.string();

    const bool base_port_valid = ssh.port_base > 0 && ssh.port_base <= 65535;
    const bool port_valid = base_port_valid && ssh.tenant_index <= 65535 - ssh.port_base;
    if(!port_valid) {
        DaemonFactory::instance()->get_log().fat("invalid SSH CLI base port plus tenant offset");
        errno = EINVAL;
        return -1;
    }

    auto host_key = load_or_create_admin_host_key(config);
    if(!host_key.content) {
        return start_cli_without_ssh(std::move(local), host_key.error);
    }
    if(!sx::comm::cli::valid_admin_host_key(*host_key.content)) {
        return start_cli_without_ssh(
            std::move(local),
            "the configured host key is not a valid Ed25519 private key");
    }
    if(host_key.created) {
        DaemonFactory::instance()->get_log().noti(
            "generated and stored the administrative SSH Ed25519 host key");
        Log::get()->events().insert(
            NOT, "Administrative SSH host key generated on first SSH startup");
    }

    ssh.host_key_pem = std::move(*host_key.content);

    return sx::comm::cli::start_internal_broker(std::move(local), &ssh);
}

int prepare_privilege_separation(DaemonFactory& daemon, const std::string& config_file,
                                 const std::optional<std::string>& run_as,
                                 const std::optional<std::string>& comm_gre,
                                 const std::optional<std::string>& comm_cli,
                                 const std::optional<std::string>& comm_api,
                                 const std::optional<std::string>& comm_webhook,
                                 const std::optional<std::string>& comm_sift,
                                 const std::optional<std::string>& public_cli_socket,
                                 const std::filesystem::path& admin_auth_socket) {
    auto const& log = DaemonFactory::instance()->get_log();

    // An override of only the auth endpoint must not leave the default
    // CLI directory missing. Never change permissions on a custom CLI parent.
    const auto defaults = sx::comm::cli::local_console_paths(CfgFactory::get()->tenant_index);
    const bool uses_default_cli = ::geteuid() == 0 && !comm_cli && !public_cli_socket;
    const bool separate_directory = admin_auth_socket.parent_path() != defaults.cli_socket.parent_path();
    if(uses_default_cli && separate_directory &&
       !prepare_admin_auth_directory(run_as, defaults.cli_socket)) {
        log.err("cannot prepare CLI socket directory: %s", string_error().c_str());
        return -1;
    }

    if(!prepare_admin_auth_directory(run_as, admin_auth_socket)) {
        log.war(
            "cannot prepare administrator authentication socket directory: %s",
            string_error().c_str());
    }

    if(sx::privsep::files::start_local_helper({config_file, daemon.pid_file}) != 0) {
        _fat("cannot start privileged file helper: %s", string_error().c_str());
        return -1;
    }

    if(socle::privsep::start_local_helper() != 0) {
        _fat("cannot start privileged socket helper: %s", string_error().c_str());
        sx::privsep::files::stop_local_helper();
        return -1;
    }

    if(comm_webhook && sx::comm::webhook::configure_transport(*comm_webhook) != 0) {
        _fat("cannot initialize webhook transport: %s", string_error().c_str());
        socle::privsep::stop_local_helper();
        sx::privsep::files::stop_local_helper();
        return -1;
    }

    if(comm_sift && sx::comm::sift::configure_transport(*comm_sift) != 0) {
        _fat("cannot initialize Sift transport: %s", string_error().c_str());
        socle::privsep::stop_local_helper();
        sx::privsep::files::stop_local_helper();
        return -1;
    }

    const int cli_result = prepare_cli_transport(
        comm_cli, run_as, public_cli_socket, admin_auth_socket);
    if(cli_result != 0) {
        _fat("cannot initialize CLI broker (code=%d): %s", cli_result, string_error().c_str());
        socle::privsep::stop_local_helper();
        sx::privsep::files::stop_local_helper();
        return -1;
    }

    // The broker must remain available for a credential that Core creates or
    // rotates after startup. Until a key is published every request still
    // fails authentication in HttpSessions.
    if(CfgFactory::get()->http_api_enabled()) {
        const std::string api_address = sx::webserver::HttpSessions::loopback_only
            ? "127.0.0.1"
            : (sx::webserver::HttpSessions::bind_address.empty()
                ? "0.0.0.0" : sx::webserver::HttpSessions::bind_address);
        sx::comm::api::Profile profile{
            api_address,
            static_cast<std::uint16_t>(sx::webserver::HttpSessions::api_port
                                       + CfgFactory::get()->tenant_index),
            sx::webserver::HttpSessions::allowed_ips,
            sx::webserver::HttpSessions::bind_interface
        };
        const int api_result = comm_api
            ? sx::comm::api::prepare_external_ingress(*comm_api)
            : sx::comm::api::start_internal_broker(std::move(profile));
        if(api_result != 0) {
            _fat("cannot initialize API broker: %s", string_error().c_str());
            sx::comm::cli::stop_broker();
            socle::privsep::stop_local_helper();
            sx::privsep::files::stop_local_helper();
            return -1;
        }
    }

    const auto& remote = CfgFactory::get()->capture_remote;
    if(remote.enabled && !remote.tun_dst.empty()) {
        CidrAddress destination(remote.tun_dst);
        sx::comm::gre::Profile profile{
            destination.cidr()->proto, destination.ip(), remote.tun_ttl,
            remote.bind_interface
        };
        const int broker_result = comm_gre
            ? sx::comm::gre::connect_external_broker(*comm_gre)
            : sx::comm::gre::start_local_broker(std::move(profile));
        if(broker_result != 0) {
            _fat("cannot initialize GRE broker: %s", string_error().c_str());
            sx::comm::api::stop_broker();
            sx::comm::cli::stop_broker();
            socle::privsep::stop_local_helper();
            sx::privsep::files::stop_local_helper();
            return -1;
        }
        // The initial config load predates helper startup; replace the
        // singleton's direct transport now. Per-session loggers are newer.
        CfgFactory::gre_export_apply(&traflog::PcapLog::single_instance());
    }

    if(!daemon.write_pidfile()) {
        sx::comm::gre::stop_local_broker();
        sx::comm::api::stop_broker();
        sx::comm::cli::stop_broker();
        socle::privsep::stop_local_helper();
        sx::privsep::files::stop_local_helper();
        return -1;
    }

    if(run_as && drop_process_identity(*run_as) != 0) {
        const int saved_errno = errno;
        _fat("cannot drop Smithproxy core identity: %s", string_error(saved_errno).c_str());
        daemon.unlink_pidfile();
        sx::comm::gre::stop_local_broker();
        sx::comm::api::stop_broker();
        sx::comm::cli::stop_broker();
        socle::privsep::stop_local_helper();
        sx::privsep::files::stop_local_helper();
        errno = saved_errno;
        return -1;
    }

    if(run_as) {
        _not("privilege separation: core identity changed to %s (uid=%u gid=%u)",
             run_as->c_str(), static_cast<unsigned>(geteuid()), static_cast<unsigned>(getegid()));
    }
    return 0;
}

}

void prepare_queue_logger(loglevel const& lev) {

    // set final logger now
    Log::set(std::make_shared<QueueLogger>());

    // create logging thread
    std::thread* log_thread  = create_log_writer();
    if(log_thread != nullptr) {
        pthread_setname_np(log_thread->native_handle(),string_format("sxy_lwr_%d",
                                                                     CfgFactory::get()->tenant_index).c_str());
    }

    Log::get()->level(lev);
    CfgFactory::get()->log_version();
}


bool prepare_html_renderer() {

    auto const& log = DaemonFactory::instance()->get_log();

    auto& directory = CfgFactory::get()->dir_msg_templates;
    const auto native = CfgFactory::get()->native_resources(
        "templates/replacement/en", directory,
        {"test.txt", "html_page.txt", "html_img_warning.txt",
         "tls_replacement.txt", "tls_override_form.txt",
         "tls_reason.txt", "tls_certificate_field.txt",
         "tls_certificate_details.txt", "tls_replacement_error.txt",
         "tls_redirect.txt", "tls_redirect_top.txt",
         "tls_replacement_common.txt",
         "tls_replacement_light.txt", "tls_replacement_dark.txt",
         "tls_replacement_branded.txt"});
    if(!html()->load_files(directory, native)) {
        _err("Cannot load messages from '%s', replacements will not work correctly !!!", CfgFactory::get()->dir_msg_templates.c_str());
        return false;
    } else {
        std::string test = "test";
        _dia("Message testing string: %s", html()->render_noargs(test).c_str());
    }
    return true;
}

void prepare_native_pki() {
    auto& factory = SSLFactory::factory();
    auto legacy_dir = CfgFactory::get()->configured_certs_path;
    if(!legacy_dir.empty() && legacy_dir.back() != '/') legacy_dir += '/';

    // load_settings() has already projected directory-backed resources into
    // the private runtime tree. Default identities can stay in memory.
    const auto native_pki = CfgFactory::get()->resources("pki/ca/default/");
    auto resolve = [&](std::optional<std::string>& target,
                       const char* archive_name, const char* legacy_name,
                       bool optional = false) {
        const auto logical = std::string("pki/ca/default/") + archive_name;
        if(optional && CfgFactory::get()->using_native_archive() &&
           std::find(native_pki.begin(), native_pki.end(), logical) == native_pki.end()) {
            target.reset();
            return;
        }
        auto resource = CfgFactory::get()->resolve_resource(
            logical, legacy_dir + legacy_name);
        if (resource.is_native()) target = resource.content();
        else target.reset();
    };

    resolve(factory.config.native_ca_cert, SSLFactory::config_t::CA_CERTF,
            SSLFactory::config_t::CA_CERTF);
    resolve(factory.config.native_ca_key, SSLFactory::config_t::CA_KEYF,
            SSLFactory::config_t::CA_KEYF);
    resolve(factory.config.native_sr_cert, SSLFactory::config_t::SR_CERTF,
            SSLFactory::config_t::SR_CERTF);
    resolve(factory.config.native_sr_key, SSLFactory::config_t::SR_KEYF,
            SSLFactory::config_t::SR_KEYF);
    resolve(factory.config.native_sr_cert_ec256, SSLFactory::config_t::SR_CERTF_EC256,
            SSLFactory::config_t::SR_CERTF_EC256, true);
    resolve(factory.config.native_sr_key_ec256, SSLFactory::config_t::SR_KEYF_EC256,
            SSLFactory::config_t::SR_KEYF_EC256, true);
    resolve(factory.config.native_sr_cert_ec384, SSLFactory::config_t::SR_CERTF_EC384,
            SSLFactory::config_t::SR_CERTF_EC384, true);
    resolve(factory.config.native_sr_key_ec384, SSLFactory::config_t::SR_KEYF_EC384,
            SSLFactory::config_t::SR_KEYF_EC384, true);
    resolve(factory.config.native_cl_cert, SSLFactory::config_t::CL_CERTF,
            SSLFactory::config_t::CL_CERTF);
    resolve(factory.config.native_cl_key, SSLFactory::config_t::CL_KEYF,
            SSLFactory::config_t::CL_KEYF);
    resolve(factory.config.native_po_cert, SSLFactory::config_t::PO_CERTF,
            SSLFactory::config_t::PO_CERTF, true);
    resolve(factory.config.native_po_key, SSLFactory::config_t::PO_KEYF,
            SSLFactory::config_t::PO_KEYF, true);
}

std::vector<sx::cfg::CfgPack::File> legacy_cftar_resources(
    std::string message_directory) {
    using File = sx::cfg::CfgPack::File;
    if(!message_directory.empty() && message_directory.back() != '/') {
        message_directory += '/';
    }
    std::vector<File> files;
    // Only absent files use built-in defaults. Existing files still pass the
    // packer's strict readability, regular-file and no-symlink checks.
    for(const auto& [path, content] : sx::resources::default_templates::all()) {
        // dir_msg_templates already selects the legacy English directory.
        const auto name = path.substr(path.find_last_of('/') + 1);
        files.push_back({path, message_directory + name, false, true});
    }
    files.push_back({"pki/mitm/ssh/hostkeys/ed25519",
                     "/etc/smithproxy/ssh_host_ed25519_key", false, true});
    return files;
}

void prepare_mem_debugs() {
    if(CfgFactory::get()->cfg_openssl_mem_dbg) {


#ifndef BUILD_RELEASE
        auto const& log = DaemonFactory::instance()->get_log();

        _war("openssl memory debug enabled");

        #ifndef USE_OPENSSL11
            CRYPTO_malloc_debug_init();
            CRYPTO_dbg_set_options(V_CRYPTO_MDEBUG_ALL);
        #endif

        #ifndef USE_OPENSSL300
        CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_ON);
        CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_DISABLE);
        #endif
#endif
    }

}

void print_stats() {
    auto const& log = DaemonFactory::instance()->get_log();

    const time_t uptime = time(nullptr) - SmithProxy::instance().ts_sys_started;
    const unsigned long t = MitmProxy::total_mtr_up().total() + MitmProxy::total_mtr_down().total();

    auto stat = string_format("Smithproxy was running: %s, served %lu sessions and transferred %sB of data.\n",
            uptime_string(uptime).c_str(),
            static_cast<unsigned long>(MitmProxy::total_sessions().load()),
            number_suffixed(t).c_str());

    if(SmithProxy::instance().cfg_daemonize) {
        _inf("%s", stat.c_str());
    }
    else {
        std::cerr << stat;
    }

    _dia("Debug SSL statistics: ");
    _dia("SSL_accept: %d", SSLCom::counter_ssl_accept.load());
    _dia("SSL_connect: %d", SSLCom::counter_ssl_connect.load());
}

void do_cleanup() {

    sx::auth::stop_external_authentication();

    // this proven to be better idea than cleanup after exit() call
    CfgFactory::get()->cleanup();

    CRYPTO_cleanup_all_ex_data();
    ERR_free_strings();
#ifndef USE_OPENSSL11
    ERR_remove_state(0);
#endif
    EVP_cleanup();
}

std::optional<sx::cfg::vec_tenants> load_tenant_config() {
    std::string line;
    std::ifstream cfg;

    auto const& log = DaemonFactory::instance()->get_log();

    cfg.open("/etc/smithproxy/smithproxy.tenants.cfg");

    if(not cfg.is_open()) {
        _war("cannot load tenant config");
        return std::nullopt;
    }

    std::vector<sx::cfg::TenantConfig> to_ret;

    while(getline(cfg, line)) {
        sx::cfg::process_tenant_config_line(line, to_ret);
    }

    return to_ret;
}

bool prepare_tenanting(bool is_custom_file) {

    auto const& log = DaemonFactory::instance()->get_log();

    auto revert = [] {
        CfgFactory::get()->tenant_name = "default";
        CfgFactory::get()->tenant_index = 0;
    };

    auto this_daemon = DaemonFactory::instance();

    if(not CfgFactory::get()->tenant_name.empty()) {

        // let's resolve non-defaults

        if(CfgFactory::get()->tenant_name != "default") {
            auto ten_cfg = load_tenant_config();
            if(not ten_cfg) {
                _war("... tenant name not default, but cannot load tenant config - bailing");
                std::cerr << "... tenant name not default, but cannot load tenant config - bailing" << std::endl;
                revert();
                return false;
            }
            else {
                auto index = sx::cfg::find_tenant(ten_cfg.value(), CfgFactory::get()->tenant_name);
                if(not index) {
                    _war("... tenant name not default, but cannot find index tenant config - bailing");
                    std::cerr << "... tenant name not default, but cannot find index tenant config - bailing" << std::endl;
                    revert();
                    return false;
                }
                else {
                    CfgFactory::get()->tenant_index = index.value();
                }
            }
        }
        else {
            _war("... default tenant name, index forced to 0");
            CfgFactory::get()->tenant_index = 0;
        }

        _war("Tenant: '%s', index %d",
             CfgFactory::get()->tenant_name.c_str(),
             CfgFactory::get()->tenant_index);


        // Explicit -c is authoritative, including names containing '%' and
        // archives with no legacy sibling. Otherwise select the tenant before
        // the common archive-first loader runs.
        if(!is_custom_file) {
            const auto tenant_cfg = "/etc/smithproxy/smithproxy." +
                                    CfgFactory::get()->tenant_name + ".cfg";
            const auto present = [](const std::string& path) {
                struct stat state {};
                // Dangling symlinks and inspection errors must not revive the
                // default configuration instead of the selected tenant.
                return ::lstat(path.c_str(), &state) == 0 || errno != ENOENT;
            };
            const bool tenant_source = present(tenant_cfg) ||
                present(sx::cfg::CfgArchive::native_path_for(tenant_cfg));
            const bool previously_migrated = present(tenant_cfg + ".old");
            if(tenant_source || previously_migrated) {
                CfgFactory::get()->config_file = tenant_cfg;
                _war("Tenant config: %s", tenant_cfg.c_str());
            } else {
                _war("Tenant config: using shared default");
            }
        }

        this_daemon->set_tenant("smithproxy", CfgFactory::get()->tenant_name);
    }
    else {
        _war("Starting non-tenant configuration");
        CfgFactory::get()->tenant_index = 0;
        this_daemon->set_tenant("smithproxy", "default");
    }

    SmithProxy::instance().tenant_index(CfgFactory::get()->tenant_index);

    return true;
}

bool raise_limits() {

    bool ret = false;

    rlimit r{};
    std::stringstream ss;

    getrlimit(RLIMIT_NOFILE, &r);

    // ss << " files: cur:" << r.rlim_cur << " max: " << r.rlim_max;
    //_cons(ss); ss.clear();


    rlimit fno {
            .rlim_cur = r.rlim_max,
            .rlim_max = r.rlim_max
    };

    if (0 == setrlimit(RLIMIT_NOFILE, &fno)) {
        ret = true;
    }
    return ret;
}


void print_help() {

    std::cerr << std::endl;
    std::cerr << "Smithproxy " << sx::status_build::smithproxy_version << " - copyleft astib@mag0.net" << std::endl;
    std::cerr << std::endl;
    std::cerr << "  Tenant settings (optional):" << std::endl;
    std::cerr << std::endl;
    std::cerr << "    --tenant-name :  name of the tenant" << std::endl;
    std::cerr << std::endl;
    std::cerr << "  Startup debugs (optional):" << std::endl;
    std::cerr << std::endl;
    std::cerr << "    --daemonize :  start and fork to background" << std::endl;
    std::cerr << "    --debug     :  debug level startup logs" << std::endl;
    std::cerr << "    --diagnose  :  diag level startup logs" << std::endl;
    std::cerr << std::endl;
    std::cerr << "  Utility options (optional):" << std::endl;
    std::cerr << std::endl;
    std::cerr << "    --version, -v                :  print version and exit with 0" << std::endl;
    std::cerr << "    --config-file, -c <filename> :  specify/override configuration file" << std::endl;
    std::cerr << "    --config-check-only, -o      :  perform configuration file check" << std::endl;
    std::cerr << "    --no-pidfile                 :  disable PID file management (for service managers)" << std::endl;
    std::cerr << "    --no-gui                     :  disable GUI credentials and administrator entry points" << std::endl;
    std::cerr << "    --no-api                     :  disable the complete HTTP API listener" << std::endl;
    std::cerr << "    --admin-recovery            :  interactively recover local administrator access (root only)" << std::endl;
    std::cerr << "    --run-as <user>              :  drop core identity after starting privileged helper" << std::endl;
    std::cerr << std::endl;
    std::cerr << "  Advanced deployment overrides:" << std::endl;
    std::cerr << std::endl;
    std::cerr << "    You normally do not need these options." << std::endl;
    std::cerr << "    They are intended only for highly customized installations." << std::endl;
    std::cerr << std::endl;
    std::cerr << "    --admin-auth-socket <path>   :  override the administrator authentication socket path" << std::endl;
    std::cerr << "    --cli-socket <path>          :  override the public CLI Unix socket path" << std::endl;
    std::cerr << "    --comm-gre <path>            :  use an external GRE comm broker" << std::endl;
    std::cerr << "    --comm-cli <path>            :  use an external CLI comm broker" << std::endl;
    std::cerr << "    --comm-api <path>            :  use an external API comm broker" << std::endl;
    std::cerr << "    --comm-webhook <path>        :  route webhook connections through a Unix socket" << std::endl;
    std::cerr << "    --comm-auth <path>           :  set external authentication broker socket" << std::endl;
    std::cerr << "    --comm-sift <path>           :  route Sift connections through a Unix socket" << std::endl;
    std::cerr << std::endl;
    std::cerr << "  Notes:" << std::endl;
    std::cerr << std::endl;
    std::cerr << "    Without arguments, smithproxy starts with defaults in the foreground." << std::endl;
    std::cerr << "    Tenants are completely optional and are not needed at all." << std::endl;
    std::cerr << std::endl;
    std::cerr << std::endl;
}

int main(int argc, char *argv[]) {
    sx::helper_debug::install_logging();

    sx::proxy::TlsObserver::register_callbacks();
    sx::proxy::QuicObserver::register_callbacks();

    memPool::pool();

    {
        auto log = logan::get();
        log->inf("service", "");
    }

    CfgFactory::init();

    // Complete archive backup/restore is intentionally not authorized by keys
    // stored inside that archive. Import the separate process credential before
    // any helper is forked, then remove it from the inherited environment.
    const bool archive_api_requested =
        std::getenv("SMITHPROXY_ARCHIVE_API_KEY") != nullptr;
    const bool archive_api_enabled =
        sx::webserver::HttpSessions::load_archive_key_from_environment();

#ifdef MEMPOOL_ALL
    if( CRYPTO_set_mem_functions(mempool_alloc, mempool_realloc, mempool_free) == 0) {
        std::cerr << "WARNING: openssl allocators not registered, defaulting" << std::endl;
    }
#endif

    if(! raise_limits()) {
        std::cerr << "cannot max file descriptors"  << std::endl;
        return EXIT_FAILURE;
    }


    constexpr int option_run_as = 1000;
    constexpr int option_comm_gre = 1001;
    constexpr int option_comm_cli = 1002;
    constexpr int option_comm_api = 1003;
    constexpr int option_comm_webhook = 1004;
    constexpr int option_comm_sift = 1005;
    constexpr int option_no_pidfile = 1006;
    constexpr int option_comm_auth = 1007;
    constexpr int option_no_gui = 1008;
    constexpr int option_no_api = 1009;
    constexpr int option_cli_socket = 1012;
    constexpr int option_admin_auth_socket = 1013;
    constexpr int option_admin_recovery = 1014;
    static struct option long_options[] =
            {
                    /* These options set a flag. */
                    {"debug",   no_argument,        (int*) &CfgFactory::get()->args_debug_flag.level_ref(), iDEB},
                    {"diagnose",   no_argument,     (int*) &CfgFactory::get()->args_debug_flag.level_ref(), iDIA},
                    {"dump",   no_argument,         (int*) &CfgFactory::get()->args_debug_flag.level_ref(), iDUM},
                    {"extreme",   no_argument,      (int*) &CfgFactory::get()->args_debug_flag.level_ref(), iEXT},

                    {"config-file", required_argument, nullptr, 'c'},
                    {"config-check-only", no_argument, nullptr, 'o'},
                    {"daemonize", no_argument, nullptr, 'D'},
                    {"no-pidfile", no_argument, nullptr, option_no_pidfile},
                    {"version", no_argument, nullptr, 'v'},
                    {"run-as", required_argument, nullptr, option_run_as},
                    {"comm-gre", required_argument, nullptr, option_comm_gre},
                    {"comm-cli", required_argument, nullptr, option_comm_cli},
                    {"comm-api", required_argument, nullptr, option_comm_api},
                    {"comm-webhook", required_argument, nullptr, option_comm_webhook},
                    {"comm-sift", required_argument, nullptr, option_comm_sift},
                    {"comm-auth", required_argument, nullptr, option_comm_auth},
                    {"no-gui", no_argument, nullptr, option_no_gui},
                    {"no-api", no_argument, nullptr, option_no_api},
                    {"admin-auth-socket", required_argument, nullptr, option_admin_auth_socket},
                    {"cli-socket", required_argument, nullptr, option_cli_socket},
                    {"admin-recovery", no_argument, nullptr, option_admin_recovery},

                    // multi-tenancy support: listening ports will be shifted by number 'i', while 't' controls logging, pidfile, etc.
                    // both, or none of them have to be set
                    {"tenant-index", required_argument, nullptr, 'i'},
                    {"tenant-name", required_argument, nullptr, 't'},
                    {"help", no_argument,nullptr, 'h'},
                    {nullptr, 0, nullptr, 0}
            };


    auto& pool = sx::tp::ThreadPool::instance::get();

    auto this_daemon = DaemonFactory::instance();
    auto const& log = this_daemon->get_log();

    CfgFactory::get()->config_file = "/etc/smithproxy/smithproxy.cfg";
    bool is_custom_config_file = false;
    bool is_dup2cout = false;
    std::optional<std::string> command_line_run_as;
    std::optional<std::string> command_line_comm_gre;
    std::optional<std::string> command_line_comm_cli;
    std::optional<std::string> command_line_comm_api;
    std::optional<std::string> command_line_comm_webhook;
    std::optional<std::string> command_line_comm_sift;
    std::optional<std::string> command_line_admin_auth_socket;
    std::optional<std::string> command_line_cli_socket;
    bool admin_recovery_requested = false;
    std::size_t parsed_option_count = 0;
    std::size_t admin_recovery_option_count = 0;

    while(true) {
    /* getopt_long stores the option index here. */
        int option_index = 0;
    
        int c = getopt_long (argc, argv, "hvoc:t:D",
                        long_options, &option_index);
        if (c < 0) break;
        ++parsed_option_count;


        switch(c) {
            case 0:
                break;
                
            case 'c':
                ++admin_recovery_option_count;
                CfgFactory::get()->config_file = std::string(optarg);
                is_custom_config_file = true;
                break;      
                
            case 'o':
                CfgFactory::get()->config_file_check_only = true;
                is_dup2cout = true;
                break;
                
            case 'D':
                SmithProxy::instance().cfg_daemonize = true;
                break;

            case 't':
                CfgFactory::get()->tenant_name = std::string(optarg);
                break;

            case 'h':
                print_help();
                return EXIT_SUCCESS;
                
            case 'v':
                std::cout << sx::status_build::smithproxy_version << " (socle " << sx::status_build::socle_commit << ")" << std::endl;
                return EXIT_SUCCESS;

            case option_run_as:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--run-as requires a non-empty user name" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_run_as = optarg;
                break;

            case option_no_pidfile:
                this_daemon->pid_file_enabled = false;
                break;

            case option_no_gui:
                CfgFactory::get()->gui_enabled = false;
                break;

            case option_no_api:
                CfgFactory::get()->api_enabled = false;
                break;

            case option_cli_socket:
                if(optarg == nullptr || !valid_unix_socket_path(optarg)) {
                    std::cerr << "--cli-socket requires a bounded absolute Unix socket path"
                              << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_cli_socket = optarg;
                break;

            case option_admin_auth_socket:
                if(optarg == nullptr || !valid_unix_socket_path(optarg)) {
                    std::cerr << "--admin-auth-socket requires a bounded absolute Unix socket path"
                              << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_admin_auth_socket = optarg;
                break;

            case option_comm_gre:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--comm-gre requires a non-empty Unix socket path" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_comm_gre = optarg;
                break;

            case option_comm_cli:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--comm-cli requires a non-empty Unix socket path" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_comm_cli = optarg;
                break;

            case option_comm_api:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--comm-api requires a non-empty Unix socket path" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_comm_api = optarg;
                break;

            case option_comm_webhook:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--comm-webhook requires a non-empty Unix socket path" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_comm_webhook = optarg;
                break;

            case option_comm_auth:
                try {
                    sx::auth::configure_proxy_auth(optarg ? optarg : "");
                } catch(const std::exception& error) {
                    std::cerr << "--comm-auth: " << error.what() << std::endl;
                    return EXIT_FAILURE;
                }
                break;

            case option_comm_sift:
                if(optarg == nullptr || *optarg == '\0') {
                    std::cerr << "--comm-sift requires a non-empty Unix socket path" << std::endl;
                    return EXIT_FAILURE;
                }
                command_line_comm_sift = optarg;
                break;

            case option_admin_recovery:
                ++admin_recovery_option_count;
                admin_recovery_requested = true;
                break;
                
                
            default:
                std::cerr << "unknown option: '" << (char)c << "'"<< std::endl;
                return EXIT_FAILURE;
        }
    }

    if(admin_recovery_requested) {
        const bool trailing_arguments = optind != argc;
        const bool only_recovery_options =
            parsed_option_count == admin_recovery_option_count;
        if(!only_recovery_options || trailing_arguments) {
            std::cerr << "--admin-recovery may be combined only with --config-file"
                      << std::endl;
            return EXIT_FAILURE;
        }
        const auto selected_path = CfgFactory::get()->config_file;
        const bool native_path =
            std::filesystem::path(selected_path).extension() == ".cftar";
        std::string archive_path = selected_path;
        if(!native_path) {
            archive_path = sx::cfg::CfgArchive::native_path_for(selected_path);
        }
        return sx::admin::run_admin_recovery_command(archive_path);
    }

    // set synchronous logger for the beginning
    Log::init();
    Log::set(Log::default_logger());
    Log::get()->level(WAR);

    if(is_dup2cout) {
        Log::get()->dup2_cout(true);
    }

    // be ready for tenants, or for standalone execution
    if (not prepare_tenanting(is_custom_config_file)) {
        return EXIT_FAILURE;
    }

    // Useful for unprivileged runs and process-level integration tests.  Tenant
    // setup assigns its default pid file, so the explicit override belongs here.
    if (const char* pid_file = std::getenv("SMITHPROXY_PID_FILE"); pid_file && *pid_file) {
        this_daemon->pid_file = pid_file;
    }


    // be more verbose if check only requested
    if(CfgFactory::get()->config_file_check_only) {
        Log::get()->level(DIA);
    }

    // Keep the selected legacy name before activation changes config_file to
    // the native path. Custom -c inputs may be extensionless or use another suffix.
    const auto startup_config_path = CfgFactory::get()->config_file;
    const auto startup_legacy_path =
        std::filesystem::path(startup_config_path).extension() == ".cftar"
            ? std::string{} : startup_config_path;

    bool CONFIG_LOADED = false;
    bool migrate_legacy = false;
    try {
        const auto selected_config = CfgFactory::get()->config_file;
        constexpr std::string_view cftar_suffix = ".cftar";
        const bool selected_archive =
            selected_config.size() >= cftar_suffix.size() &&
            selected_config.compare(
                selected_config.size() - cftar_suffix.size(),
                cftar_suffix.size(), cftar_suffix) == 0;
        sx::cfg::CfgArchive::Paths archive_paths {
            selected_archive
                ? selected_config
                : sx::cfg::CfgArchive::native_path_for(selected_config),
            selected_config,
            std::nullopt,
        };

        // A command-line CfgTar remains native and receives full validation.
        // Every legacy path, including a custom or tenant path, owns a native
        // sibling and therefore follows the same one-time migration entrance.
        if(selected_archive) {
            archive_paths.explicit_archive = selected_config;
        }
        auto source = sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), std::move(archive_paths));
        migrate_legacy = !source.is_cftar();
        CONFIG_LOADED = SmithProxy::instance().load_config(std::move(source));
    }
    catch(const std::exception& error) {
        _fat("Unable to select configuration source: %s", error.what());
    }

    if(CONFIG_LOADED) {
        bool upgraded_status = false;

        try {
            // Check-only runs the same schema steps in memory, without writes.
            upgraded_status = CfgFactory::get()->upgrade_and_save();
            if(upgraded_status) {
                _not("config file has been upgraded");
                log.event(NOT, "Configuration updated and saved");
            }
        }

        catch(const std::exception& error) {
            _fat("Configuration upgrade failed: %s", error.what());
            return EXIT_FAILURE;
        }

        bool migrated_to_cftar = false;
        if(migrate_legacy && !CfgFactory::get()->config_file_check_only) {
            try {
                auto migration_startup = sx::cfg::CfgArchive::startup_path_for(
                    CfgFactory::get()->config_file);
                const auto conventional_tenant_config = "/etc/smithproxy/smithproxy." +
                    CfgFactory::get()->tenant_name + ".cfg";
                if(CfgFactory::get()->config_file == conventional_tenant_config) {
                    struct stat state {};
                    const bool missing_tenant_startup =
                        ::lstat(migration_startup.c_str(), &state) != 0 && errno == ENOENT;
                    // Legacy sx_network used the shared startup script for
                    // tenants. Carry it into their archive instead of an empty entry.
                    if(missing_tenant_startup) {
                        migration_startup = "/etc/smithproxy/smithproxy.startup.cfg";
                    }
                }
                sx::cfg::CfgPack::Migration migration {
                    {
                        CfgFactory::get()->config_file,
                        migration_startup,
                        legacy_cftar_resources(CfgFactory::get()->dir_msg_templates),
                        {},
                        true,
                    },
                    sx::cfg::CfgArchive::native_path_for(
                        CfgFactory::get()->config_file),
                };
                migration.input.resource_defaults = sx::resources::default_templates::all();

                // Default identities are explicit files. Custom TLS identity
                // collections move into purpose-oriented server/client and
                // SNI/IP namespaces instead of preserving legacy cc-* names.
                auto certificate_directory = CfgFactory::get()->configured_certs_path;
                if(!certificate_directory.empty() && certificate_directory.back() != '/') {
                    certificate_directory += '/';
                }
                using Pki = SSLFactory::config_t;

                for(const auto* name : {Pki::CA_CERTF, Pki::CA_KEYF, Pki::SR_CERTF, Pki::SR_KEYF,
                                        Pki::SR_CERTF_EC256, Pki::SR_KEYF_EC256,
                                        Pki::SR_CERTF_EC384, Pki::SR_KEYF_EC384,
                                        Pki::CL_CERTF, Pki::CL_KEYF, Pki::PO_CERTF, Pki::PO_KEYF,
                                        "portal-gen.info", "sslca.json"}) {
                    const std::string_view file(name);
                    const bool ec256 = file == Pki::SR_CERTF_EC256 || file == Pki::SR_KEYF_EC256;
                    const bool ec384 = file == Pki::SR_CERTF_EC384 || file == Pki::SR_KEYF_EC384;
                    const bool optional = ec256 || ec384 || file.rfind("portal-", 0) == 0 || file == "sslca.json";

                    migration.input.files.push_back({
                        std::string("pki/ca/default/") + name,
                        certificate_directory + name,
                        false, optional});
                }
                for(const auto& directory : std::initializer_list<sx::cfg::CfgPack::Directory>{
                        {"pki/mitm/tls/server/sni", certificate_directory + "sni", true},
                        {"pki/mitm/tls/server/ip", certificate_directory + "ip", true},
                        {"pki/mitm/tls/client/sni", certificate_directory + "cc-sni", true},
                        {"pki/mitm/tls/client/ip", certificate_directory + "cc-ip", true}}) {
                    migration.input.directories.push_back(directory);
                }

                // Product-managed trust material is portable configuration.
                // System trust stores remain external operating-system state.
                const auto& trust_file = CfgFactory::get()->configured_ca_bundle_file;
                if(trust_file.rfind("/etc/smithproxy/", 0) == 0) {
                    migration.input.files.push_back({
                        "pki/trust/ca-bundle.pem", trust_file, false, false});
                }
                const auto& trust_path = CfgFactory::get()->configured_ca_bundle_path;
                if(trust_path.rfind("/etc/smithproxy/", 0) == 0) {
                    migration.input.directories.push_back({
                        "pki/trust/directory", trust_path, false});
                }

                const bool created = sx::cfg::CfgPack::migrate(sx::cfg::smithproxy_schema(), migration);
                _not("native configuration archive %s",
                     created ? "created" : "accepted after concurrent creation");

                sx::cfg::CfgArchive::Paths archive_paths {
                    migration.archive_path,
                    CfgFactory::get()->config_file,
                    std::nullopt,
                };
                CONFIG_LOADED = SmithProxy::instance().load_config(
                    sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), std::move(archive_paths)), true);
                migrated_to_cftar = CONFIG_LOADED;
                if(!CONFIG_LOADED) {
                    _cri("new native configuration archive FAILED to load");
                }
            }
            catch(const std::exception& error) {
                // Migration never replaces the working legacy files. Keep the
                // process usable and retry the absent archive on the next boot.
                _err("cannot create native configuration archive: %s", error.what());
                log.event(ERR, "Native configuration migration failed: %s", error.what());
            }
        }

        if(upgraded_status && !migrated_to_cftar) {
            CONFIG_LOADED = SmithProxy::instance().reload_config();
            if(CONFIG_LOADED) {
                _not("upgraded config file has been reloaded");
            }
            else {
                _cri("upgraded config file FAILED to load");
            }
        }
    }

    if(archive_api_enabled) {
        log.event(INF, "Privileged configuration archive API access enabled");
    }
    else if(archive_api_requested) {
        log.event(ERR,
            "Privileged configuration archive API key rejected: expected 32-256 bytes");
    }
    // Prove that required native runtime resources load before retiring any
    // legacy input. Check-only mode performs the same validation without writes.
    if(CONFIG_LOADED && CfgFactory::get()->using_native_archive()) {
        try {
            prepare_native_pki();
            CONFIG_LOADED = prepare_html_renderer() &&
                            SSLFactory::factory().load_from_files() &&
                            SSLFactory::factory().load_trust_store();
        }
        catch(const std::exception& error) {
            CONFIG_LOADED = false;
            _err("native configuration resources failed to load: %s", error.what());
        }
    }

    // Startup only: once native configuration has loaded successfully, remove
    // its legacy sibling from source selection. Reload/check never retire it.
    // In particular, loss of CFtar on a later boot must not revive stale policy.
    if(CONFIG_LOADED && !CfgFactory::get()->config_file_check_only &&
       CfgFactory::get()->using_native_archive()) {
        try {
            const auto backup = sx::cfg::CfgPack::retire_legacy_config(
                CfgFactory::get()->config_file, startup_legacy_path);

            if(!backup.empty()) {
                log.event(INF, "Legacy configuration renamed to %s", backup.c_str());
            }
        }
        catch(const std::exception& error) {
            _err("legacy configuration retirement failed: %s", error.what());
            log.event(ERR, "Legacy configuration retirement failed: %s", error.what());
        }
    }

    // Once the default native archive is authoritative, preserve the original
    // /etc layout exactly once and remove its individual files. A failed or
    // interrupted cleanup is retried on the next start against the immutable
    // memento; explicit tenant and custom configuration paths are untouched.
    if(CONFIG_LOADED && !CfgFactory::get()->config_file_check_only &&
       CfgFactory::get()->using_native_archive() &&
       CfgFactory::get()->config_file == "/etc/smithproxy/smithproxy.cftar") {
        try {
            const auto retired = sx::cfg::CfgPack::retire_smithproxy_legacy_tree(sx::cfg::smithproxy_schema(), "/etc/smithproxy", "smithproxy.cftar",
                "smithproxy.pre-cftar.tar");
            if(retired.backup_created || retired.files_removed != 0) {
                _not("legacy configuration retired: backup=%s files=%zu",
                     retired.backup_created ? "created" : "existing",
                     retired.files_removed);
            }
        }
        catch(const std::exception& error) {
            _err("legacy configuration retirement deferred: %s", error.what());
            log.event(ERR, "Legacy configuration retirement deferred: %s",
                      error.what());
        }
    }

    // exit if that's only about config check - we should not proceed
    if(CfgFactory::get()->config_file_check_only) {

        if (! CONFIG_LOADED) {
            std::cerr <<  "Failed to load config file!" << std::endl;
        } else {
            std::cerr <<  "Config file check OK" << std::endl;
        }

        CfgFactory::get()->cleanup();

        if(! CONFIG_LOADED) {
            return EXIT_FAILURE;
        }

        return EXIT_SUCCESS;
    }




    // if logging set in cmd line, use it 
    if(CfgFactory::get()->args_debug_flag > NON) {
        Log::get()->level(CfgFactory::get()->args_debug_flag);
    }
    
    // set level to what's in the config
    if (! CONFIG_LOADED ) {
        _fat("Config check: error loading config file.");
        std::cerr << "Config check: error loading config file."  << std::endl;

        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }
    
    if(!CfgFactory::get()->apply_tenant_config()) {
        _fat("Failed to apply tenant specific configuration!");
        std::cerr << "Failed to apply tenant specific configuration!"  << std::endl;

        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }

    try {
        auto startup_snapshot = CfgFactory::get()->snapshot();
        if(!startup_snapshot) {
            throw std::runtime_error("cannot serialize the initial running configuration");
        }
        CfgFactory::board()->init_revision(std::move(*startup_snapshot), "startup");
    }
    catch(std::exception const& error) {
        _fat("Failed to initialize configuration history: %s", error.what());
        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }

    try {
        const bool admin_created = CfgFactory::ensure_admin_config();
        if(admin_created) {
            _not("created initial admin configuration");
            log.event(
                NOT,
                "Initial admin account created; set its password at first login");
        }
    }
    catch(const std::exception& error) {
        _fat("Failed to prepare admin configuration: %s", error.what());
        std::cerr << "Failed to prepare admin configuration: "
                  << error.what() << std::endl;
        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }

    if(CfgFactory::get()->cfg_mtrace_enable) {
#ifdef MEM_DEBUG
        putenv("MALLOC_TRACE=/var/log/smithproxy/mtrace.log");
        mtrace();
#endif
    }

    
    // if there is loglevel specified in config file and is bigger than we currently have set, use it
    if(CfgFactory::get()->internal_init_level > Log::get()->level()) {
        Log::get()->level(CfgFactory::get()->internal_init_level);
    }
    
    if(this_daemon->exists_pidfile()) {
        _fat("There is PID file already in the system.");
        _fat("Please make sure smithproxy is not running, remove %s and try again.", this_daemon->pid_file.c_str());

        std::cerr << "There is PID file already in the system." << std::endl;
        std::cerr << "Please make sure smithproxy is not running, remove " << this_daemon->pid_file << " and try again."  << std::endl;

        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }
    
    // detect kernel version, and adapt UDP socket family
    if(!version_check(get_kernel_version(),"4.3")) {    
        _war("Kernel can't use IPv6 for UDP transparency. Kernel upgrade is highly recommended.");
        _war("IPv6/UDP smithproxy forwarding will not work.");
        _war("Set SMITH_IPV6_UDP_BYPASS=1 variable in smithproxy.startup.cfg");

        std::cerr << "your kernel is outdated. More info in log."  << std::endl;
        UDPCom::default_sock_family = AF_INET;
    }
    
    if(SmithProxy::instance().cfg_daemonize) {
        if (Log::get()->targets().empty()) {
            _fat("Cannot daemonize without logging to file.");
            std::cerr << "Cannot daemonize without logging to file."  << std::endl;

            CfgFactory::get()->cleanup();
            return EXIT_FAILURE;
        }

        Log::get()->dup2_cout(false);
        _inf("Entering daemon mode.");

        int dem = this_daemon->daemonize();
        if(dem == 0) {
            // master - to exit
            CfgFactory::get()->cleanup();
            return EXIT_SUCCESS;
        }
        else if(dem < 0) {
            // slave, but failed
            CfgFactory::get()->cleanup();
            return EXIT_FAILURE;
        }

    }

    sx::comm::gre::set_internal_failure_handler([] {
        gre_broker_failed.store(true, std::memory_order_relaxed);
        Log::get()->events().insert(
            CRI, "internal GRE broker terminated unexpectedly; shutting down Smithproxy");
        SmithProxy::instance().terminate_flag = true;
    });
    sx::comm::cli::set_internal_failure_handler([] {
        cli_broker_failed.store(true, std::memory_order_relaxed);
        Log::get()->events().insert(
            CRI, "internal CLI broker terminated unexpectedly; shutting down Smithproxy");
        SmithProxy::instance().terminate_flag = true;
    });
    sx::comm::cli::set_ssh_ban_event_handler(
        [](const sx::comm::stream::SshBanEvent& event) {
            Log::get()->events().insert(
                WAR,
                "administrative SSH source %s banned for 180 seconds: %s",
                event.address.c_str(), event.reason.c_str());
        });
    sx::comm::api::set_internal_failure_handler([] {
        api_broker_failed.store(true, std::memory_order_relaxed);
        Log::get()->events().insert(
            CRI, "internal API broker terminated unexpectedly; shutting down Smithproxy");
        SmithProxy::instance().terminate_flag = true;
    });

    const auto run_as = resolve_run_as(command_line_run_as);
    const auto admin_auth_socket = std::filesystem::path(
        command_line_admin_auth_socket.value_or(
            sx::auth::admin_auth_socket_path(
                CfgFactory::get()->tenant_index).string()));
    if(command_line_comm_webhook
       && CfgFactory::get()->settings_webhook.sift
       && !command_line_comm_sift) {
        _fat("Sift is enabled with external webhook communication, but --comm-sift is missing");
        std::cerr << "Sift requires --comm-sift when --comm-webhook is used"
                  << std::endl;
        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }
    if(prepare_privilege_separation(*this_daemon, CfgFactory::get()->config_file, run_as,
                                    command_line_comm_gre, command_line_comm_cli,
                                    command_line_comm_api, command_line_comm_webhook,
                                    command_line_comm_sift, command_line_cli_socket,
                                    admin_auth_socket) != 0) {
        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }

    // Observe external CFtar replacement only after the privileged reader is
    // available. Detection marks restart pending; it never mutates runtime.
    CfgFactory::get()->start_archive_monitor();

    // openssl mem debugs
    prepare_mem_debugs();

    // prepare templating system
    prepare_html_renderer();

    // Publish the process identity before API, DNS or listener threads can
    // expose it. Session IDs read this prefix throughout their lifetime; a late
    // write would give connection-start and connection-stop different IDs.
    uint32_t boot_random = 0;
    if(RAND_bytes(reinterpret_cast<unsigned char*>(&boot_random), sizeof(boot_random)) != 1) {
        _fat("cannot initialize process identity");
        CfgFactory::get()->cleanup();
        return EXIT_FAILURE;
    }
    SmithProxy::boot_random = boot_random;
    StaticContent::boot_random = boot_random;
    SmithProxy::instance().hostname = [] {
        std::array<char, 64> hostname{};
        gethostname(hostname.data(), hostname.size() - 1);
        return std::string(hostname.data());
    }();

    sx::auth::manage_external_authentication(
        CfgFactory::get()->gui_enabled && CfgFactory::get()->api_enabled,
        admin_auth_socket);

    // create utility threads
    SmithProxy::instance().create_log_writer_thread();

    Log::get()->events().insert(INF, "Smithproxy %s starting", sx::status_build::smithproxy_version);

    auto& network_context = sx::net::NetworkCtx::instance();
    network_context.set_event_sink([](bool warning, const std::string& message) {
        constexpr std::string_view retry = "synchronization failed; retrying: ";

        if (warning && std::string_view(message).substr(0, retry.size()) == retry) {
            sx::event_log::write(WAR, "NetworkCtx: synchronization failed; retrying",
                                 std::string_view(message).substr(retry.size()));
        } else {
            sx::event_log::write(warning ? WAR : INF, "NetworkCtx: " + message);
        }
    });
    if(network_context.start()) {
        const auto interfaces = network_context.snapshot();
        Log::get()->events().insert(
            INF, "interface monitor ready: %zu interfaces, %zu addresses",
            interfaces->interfaces.size(), interfaces->addresses.size());
    } else {
        Log::get()->events().insert(
            WAR, "interface monitor initial synchronization failed: %s; retrying",
            network_context.last_error().c_str());
    }

    SmithProxy::instance().create_dns_thread();

    auto start_api = [&]() {
        if(CfgFactory::get()->http_api_enabled()) {
            // The listener may safely precede its runtime credential. Until
            // Core publishes one, every authenticated endpoint rejects the
            // request; a later credential file therefore needs no restart.
            SmithProxy::instance().create_api_thread();
        }
    };

    // launch listeners

    prepare_native_pki();
    if(SmithProxy::instance().create_listeners()) {

        // init to get certificates and info
        SSLFactory::factory().init();
        start_api();

        _dia("Smithproxy %s (socle %s) starting...", sx::status_build::smithproxy_version, sx::status_build::socle_commit);
        SmithProxy::instance().run();
        print_stats();
    } else {
        _cri("cannot create listeners, exiting...");
        // something went wrong, terminate - but join all threads before doing so to prevent ABORT
        SmithProxy::instance().terminate_flag = true;
        SmithProxy::instance().join_all();
    }

    do_cleanup();
    this_daemon->unlink_pidfile();
    // The socket helper is forked after the file helper and therefore inherits
    // a copy of the file-helper control descriptor.  Stop it first so the file
    // helper can observe EOF, perform PID cleanup and exit.
    if(sx::comm::gre::stop_local_broker() != 0) {
        _err("cannot stop local GRE broker: %s", string_error().c_str());
    }
    if(sx::comm::api::stop_broker() != 0) {
        _err("API broker did not stop cleanly: %s", string_error().c_str());
    }
    if(sx::comm::cli::stop_broker() != 0) {
        _err("CLI broker did not stop cleanly: %s", string_error().c_str());
    }
    if(socle::privsep::stop_local_helper() != 0) {
        _err("privileged socket helper did not stop cleanly: %s", string_error().c_str());
    }
    if(sx::privsep::files::stop_local_helper() != 0) {
        _err("privileged file helper did not stop cleanly: %s", string_error().c_str());
    }
    // Don't do crashdumps on exit in Release builds
    #ifdef BUILD_RELEASE
    DaemonFactory::generate_crashlog = false;
    #endif

    return (gre_broker_failed.load(std::memory_order_relaxed)
            || cli_broker_failed.load(std::memory_order_relaxed)
            || api_broker_failed.load(std::memory_order_relaxed))
        ? EXIT_FAILURE : EXIT_SUCCESS;
}

#ifdef MEMPOOL_ALL

#include <exception>
#include <new>

void * operator new(std::size_t n)
{
    if (memPool::is_ready()) {
        return mempool_alloc(n);
    } else {
        return ::malloc(n);
    }

}
void operator delete(void * p) noexcept
{
    if (memPool::is_ready()) {
        return mempool_free(p);
    } else {
        return ::free(p);
    }
}

#endif
