#include "cmdserver.hpp"
#include "cli_client_tasks.hpp"

#include "cli_debug_state.hpp"
#include "cli_socket_io.hpp"
#include "config_cli2_smithproxy.hpp"
#include "config_cli2_admin.hpp"
#include "config_cli2_gui.hpp"
#include "libcli2_socket.hpp"
#include "smith_cli2_commands.hpp"

#include <service/admin/cli_tickets.hpp>
#include <service/cli/ssh_handoff.hpp>
#include <service/httpd/httpd.hpp>
#include <arpa/inet.h>
#include <cstring>

#include <service/cfgapi/cfgapi.hpp>
#include <service/core/authpam.hpp>
#include <service/core/smithproxy.hpp>
#include <service/cli/cli_broker.hpp>

#include <inspect/dnsinspector.hpp>
#include <log/logger.hpp>
#include <proxy/mitmproxy.hpp>
#include <socle.hpp>
#include <privileged_socket.hpp>
#include <sslcom.hpp>
#include <sslcertstore.hpp>
#include <utils/str.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <sstream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {

struct ActiveAdministratorSession {
    std::string administrator;
    std::string source;
    std::string broker;
    sx::comm::cli::Transport transport;
    std::chrono::system_clock::time_point connected_at;
    int socket {-1};
};

std::mutex active_administrator_sessions_lock;
std::vector<ActiveAdministratorSession> active_administrator_sessions;

class ActiveAdministratorSessionRegistration {
public:
    ActiveAdministratorSessionRegistration(
        const CliSessionMetadata& metadata,
        int socket)
        : administrator_(metadata.authenticated_user), socket_(socket) {
        if(administrator_.empty()) return;
        const auto guard = std::scoped_lock(active_administrator_sessions_lock);
        active_administrator_sessions.push_back({
            administrator_,
            metadata.source,
            metadata.broker,
            metadata.transport,
            std::chrono::system_clock::now(),
            socket_,
        });
    }

    ~ActiveAdministratorSessionRegistration() {
        if(administrator_.empty()) return;
        const auto guard = std::scoped_lock(active_administrator_sessions_lock);
        const auto removed = std::remove_if(
            active_administrator_sessions.begin(),
            active_administrator_sessions.end(),
            [this](const auto& session) {
                return session.socket == socket_ &&
                    session.administrator == administrator_;
            });
        active_administrator_sessions.erase(
            removed, active_administrator_sessions.end());
    }

private:
    std::string administrator_;
    int socket_ {-1};
};

struct CliGlobals {
    static std::string create_hostname() {
        char hostname[64]{};
        gethostname(hostname, sizeof(hostname) - 1);
        const auto tenant = "." + CfgFactory::get()->tenant_name;
        return hostname + (tenant == ".default" ? std::string{} : tenant);
    }
    static const std::string& hostname() {
        static const std::string value = create_hostname();
        return value;
    }
    static thread_local inline std::chrono::steady_clock::time_point
        ct_warning_next{};
    static thread_local inline bool cfg_error_flag = false;
};

constexpr auto ct_warning_interval = std::chrono::minutes(5);

bool ct_is_requested() {
    const auto lock = std::scoped_lock(CfgFactory::lock());
    return CfgFactory::get()->ct_requested();
}

std::string prompt(const libcli2::Context& context) {
    const auto d = context.decor();
    auto board = CfgFactory::board();
    const bool unsaved = board->unsaved();
    // Keep the wire-safe ASCII name when colors are disabled. An active palette
    // implies a modern terminal, so the colored prompt can use U+2300 as the
    // terminal-sized counterpart of the Smithproxy mark.
    std::string brand = "smithproxy";
    if (context.colors_enabled()) {
        brand = d.command("smithpr") + d.success("\xE2\x8C\x80") + d.command("xy");
    }
    std::string value = brand + "(" + d.key(CliGlobals::hostname()) + ")";
    if (unsaved) value += d.warning("<*>");
    if (CfgFactory::LOAD_ERRORS) value += d.error("<!>");
    if (context.mode != "0") {
        const auto* config = static_cast<const ConfigCli2Session*>(context.user_data);
        const auto path = config ? config->path() : std::string{};
        value += d.command(path.empty() ? "(config:/)" : "(config:/" + path + ")");
    }
    value += context.privilege >= 15 ? d.warning("# ") : d.muted("> ");
    return value;
}

void load_defaults() {
    auto& state = CliDebugState::get();
    state.orig_ssl_loglevel = SSLCom::log_level();
    state.orig_sslmitm_loglevel = SSLMitmCom::log_level();
    state.orig_sslca_loglevel = *SSLFactory::get_log().level();
    state.orig_dns_insp_loglevel = DNS_Inspector::log_level();
    state.orig_dns_packet_loglevel = DNS_Packet::log_level();
    state.orig_baseproxy_loglevel = baseProxy::log_level();
    state.orig_epoll_loglevel = epoll::log_level;
    state.orig_mitmproxy_loglevel = MitmProxy::log_level();
    state.orig_mitmmasterproxy_loglevel = MitmMasterProxy::log_level();
}

int regular(libcli2::Context& context) {
    auto board = CfgFactory::board();
    auto const update = board->poll_updates(cli_id());
    if (update.changed()) {
        if (update.updater != cli_id()) {
            context.mode = "0";
            static_cast<ConfigCli2Session*>(context.user_data)->reset();
        }
    }
    if (SmithProxy::instance().terminate_flag) {
        context.print(context.decor().error("\n !!!   Shutdown   !!!"));
        return 1;
    }
    if (CfgFactory::LOAD_ERRORS && !CliGlobals::cfg_error_flag) {
        const auto d = context.decor();
        context.print(d.warning("Warning: There was a problem loading configuration") + "\n    - execute " +
                      d.command("show event list") + " to see more details");
        CliGlobals::cfg_error_flag = true;
    }
    const bool ct_unavailable = ct_is_requested() &&
                                !SSLFactory::factory().is_ct_available();
    const auto now = std::chrono::steady_clock::now();
    if(ct_unavailable && now >= CliGlobals::ct_warning_next) {
        const auto d = context.decor();
        context.print(d.warning(std::string("Warning: ") +
                      CfgFactory::CT_UNAVAILABLE_WARNING.data()) +
                      "\n    - download it using " +
                      d.command("sx_download_ctlog") + " and restart service");
        CliGlobals::ct_warning_next = now + ct_warning_interval;
    } else if(!ct_unavailable) {
        CliGlobals::ct_warning_next = {};
    }
    return 0;
}

struct HandoffContext {
    sx::comm::cli::HandoffComponent component;
    std::optional<uid_t> bound_uid;
};

struct CliTransportContext {
    const char* broker;
    bool requires_authenticated_handoff;
};

std::optional<CliTransportContext> cli_transport_context(
    const sx::comm::cli::Transport transport) {
    switch(transport) {
        case sx::comm::cli::Transport::telnet:
            return CliTransportContext{"comm broker", false};
        case sx::comm::cli::Transport::gui:
            return CliTransportContext{"GUI broker", true};
        case sx::comm::cli::Transport::ssh:
            return CliTransportContext{"SSH broker", true};
    }
    return std::nullopt;
}

std::optional<HandoffContext> handoff_context(
    const sx::comm::cli::Transport transport,
    const std::string_view proof,
    const uid_t peer_uid) {
    switch(transport) {
        case sx::comm::cli::Transport::gui:
            if(sx::webserver::HttpSessions::has_gui_runtime_proof(proof)) {
                return HandoffContext{
                    sx::comm::cli::HandoffComponent::gui, std::nullopt};
            }
            break;
        case sx::comm::cli::Transport::ssh:
            return HandoffContext{
                sx::comm::cli::HandoffComponent::ssh, peer_uid};
        case sx::comm::cli::Transport::telnet:
            break;
    }
    return std::nullopt;
}

// Complete an authenticated public-Unix handoff after its transport header was
// decoded. GUI proves its current runtime credential to Core; SSH proof was
// already checked by the broker. The component-bound ticket supplies identity.
bool accept_cli_handoff(int client, CliSessionMetadata& metadata) {
    std::array<char, sx::comm::cli::internal_handoff_size> handoff{};
    if(!sx::comm::cli::receive_exact(client, handoff.data(), handoff.size(), 1000)) {
        return false;
    }
    std::uint32_t uid = 0;
    std::memcpy(&uid, handoff.data(), sizeof(uid));
    const std::string_view proof(
        handoff.data() + sizeof(uid), sx::comm::cli::component_proof_size);
    const std::string ticket(
        handoff.data() + sizeof(uid) + sx::comm::cli::component_proof_size,
        sx::comm::cli::cli_ticket_size);
    const auto context = handoff_context(metadata.transport, proof, ntohl(uid));
    if(!context) return false;

    const auto identity = sx::admin::CliTickets::instance().consume(
        ticket, context->component, context->bound_uid);
    if(!identity) {
        return false;
    }
    metadata.authenticated_user = identity->username;
    const auto ack = sx::comm::cli::handoff_ack;
    return ::send(client, ack.data(), ack.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(ack.size());
}

void run_cli_session(int client_socket, const CliSessionMetadata& metadata) {
    libcli2::FdTransport transport(libcli2::FdPair(client_socket, client_socket));
    if(!sx::cli::make_nonblocking(transport)) {
        Log::get()->events().insert(ERR, "cannot make CLI client socket non-blocking: %s",
                                    string_error().c_str());
        return;
    }
    ActiveAdministratorSessionRegistration active_session(metadata, client_socket);
    std::string admin_group;
    std::string enable_password;
    {
        const auto lock = std::scoped_lock(CfgFactory::get()->lock());
        admin_group = CfgFactory::get()->admin_group;
        enable_password = CfgFactory::get()->cli_enable_password;
    }
    UpdateBoardSubscriber subscriber(cli_id(), CfgFactory::board());
    Log::get()->events().insert(NOT, "admin CLI access via %s user=%s",
                                metadata.broker.empty() ? "unknown transport" : metadata.broker.c_str(),
                                metadata.authenticated_user.empty() ? "local" : metadata.authenticated_user.c_str());
    auto profile = std::make_shared<logger_profile>();
    profile->level_ = CfgFactory::get()->cli_init_level;
    if(!Log::get()->add_remote_target(string_format("cli-%d", client_socket), client_socket, profile)) {
        Log::get()->events().insert(ERR, "cannot duplicate CLI client socket for logging: %s",
                                    string_error().c_str());
        return;
    }
    load_defaults();

    Libcli2SocketOptions options;
    options.telnet = metadata.transport == sx::comm::cli::Transport::telnet;
    options.banner = "--==[ Smithproxy command line utility ]==--";
    options.enable_password = std::move(enable_password);
    options.config_access = make_smithproxy_config_access(
        cli_id(), !metadata.authenticated_user.empty());
    if(CfgFactory::get()->using_native_archive()) {
        const bool authenticated_administrator =
            !metadata.authenticated_user.empty();
        options.config_documents.push_back(
            make_admin_config_document(authenticated_administrator));
        options.config_documents.push_back(
            make_gui_config_document());
    }
    options.prompt = prompt;
    options.regular = regular;
    options.register_commands = [](libcli2::Cli& cli) {
        register_smithproxy_cli2_commands(cli, cli_id());
    };
#ifdef USE_PAM
    if (metadata.authenticated_user.empty() && !admin_group.empty()) {
        options.authenticate = [admin_group](std::string_view username, std::string_view password) {
            const std::string user(username), pass(password);
            if (!sx::auth::pam_auth_user_pass(user.c_str(), pass.c_str())) return -2;
            return sx::auth::unix_is_group_member(user.c_str(), admin_group.c_str()) ? 0 : -1;
        };
        options.privilege_after_auth = options.enable_password.empty();
    }
#endif
    libcli2_socket_loop(transport, std::move(options));

    Log::get()->remove_remote_target(client_socket);
}

} // namespace

std::string cli_id() {
    std::ostringstream value;
    value << "cli-" << std::this_thread::get_id();
    return value.str();
}

std::size_t revoke_administrator_cli_sessions(std::string_view administrator) {
    const auto guard = std::scoped_lock(active_administrator_sessions_lock);
    std::size_t revoked = 0;
    for(const auto& session : active_administrator_sessions) {
        if(session.administrator != administrator) continue;
        if(::shutdown(session.socket, SHUT_RDWR) == 0) ++revoked;
    }
    return revoked;
}

std::vector<AdministratorCliSessionSnapshot> administrator_cli_sessions() {
    const auto guard = std::scoped_lock(active_administrator_sessions_lock);
    std::vector<AdministratorCliSessionSnapshot> result;
    result.reserve(active_administrator_sessions.size());
    for(const auto& session : active_administrator_sessions) {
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

CliSession::CliSession(int fd, CliSessionMetadata metadata)
    : fd_(fd), metadata_(std::move(metadata)) {}

void CliSession::run() { run_cli_session(fd_, metadata_); }

void cli_loop(int server) {
    static auto log = logan::create("service");
    if(server < 0) { _err("CLI ingress is unavailable"); return; }
    epoll poller;
    if (poller.init() < 0) { _err("cli main thread: Can't initialize epoll"); close(server); return; }
    if (!poller.add(server, EPOLLIN)) {
        _err("cli main thread: Can't monitor listener");
        close(server);
        return;
    }
    std::vector<sx::cli::client_task> clients;
    while (!SmithProxy::instance().terminate_flag) {
        sx::cli::reap_finished_client_tasks(clients);
        if (poller.wait(1000) <= 0) continue;
        const int client = accept4(server, nullptr, nullptr, SOCK_CLOEXEC);
        if (client >= 0) {
            if(!sx::comm::cli::ingress_peer_allowed(client)) {
                _war("rejected CLI ingress from a process other than the active broker");
                ::close(client);
                continue;
            }

            auto finished = std::make_shared<std::atomic_bool>(false);
            clients.push_back({
                std::thread([client, finished] {
                    try {
                        sx::comm::cli::Transport transport = sx::comm::cli::Transport::telnet;
                        if(sx::comm::cli::receive_handshake(client, 5000, &transport)) {
                            const auto context = cli_transport_context(transport);
                            if(!context) {
                                ::close(client);
                                finished->store(true, std::memory_order_release);
                                return;
                            }
                            CliSessionMetadata metadata{{}, {}, context->broker, transport};
                            if(context->requires_authenticated_handoff &&
                               !accept_cli_handoff(client, metadata)) {
                                ::close(client);
                                finished->store(true, std::memory_order_release);
                                return;
                            }
                            CliSession(client, std::move(metadata)).run();
                        }
                        else
                            ::close(client);
                    } catch(std::exception const& error) {
                        _err("CLI client thread failed: %s", error.what());
                    } catch(...) {
                        _err("CLI client thread failed with an unknown exception");
                    }
                    finished->store(true, std::memory_order_release);
                }),
                std::move(finished),
            });
        }
    }
    close(server);
    for (auto& client : clients) if (client.worker.joinable()) client.worker.join();
}
