#include <status_build_info.hpp>

#include <service/httpd/handlers/dispatchers.hpp>
#include <service/httpd/handlers/handlers.hpp>

#include <service/httpd/diag/diag_ssl.hpp>
#include <service/httpd/diag/diag_network.hpp>
#include <service/httpd/diag/daig_proxy.hpp>

#include <service/httpd/do/do_comands.hpp>

#include <service/httpd/cfg/add.hpp>
#include <service/httpd/cfg/set.hpp>
#include <service/httpd/cfg/get.hpp>
#include <service/httpd/cfg/save.hpp>
#include <service/httpd/cfg/state.hpp>
#include <service/httpd/cfg/archive.hpp>
#include <service/httpd/cfg/transaction.hpp>
#include <service/privileged_file.hpp>
#include <service/dependency_info.hpp>

#include <service/httpd/wh/whcontrol.hpp>

namespace {

template<class ListenerList>
nlohmann::json listener_stats(std::string_view name, ListenerList& listeners) {
    std::uint64_t sessions_total = 0;
    std::uint64_t sessions_active = 0;
    std::uint64_t bytes_up = 0;
    std::uint64_t bytes_down = 0;
    std::uint64_t workers = 0;

    for(auto& listener : listeners) {
        if(!listener) continue;
        for(auto& task : listener->tasks()) {
            if(!task.second) continue;
            auto const& stats = task.second->stats();
            sessions_total += stats.sessions_total();
            sessions_active += stats.sessions_active();
            bytes_up += stats.bytes_up();
            bytes_down += stats.bytes_down();
            ++workers;
        }
    }

    return {
        {"name", name},
        {"workers", workers},
        {"sessions_total", sessions_total},
        {"sessions_active", sessions_active},
        {"bytes_up", bytes_up},
        {"bytes_down", bytes_down},
    };
}

nlohmann::json proxy_listener_stats() {
    auto& smithproxy = SmithProxy::instance();
    auto listeners = nlohmann::json::array();
    listeners.push_back(listener_stats("tcp", smithproxy.plain_proxies));
    listeners.push_back(listener_stats("tls", smithproxy.ssl_proxies));
    listeners.push_back(listener_stats("udp", smithproxy.udp_proxies));
    listeners.push_back(listener_stats("dtls", smithproxy.dtls_proxies));
    listeners.push_back(listener_stats("socks-tcp", smithproxy.socks_proxies));
    listeners.push_back(listener_stats("socks-udp", smithproxy.socks_udp_proxies));
    listeners.push_back(listener_stats("http-connect", smithproxy.http_connect_proxies));
    listeners.push_back(listener_stats("redir-tcp", smithproxy.redir_plain_proxies));
    listeners.push_back(listener_stats("redir-tls", smithproxy.redir_ssl_proxies));
    listeners.push_back(listener_stats("redir-udp", smithproxy.redir_udp_proxies));
    return {{"listeners", std::move(listeners)}};
}

} // namespace

namespace sx::webserver::dispatchers {

    void controller_add_status(lmh::WebServer &server) {

        for(const auto id : {
                ApiEndpointId::status_ping_get,
                ApiEndpointId::status_ping_post}) {
            auto* status_ping = make_api_responder(
                    id,
    #ifndef BUILD_RELEASE
                    authorized::unprotected<json>(
    #else
                    authorized::token_protected<json>(
    #endif
                            []([[maybe_unused]] MHD_Connection *c, [[maybe_unused]] std::string const &meth, [[maybe_unused]] std::string const &req) -> json {
                                time_t uptime = time(nullptr) - SmithProxy::instance().ts_sys_started;
                                return {{"version", sx::status_build::smithproxy_version},
                                        {"status",     "ok"},
                                        {"libraries", sx::dependencies::status()},
                                        {"uptime",     uptime},
                                        {"uptime_str", uptime_string(uptime)}};
                            }));

            status_ping->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(status_ping));
        }
    }

    void controller_add_commons(lmh::WebServer& server) {
        auto* cacert = make_api_responder(
                ApiEndpointId::cacert_get,
                authorized::unprotected<std::string>(
                        []([[maybe_unused]] MHD_Connection *c, [[maybe_unused]] std::string const &meth,
                           [[maybe_unused]] std::string const &req) -> std::string {
                            auto const &fac = SSLFactory::factory();
                            std::string pem_ca_cert;
                            {
                                auto fac_lock = std::scoped_lock(fac.lock());
                                pem_ca_cert = fac.config.def_ca_cert_str;
                            }
                            return pem_ca_cert;
                        }));

        cacert->Content_Type = "application/x-pem-file";
        server.addController(std::shared_ptr<lmh::Controller>(cacert));
    }


    void controller_add_diag(lmh::WebServer &server) {

        for(const auto id : {
                ApiEndpointId::diag_network_interfaces_get,
                ApiEndpointId::diag_network_interfaces_post}) {
            auto* handler = make_api_responder(
                id,
                authorized::token_protected<json>(
                    []([[maybe_unused]] MHD_Connection* connection,
                       [[maybe_unused]] const std::string& method,
                       [[maybe_unused]] const std::string& request) -> json {
                        return sx::net::network_interfaces_json();
                    })
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_ssl_cache_stats_get,
                ApiEndpointId::diag_ssl_cache_stats_post}) {
            auto* handler = make_api_responder(
                id, authorized::token_protected<json>(json_ssl_cache_stats));
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_ssl_cache_print_get,
                ApiEndpointId::diag_ssl_cache_print_post}) {
            auto* handler = make_api_responder(
                    id,
                    authorized::token_protected<json>(json_ssl_cache_print)
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }


        const std::array fingerprint_views {
            std::pair{ApiEndpointId::diag_proxy_session_fp_client_profile_get, "client-profile"},
            std::pair{ApiEndpointId::diag_proxy_session_fp_client_profile_post, "client-profile"},
            std::pair{ApiEndpointId::diag_proxy_session_fp_rare_get, "rare"},
            std::pair{ApiEndpointId::diag_proxy_session_fp_rare_post, "rare"},
            std::pair{ApiEndpointId::diag_proxy_session_fp_signature_matches_get, "signature-matches"},
            std::pair{ApiEndpointId::diag_proxy_session_fp_signature_matches_post, "signature-matches"},
        };
        for (const auto& [id, view_name] : fingerprint_views) {
                const std::string view(view_name);
                auto* handler = make_api_responder(id,
                    authorized::token_protected<json>(
                        [view](MHD_Connection* connection, std::string const&, std::string const& request) {
                            return json_session_fp_report(connection, request, view);
                        }));
                handler->Content_Type = "application/json";
                server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_proxy_session_fp_ja4_clients_get,
                ApiEndpointId::diag_proxy_session_fp_ja4_clients_post}) {
            auto* handler = make_api_responder(id,
                authorized::token_protected<json>(json_proxy_session_ja4_clients));
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_proxy_session_list_get,
                ApiEndpointId::diag_proxy_session_list_post}) {
            auto* handler = make_api_responder(
                    id,
                    authorized::token_protected<json>(json_proxy_session_list)
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_proxy_listener_stats_get,
                ApiEndpointId::diag_proxy_listener_stats_post}) {
            auto* handler = make_api_responder(
                    id,
                    authorized::token_protected<json>(
                        []([[maybe_unused]] MHD_Connection* connection,
                           [[maybe_unused]] std::string const& method,
                           [[maybe_unused]] std::string const& request) -> json {
                            return proxy_listener_stats();
                        })
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        for(const auto id : {
                ApiEndpointId::diag_proxy_neighbor_list_get,
                ApiEndpointId::diag_proxy_neighbor_list_post}) {
            auto* handler = make_api_responder(
                    id,
                    authorized::token_protected<json>(json_proxy_neighbor_list)
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        {
            auto* handler = make_api_responder(
                    ApiEndpointId::diag_proxy_neighbor_update_post,
                    authorized::token_protected<json>(json_proxy_neighbor_update)
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }


        for(const auto id : {
                ApiEndpointId::do_ssl_custom_reload_get,
                ApiEndpointId::do_ssl_custom_reload_post}) {
            auto* handler = make_api_responder(
                    id,
                    authorized::token_protected<json>(json_do_ssl_custom_reload)
            );
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }


    }

    void controller_add_uni(lmh::WebServer &server) {
        auto* cfg_state_handler = make_api_responder(
            ApiEndpointId::config_state_get,
            authorized::token_protected<json>(&cfg_state));
        cfg_state_handler->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(cfg_state_handler));

        auto* cfg_archive_download_handler = make_api_responder(
            ApiEndpointId::config_archive_download_get,
            authorized::token_protected<Http_JsonResponseParams>(
                &cfg_archive_download, authorized::Access::archive));
        server.addController(std::shared_ptr<lmh::Controller>(cfg_archive_download_handler));

        auto* cfg_archive_previous_download_handler = make_api_responder(
            ApiEndpointId::config_archive_previous_download_get,
            authorized::token_protected<Http_JsonResponseParams>(
                &cfg_archive_previous_download, authorized::Access::archive));
        server.addController(
            std::shared_ptr<lmh::Controller>(cfg_archive_previous_download_handler));

        auto* cfg_archive_validate_handler = make_api_responder(
            ApiEndpointId::config_archive_validate_post,
            authorized::token_protected<Http_JsonResponseParams>(&cfg_archive_validate));
        cfg_archive_validate_handler->Content_Type = "application/json";
        cfg_archive_validate_handler->Max_Request_Body_Size =
            sx::privsep::files::max_config_payload;
        server.addController(std::shared_ptr<lmh::Controller>(cfg_archive_validate_handler));

        auto* cfg_archive_restore_handler = make_api_responder(
            ApiEndpointId::config_archive_restore_post,
            authorized::token_protected<Http_JsonResponseParams>(
                &cfg_archive_restore, authorized::Access::archive));
        cfg_archive_restore_handler->Content_Type = "application/json";
        cfg_archive_restore_handler->Max_Request_Body_Size =
            sx::privsep::files::max_config_payload;
        server.addController(std::shared_ptr<lmh::Controller>(cfg_archive_restore_handler));

        auto* cfg_archive_resources_handler = make_api_responder(
            ApiEndpointId::config_archive_resources_get,
            authorized::token_protected<Http_JsonResponseParams>(&cfg_archive_resources));
        server.addController(std::shared_ptr<lmh::Controller>(cfg_archive_resources_handler));

        for(const auto id : {
                ApiEndpointId::config_archive_resource_get,
                ApiEndpointId::config_archive_resource_put,
                ApiEndpointId::config_archive_resource_delete}) {
            auto* handler = make_api_responder(
                id,
                authorized::token_protected<Http_JsonResponseParams>(
                    &cfg_archive_resource, authorized::Access::archive));
            handler->Max_Request_Body_Size = sx::privsep::files::max_config_payload;
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        auto* cfg_save_handler = make_api_responder(
            ApiEndpointId::config_save_post,
            authorized::token_protected<Http_JsonResponseParams>(&cfg_save));
        cfg_save_handler->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(cfg_save_handler));

        const std::array transaction_handlers {
            std::pair {ApiEndpointId::config_transaction_begin_post, &cfg_transaction_begin},
            std::pair {ApiEndpointId::config_transaction_prepare_post, &cfg_transaction_prepare},
            std::pair {ApiEndpointId::config_transaction_commit_post, &cfg_transaction_commit},
            std::pair {ApiEndpointId::config_transaction_abort_post, &cfg_transaction_abort},
        };
        for(auto const& [id, callback] : transaction_handlers) {
            auto* handler = make_api_responder(
                id,
                authorized::token_protected<Http_JsonResponseParams>(
                    callback, authorized::Access::administrator));
            handler->Content_Type = "application/json";
            server.addController(std::shared_ptr<lmh::Controller>(handler));
        }

        auto* cfg_uni_add = make_api_responder(
                ApiEndpointId::config_uni_add_post,
                authorized::token_protected<json>(&json_add_section_entry)
        );
        cfg_uni_add->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(cfg_uni_add));

        auto* cfg_uni_set = make_api_responder(
                ApiEndpointId::config_uni_set_post,
                authorized::token_protected<json>(&json_set_section_entry)
        );
        cfg_uni_set->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(cfg_uni_set));


        auto* cfg_uni_get = make_api_responder(
                ApiEndpointId::config_uni_get_post,
                authorized::token_protected<json>(&json_get_section_entry)
        );
        cfg_uni_get->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(cfg_uni_get));
    }

    void controller_add_wh_register(lmh::WebServer& server) {
        auto* webhook_register = make_api_responder(
                    ApiEndpointId::webhook_register_post,
                    authorized::token_protected<json>(wh_register)
            );
        webhook_register->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(webhook_register));
    }
    void controller_add_wh_unregister(lmh::WebServer& server) {
        auto* webhook_unregister = make_api_responder(
                ApiEndpointId::webhook_unregister_post,
                authorized::token_protected<json>(wh_unregister)
        );
        webhook_unregister->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(webhook_unregister));
    }

    void controller_add_wh_v2(lmh::WebServer& server) {
        auto* lease = make_api_responder(
                ApiEndpointId::webhook_lease_post,
                authorized::token_protected<Http_JsonResponseParams>(wh_lease_v2));
        lease->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(lease));

        auto* release = make_api_responder(
                ApiEndpointId::webhook_lease_release_post,
                authorized::token_protected<Http_JsonResponseParams>(wh_lease_release_v2));
        release->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(release));
    }
}
