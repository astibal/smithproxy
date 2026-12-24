#include <service/event_log.hpp>
#include <cstdint>
#include <exception>
#include <memory>
#include <thread>

#include <service/httpd/httpd.hpp>
#include <service/admin/administrator_authenticator.hpp>
#include <service/httpd/administrator_api.hpp>
#include <service/httpd/login_request.hpp>
#include <service/core/smithproxy.hpp>

#include <service/httpd/handlers/handlers.hpp>

#include <service/core/authpam.hpp>

#include <arpa/inet.h>

namespace sx::webserver {

    constexpr std::size_t administrator_request_limit = 16U * 1024U;

    namespace authorized {

        // The GUI forwards only a numeric peer address. Core accepts it solely
        // together with the private GUI runtime credential checked at login.
        constexpr std::string_view gui_client_address_header{
            "X-Smithproxy-GUI-Client-Address"};

        bool valid_numeric_address(const std::string_view value) {

            if(value.empty() || value.size() > INET6_ADDRSTRLEN - 1U) return false;
            const auto text = std::string(value);
            in_addr ipv4 {};
            in6_addr ipv6 {};
            return ::inet_pton(AF_INET, text.c_str(), &ipv4) == 1 ||
                   ::inet_pton(AF_INET6, text.c_str(), &ipv6) == 1;
        }

        std::string client_address(MHD_Connection* mc) {
            if(mc) {
                auto* ci = MHD_get_connection_info(mc,MHD_CONNECTION_INFO_CLIENT_ADDRESS);
                if(ci) {
                    if (ci->client_addr) {
                        return SockOps::ss_str((sockaddr_storage *) ci->client_addr).c_str();
                    }
                }
            }

            return "<unknown>";
        }

        namespace {

            using SessionCredentials = std::pair<std::string, std::string>;

            std::optional<std::string> connection_value(
                MHD_Connection* connection,
                MHD_ValueKind kind,
                const char* name) {

                const auto* value = MHD_lookup_connection_value(connection, kind, name);
                if(!value) return std::nullopt;
                return std::string(value);
            }

            std::optional<std::string> nonempty_connection_value(
                MHD_Connection* connection,
                MHD_ValueKind kind,
                const char* name) {

                auto value = connection_value(connection, kind, name);
                if(!value || value->empty()) return std::nullopt;
                return value;
            }

            // Validates a browser session without letting failed CSRF checks
            // refresh any privileged capability lifetime.
            bool session_has_access(
                Access access,
                const std::string& key,
                const std::string& token) {

                switch(access) {
                    case Access::authenticated:
                        return HttpSessions::validate_tokens(key, token);
                    case Access::standard:
                        return HttpSessions::validate_standard_tokens(key, token);
                    case Access::administrator:
                        return HttpSessions::validate_admin_tokens(key, token);
                    case Access::archive:
                        return HttpSessions::validate_archive_tokens(key, token);
                }
                return false;
            }

            // Header API keys carry capabilities directly and establish a
            // credential-class identity rather than a browser principal.
            bool api_key_has_access(Access access, const std::string& key) {

                switch(access) {
                    case Access::authenticated:
                        return HttpSessions::has_any_key(key);
                    case Access::standard:
                        return HttpSessions::has_standard_key(key);
                    case Access::administrator:
                        return HttpSessions::has_gui_runtime_key(key);
                    case Access::archive:
                        return HttpSessions::has_archive_key(key);
                }
                return false;
            }

            // Extracts the browser session and its matching CSRF proof. Unsafe
            // methods require an explicit header even when a CSRF cookie exists.
            std::optional<SessionCredentials> browser_session_credentials(
                MHD_Connection* connection,
                std::string_view method) {

                const auto auth_cookie = nonempty_connection_value(
                    connection,
                    MHD_COOKIE_KIND,
                    HttpSessions::COOKIE_AUTH_TOKEN);
                if(!auth_cookie) return std::nullopt;

                std::string token_cookie_name("__Host-");
                token_cookie_name += HttpSessions::HEADER_CSRF_TOKEN;
                auto token_cookie = nonempty_connection_value(
                    connection,
                    MHD_COOKIE_KIND,
                    token_cookie_name.c_str());
                const auto token_header = nonempty_connection_value(
                    connection,
                    MHD_HEADER_KIND,
                    HttpSessions::HEADER_CSRF_TOKEN);

                const bool csrf_required = request_requires_csrf_header(method);
                if(csrf_required && !token_header) return std::nullopt;

                if(token_header) {
                    const bool mismatched_csrf = token_cookie &&
                        *token_cookie != *token_header;
                    if(mismatched_csrf) return std::nullopt;
                    token_cookie = token_header;
                }
                if(!token_cookie) return std::nullopt;

                return SessionCredentials{*auth_cookie, *token_cookie};
            }

            std::optional<Actor> authenticate_session(
                MHD_Connection* connection,
                Access required_access,
                const SessionCredentials& credentials) {

                const auto& [key, token] = credentials;
                if(session_has_access(required_access, key, token)) {
                    return session_actor(key);
                }

                Log::get()->events().insert(
                    ERR,
                    "unauthorized API access attempt using tokens from %s",
                    client_address(connection).c_str());
                return std::nullopt;
            }

            std::optional<Actor> authenticate_api_key(
                MHD_Connection* connection,
                Access required_access,
                const std::string& key) {

                if(api_key_has_access(required_access, key)) {
                    return api_key_actor();
                }

                Log::get()->events().insert(
                    ERR,
                    "unauthorized API access attempt using API key header from %s",
                    client_address(connection).c_str());
                return std::nullopt;
            }

            std::optional<Actor> authenticate_request_body(
                MHD_Connection* connection,
                std::string_view request,
                Access required_access) {

                try {
                    const auto document = json::parse(
                        request.begin(), request.end());
                    const auto key = document[HttpSessions::ATT_AUTH_TOKEN]
                        .get<std::string>();
                    const auto token = document[HttpSessions::ATT_CSRF_TOKEN]
                        .get<std::string>();
                    return authenticate_session(
                        connection, required_access, {key, token});
                }
                catch(const json::exception&) {
                    Log::get()->events().insert(
                        ERR,
                        "malformed API request from %s",
                        client_address(connection).c_str());
                    return std::nullopt;
                }
            }

            // Authenticates direct browser and API clients. Credential forms
            // retain their established precedence: cookie, GET API key, body.
            std::optional<Actor> authenticate_direct_request(
                MHD_Connection* connection,
                std::string_view method,
                std::string_view request,
                Access required_access) {

                const bool empty_post = request.empty() && method == "POST";
                if(empty_post) return std::nullopt;

                const auto browser_credentials = browser_session_credentials(
                    connection, method);
                if(browser_credentials) {
                    return authenticate_session(
                        connection, required_access, *browser_credentials);
                }

                const auto api_key = nonempty_connection_value(
                    connection, MHD_HEADER_KIND, "X-API-Key");
                const bool api_key_allowed = api_key &&
                    HttpSessions::api_header_allowed() && method == "GET";
                if(api_key_allowed) {
                    return authenticate_api_key(
                        connection, required_access, *api_key);
                }

                return authenticate_request_body(
                    connection, request, required_access);
            }

        }

        std::optional<Actor> detail::authenticate_actor(
            MHD_Connection* connection,
            std::string_view method,
            std::string_view request,
            Access required_access) {

            ServiceCredentialHeaders credentials;
            credentials.runtime = connection_value(
                connection, MHD_HEADER_KIND, "X-API-Key");
            credentials.authorization = connection_value(
                connection, MHD_HEADER_KIND, MHD_HTTP_HEADER_AUTHORIZATION);
            credentials.gateway = connection_value(
                connection, MHD_HEADER_KIND, "X-Smithproxy-GUI-Gateway");

            const auto decision = authorize_service_credentials(
                credentials, required_access);
            switch(decision) {
                case ServiceAuthDecision::direct:
                    return authenticate_direct_request(
                        connection, method, request, required_access);
                case ServiceAuthDecision::bearer:
                    return session_actor(
                        *parse_bearer_token(credentials.authorization));
                case ServiceAuthDecision::gateway:
                    return gateway_actor();
                case ServiceAuthDecision::denied: {
                    static const logan_lite log{"admin.auth"};
                    const auto detail = "transport=http source=" + client_address(connection) +
                                        " access=" + std::to_string(static_cast<int>(required_access));
                    sx::event_log::write(ERR, "GUI service request denied", detail);
                    using socle::log::level::DEB;
                    _deb("service authorization denied %s", detail.c_str());
                    return std::nullopt;
                }
            }
            return std::nullopt;
        }
    }

    std::string create_auth_cookie_val(std::string const& token, uint32_t ttl) {
        using samesite_t = HttpSessions::cookie_samesite;

        std::stringstream ss;
        ss << string_format("%s=%s; Max-Age=%u; Secure; HttpOnly; Path=/",
                            HttpSessions::COOKIE_AUTH_TOKEN,
                            token.c_str(), ttl);

        if(HttpSessions::COOKIE_SAMESITE != samesite_t::None) {
            ss << "; SameSite=";
            ss << (HttpSessions::COOKIE_SAMESITE == samesite_t::Lax ? "Lax" : "Strict");
        }

        return ss.str();
    }

    std::string create_token_cookie_val(std::string const& token, uint32_t ttl) {
        std::stringstream ss;
        ss << string_format("__Host-%s=%s; Max-Age=%u; Secure; Path=/",
                            HttpSessions::HEADER_CSRF_TOKEN,
                            token.c_str(), ttl);

        if(HttpSessions::COOKIE_SAMESITE != HttpSessions::cookie_samesite::None) {
            ss << "; SameSite=";
            ss << (HttpSessions::COOKIE_SAMESITE == HttpSessions::cookie_samesite::Lax
                   ? "Lax" : "Strict");
        }
        return ss.str();
    }

    struct SessionGrant {
        HttpSessions::AccessCapabilities capabilities;
        std::string principal;
        std::string authentication_method {"api_key"};
        bool managed_administrator {false};
        bool expose_auth_token {true};
        bool gui_service_bound {false};
    };

    static void authorize_response(
        Http_JsonResponseParams& response, SessionGrant grant = {}) {

        const auto auth_token = HttpSessions::generate_auth_token();
        const auto csrf_token = HttpSessions::generate_csrf_token();

        if(auth_token.empty() || csrf_token.empty()) {
            response.response = {{"error", "secure token generation failed"}};
            response.response_code = MHD_HTTP_SERVICE_UNAVAILABLE;
            return;
        }

        const auto session_guard = std::scoped_lock(HttpSessions::lock);
        const auto ttl = HttpSessions::session_ttl;
        response.response = {{"csrf_token", csrf_token}};
        if(grant.expose_auth_token) response.response["auth_token"] = auth_token;
        response.response_code = MHD_HTTP_OK;
        response.headers.emplace_back("Set-Cookie", create_auth_cookie_val(auth_token, ttl));
        response.headers.emplace_back("Set-Cookie", create_token_cookie_val(csrf_token, ttl));
        HttpSessions::access_keys[auth_token]["csrf_token"] = TimedOptional(csrf_token,
                                                                            ttl);
        HttpSessions::access_keys[auth_token][HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional(std::string(grant.capabilities.standard ? "1" : "0"), ttl);
        HttpSessions::access_keys[auth_token][HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional(std::string(grant.capabilities.administrator ? "1" : "0"), ttl);
        HttpSessions::access_keys[auth_token][HttpSessions::ATT_ARCHIVE_ACCESS] =
            TimedOptional(std::string(grant.capabilities.archive ? "1" : "0"), ttl);
        HttpSessions::access_keys[auth_token][HttpSessions::ATT_AUTHENTICATION_METHOD] =
            TimedOptional(std::move(grant.authentication_method), ttl);
        HttpSessions::access_keys[auth_token][HttpSessions::ATT_GUI_SERVICE_BOUND] =
            TimedOptional(std::string(grant.gui_service_bound ? "1" : "0"), ttl);
        if(!grant.principal.empty()) {
            HttpSessions::access_keys[auth_token][HttpSessions::ATT_PRINCIPAL] =
                TimedOptional(grant.principal, ttl);
        }
        if(grant.managed_administrator) {
            HttpSessions::access_keys[auth_token][HttpSessions::ATT_ADMINISTRATOR_NAME] =
                TimedOptional(grant.principal, ttl);
        }
    }

    static Http_JsonResponseParams login_response(
        MHD_Connection* connection, const std::string&, const std::string& request) {
        Http_JsonResponseParams response;
        response.response = {{"error", "access denied"}};
        response.response_code = MHD_HTTP_UNAUTHORIZED;

        const auto* supplied_api_key = MHD_lookup_connection_value(
            connection, MHD_HEADER_KIND, "X-API-Key");
        const auto gui_runtime_key = authorized::gui_runtime_key(connection);
        const bool invalid_gui_runtime_key = supplied_api_key && *supplied_api_key &&
            !gui_runtime_key;
        if(invalid_gui_runtime_key) return response;

        const auto login = parse_login_request(request);
        if(!login.request) return response;

        const auto& username = login.request->username;
        const auto& password = login.request->password;
        auto source = authorized::client_address(connection);
        const auto* gui_client_address = MHD_lookup_connection_value(
            connection,
            MHD_HEADER_KIND,
            authorized::gui_client_address_header.data());
        if(gui_runtime_key && gui_client_address) {
            if(!authorized::valid_numeric_address(gui_client_address)) return response;
            source = "gui:" + std::string(gui_client_address);
        }
        auto authentication = sx::admin::authenticate_password(
            sx::admin::PasswordTransport::http, source, username, password);
        if(authentication.status == sx::admin::LoginStatus::password_change_required) {
            response.response = {{"error", "password_change_required"}};
            if(!login.request->new_password) return response;

            const auto initialized = CfgFactory::initialize_admin_password(
                username, *login.request->new_password);
            if(!initialized.ok()) {
                response.response = {{"error", "initial_password_rejected"}};
                response.response_code = MHD_HTTP_CONFLICT;
                return response;
            }

            // Initializing a verifier grants no authority. Authenticate the
            // persisted credential normally before creating an HTTP session.
            authentication = sx::admin::authenticate_password(
                sx::admin::PasswordTransport::http, source, username, *login.request->new_password);
        }
        if(authentication.status == sx::admin::LoginStatus::throttled) {
            response.response_code = MHD_HTTP_TOO_MANY_REQUESTS;
            response.headers.emplace_back(
                MHD_HTTP_HEADER_RETRY_AFTER,
                std::to_string(authentication.retry_after_seconds));
            Log::get()->events().insert(
                WAR, "administrator login throttled from %s as user %s",
                source.c_str(), username.c_str());
            return response;
        }
        if(authentication.status == sx::admin::LoginStatus::unavailable) {
            Log::get()->events().insert(
                ERR, "administrator authentication unavailable for user %s",
                username.c_str());
            return response;
        }

        if(authentication.status == sx::admin::LoginStatus::accepted) {
            SessionGrant grant;
            grant.capabilities.standard = true;
            grant.capabilities.administrator = true;
            // Administrator sessions operate on interpreted configuration.
            // Complete archive operations remain a separate recovery authority.
            grant.capabilities.archive = false;
            grant.principal = authentication.identity;
            grant.authentication_method = authentication.authentication_method;
            grant.managed_administrator = authentication.managed_administrator;
            grant.gui_service_bound = gui_runtime_key.has_value();
            grant.expose_auth_token = grant.gui_service_bound;
            const bool gui_service_login = grant.gui_service_bound;
            authorize_response(response, std::move(grant));
            if(response.response_code == MHD_HTTP_OK && gui_service_login) {
                response.response["access_token"] = response.response["auth_token"];
                response.response.erase("auth_token");
                response.response.erase("csrf_token");
                response.headers.clear();
            }
            return response;
        }

        Log::get()->events().insert(
            ERR, "unauthorized access attempt from %s as user %s",
            source.c_str(), username.c_str());
        return response;
    }

    static std::string request_auth_token(
        MHD_Connection* connection, const std::string& request) {
        if(const auto bearer = authorized::bearer_token(connection)) return *bearer;

        const auto* cookie = MHD_lookup_connection_value(
            connection, MHD_COOKIE_KIND, HttpSessions::COOKIE_AUTH_TOKEN);
        if(cookie && *cookie) return cookie;

        try {
            const auto document = json::parse(request);
            const auto token = document.find(HttpSessions::ATT_AUTH_TOKEN);
            const bool valid_token = token != document.end() && token->is_string();
            return valid_token ? token->get<std::string>() : std::string{};
        }
        catch(const json::exception&) {
            return {};
        }
    }

    static Http_JsonResponseParams logout_response(
        MHD_Connection* connection, const std::string&, const std::string& request) {
        const auto token = request_auth_token(connection, request);
        HttpSessions::revoke_session(token);

        Http_JsonResponseParams response;
        response.response_code = MHD_HTTP_OK;
        response.content_type = "application/json";
        response.response = {{"state", "logged_out"}};
        response.headers.emplace_back("Set-Cookie", create_auth_cookie_val({}, 0));
        response.headers.emplace_back("Set-Cookie", create_token_cookie_val({}, 0));
        return response;
    }

    static Http_JsonResponseParams session_response(
        MHD_Connection* connection, const std::string&, const std::string& request) {
        const auto token = request_auth_token(connection, request);
        const auto* api_key = MHD_lookup_connection_value(
            connection, MHD_HEADER_KIND, "X-API-Key");
        const bool header_authenticated = token.empty() && api_key && *api_key;

        std::string principal;
        std::string authentication_method;
        bool standard_access = false;
        bool administrator_access = false;
        bool archive_access = false;
        if(header_authenticated) {
            authentication_method = "api_key";
            const auto capabilities = HttpSessions::key_capabilities(api_key);
            standard_access = capabilities.standard;
            administrator_access = capabilities.administrator;
            archive_access = capabilities.archive;
        }
        else {
            principal = HttpSessions::table_value(token, HttpSessions::ATT_PRINCIPAL);
            authentication_method = HttpSessions::table_value(
                token, HttpSessions::ATT_AUTHENTICATION_METHOD);
            standard_access = HttpSessions::table_value(
                token, HttpSessions::ATT_STANDARD_ACCESS) == "1";
            administrator_access = HttpSessions::table_value(
                token, HttpSessions::ATT_ADMINISTRATOR_ACCESS) == "1";
            archive_access = HttpSessions::table_value(
                token, HttpSessions::ATT_ARCHIVE_ACCESS) == "1";
        }

        Http_JsonResponseParams response;
        response.response_code = MHD_HTTP_OK;
        response.content_type = "application/json";
        response.response = {
            {"state", "ready"},
            {"authenticated", true},
            {"authentication_method", authentication_method},
            {"capabilities", {
                {"standard", standard_access},
                {"administrator", administrator_access},
                {"archive", archive_access},
            }},
        };
        if(!principal.empty()) response.response["principal"] = std::move(principal);
        return response;
    }

    static Http_JsonResponseParams authorize_method_response(
        MHD_Connection*, const std::string&, const std::string&) {
        Http_JsonResponseParams response;
        response.response = {
            {"error", "query-string authorization is disabled; use POST"}
        };
        response.response_code = MHD_HTTP_METHOD_NOT_ALLOWED;
        response.headers.emplace_back(MHD_HTTP_HEADER_ALLOW, "POST");
        return response;
    }

    static Http_JsonResponseParams service_authorize_response(
        MHD_Connection* connection, const std::string&, const std::string& request) {
        Http_JsonResponseParams response;
        response.response = {{"error", "access denied"}};
        response.response_code = MHD_HTTP_UNAUTHORIZED;
        if(request.empty()) return response;

        try {
            const auto document = json::parse(request);
            const auto access_key = document.at("access_key").get<std::string>();
            const auto capabilities = HttpSessions::key_capabilities(access_key);
            const bool gui_runtime_key =
                HttpSessions::has_gui_runtime_key(access_key);
            const bool recognized_service_key = capabilities.any() &&
                !gui_runtime_key;
            if(recognized_service_key) {
                SessionGrant grant;
                grant.capabilities = capabilities;
                authorize_response(response, std::move(grant));
            }
            else {
                Log::get()->events().insert(
                    ERR, "unauthorized API access attempt from %s",
                    authorized::client_address(connection).c_str());
            }
        }
        catch(const nlohmann::json::exception&) {
            Log::get()->events().insert(
                ERR, "malformed API request from %s",
                authorized::client_address(connection).c_str());
        }
        return response;
    }

    namespace dispatchers {

    void controller_add_service_authorization(lmh::WebServer& server) {
        auto* authorize_get = make_api_responder(
            ApiEndpointId::authorize_get, authorize_method_response);
        authorize_get->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(authorize_get));

        auto* authorize = make_api_responder(
            ApiEndpointId::authorize_post, service_authorize_response);
        authorize->Content_Type = "application/json";
        authorize->Max_Request_Body_Size = administrator_request_limit;
        server.addController(std::shared_ptr<lmh::Controller>(authorize));
    }

    void controller_add_authorization(lmh::WebServer &server) {
        auto* gui_health = make_api_responder(
            ApiEndpointId::gui_health_get,
            [](MHD_Connection* connection, const std::string&, const std::string&)
                -> Http_JsonResponseParams {
                Http_JsonResponseParams response;
                response.content_type = "application/json";
                if(!authorized::gui_runtime_key(connection)) {
                    response.response_code = MHD_HTTP_UNAUTHORIZED;
                    response.response = {{"error", "access denied"}};
                    return response;
                }
                response.response_code = MHD_HTTP_OK;
                response.response = {
                    {"state", "ready"},
                    {"gui_authentication", true},
                };
                return response;
            });
        gui_health->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(gui_health));
        for(const auto id : {
                ApiEndpointId::admin_administrators_get,
                ApiEndpointId::admin_administrators_post,
                ApiEndpointId::admin_administrators_delete}) {
            auto* administrators = make_api_responder(
                id,
                authorized::token_protected<Http_JsonResponseParams>(
                    administrator_collection,
                    authorized::Access::administrator));
            administrators->Content_Type = "application/json";
            administrators->Max_Request_Body_Size = administrator_request_limit;
            server.addController(std::shared_ptr<lmh::Controller>(administrators));
        }

        auto* administrator_password_handler = make_api_responder(
            ApiEndpointId::admin_administrators_password_put,
            authorized::token_protected<Http_JsonResponseParams>(
                administrator_password,
                authorized::Access::administrator));
        administrator_password_handler->Content_Type = "application/json";
        administrator_password_handler->Max_Request_Body_Size =
            administrator_request_limit;
        server.addController(
            std::shared_ptr<lmh::Controller>(administrator_password_handler));

        auto* administrator_enabled_handler = make_api_responder(
            ApiEndpointId::admin_administrators_enabled_patch,
            authorized::token_protected<Http_JsonResponseParams>(
                administrator_enabled,
                authorized::Access::administrator));
        administrator_enabled_handler->Content_Type = "application/json";
        administrator_enabled_handler->Max_Request_Body_Size =
            administrator_request_limit;
        server.addController(
            std::shared_ptr<lmh::Controller>(administrator_enabled_handler));

        // Credential-management endpoints deliberately use the same runtime,
        // bearer, and administrator-capability gate as the existing admin API.
        auto* administrator_keys_handler = make_api_responder(
            ApiEndpointId::admin_administrators_authorized_keys_put,
            authorized::token_protected<Http_JsonResponseParams>(
                administrator_authorized_keys,
                authorized::Access::administrator));
        administrator_keys_handler->Content_Type = "application/json";
        administrator_keys_handler->Max_Request_Body_Size =
            administrator_request_limit;

        server.addController(
            std::shared_ptr<lmh::Controller>(administrator_keys_handler));

        auto* administrator_password_authentication_handler = make_api_responder(
            ApiEndpointId::admin_administrators_password_authentication_patch,
            authorized::token_protected<Http_JsonResponseParams>(
                administrator_password_authentication,
                authorized::Access::administrator));
        administrator_password_authentication_handler->Content_Type = "application/json";
        administrator_password_authentication_handler->Max_Request_Body_Size =
            administrator_request_limit;

        server.addController(std::shared_ptr<lmh::Controller>(
            administrator_password_authentication_handler));

        auto* cli_ticket = make_api_responder(
            ApiEndpointId::admin_cli_ticket_post,
            authorized::token_protected<Http_JsonResponseParams>(
                administrator_cli_ticket,
                authorized::Access::administrator));
        cli_ticket->Content_Type = "application/json";
        cli_ticket->Max_Request_Body_Size = administrator_request_limit;
        server.addController(std::shared_ptr<lmh::Controller>(cli_ticket));

        auto* login = make_api_responder(ApiEndpointId::login_post, login_response);
        login->Content_Type = "application/json";
        login->Max_Request_Body_Size = administrator_request_limit;
        server.addController(std::shared_ptr<lmh::Controller>(login));

        auto* logout = make_api_responder(
            ApiEndpointId::logout_post,
            authorized::token_protected<Http_JsonResponseParams>(
                logout_response, authorized::Access::authenticated));
        logout->Content_Type = "application/json";
        logout->Max_Request_Body_Size = administrator_request_limit;
        server.addController(std::shared_ptr<lmh::Controller>(logout));

        auto* session = make_api_responder(
            ApiEndpointId::session_get,
            authorized::token_protected<Http_JsonResponseParams>(
                session_response, authorized::Access::authenticated));
        session->Content_Type = "application/json";
        server.addController(std::shared_ptr<lmh::Controller>(session));
    }
}
}
