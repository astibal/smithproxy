#ifndef HANDLERS_HPP_
#define HANDLERS_HPP_

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <service/core/smithproxy.hpp>
#include <service/httpd/api_endpoints.hpp>
#include <service/httpd/httpd.hpp>

#include <ext/lmhpp/include/lmhttpd.hpp>
#include <nlohmann/json.hpp>

namespace sx::webserver {

    using json = nlohmann::json;

    template<typename Callable>
    [[nodiscard]] inline auto* make_api_responder(
        const ApiEndpointId id, Callable&& callable) {
        const auto& endpoint = api_endpoint(id);
        return new Http_Responder(
            std::string(endpoint.method), std::string(endpoint.path),
            std::forward<Callable>(callable));
    }

    namespace authorized {

        struct Actor {
            std::string principal;
            std::string authentication_method;
        };

        namespace detail {
            inline Actor& active_actor() {
                static thread_local Actor actor {"<unknown>", "unknown"};
                return actor;
            }
        }

        // Carries already authenticated audit identity through one synchronous
        // responder call without exposing credentials to business handlers.
        class ActorScope {
        public:
            explicit ActorScope(Actor actor)
                : previous_(std::move(detail::active_actor())) {
                detail::active_actor() = std::move(actor);
            }
            ActorScope(const ActorScope&) = delete;
            ActorScope& operator=(const ActorScope&) = delete;
            ~ActorScope() { detail::active_actor() = std::move(previous_); }

        private:
            Actor previous_;
        };

        enum class Access {
            authenticated,
            standard,
            administrator,
            archive,
        };

        namespace detail {
            // Header positions are part of the authorization contract. A
            // credential is never reinterpreted when supplied in another slot.
            struct ServiceCredentialHeaders {
                std::optional<std::string> runtime;
                std::optional<std::string> authorization;
                std::optional<std::string> gateway;
            };

            enum class ServiceAuthDecision {
                direct,
                bearer,
                gateway,
                denied,
            };

            // Applies the complete GUI-service credential policy without
            // invoking a protected endpoint. Kept separate for matrix tests.
            std::optional<std::string> parse_bearer_token(
                const std::optional<std::string>& authorization);

            ServiceAuthDecision authorize_service_credentials(
                const ServiceCredentialHeaders& credentials,
                Access required_access);

            // Resolves and authorizes exactly one request identity. Service
            // credentials and direct API credentials remain separate paths.
            std::optional<Actor> authenticate_actor(
                MHD_Connection* connection,
                std::string_view method,
                std::string_view request,
                Access required_access);
        }

        std::string client_address(MHD_Connection* mc);
        // Resolves audit identity from an already validated browser session.
        // Missing legacy metadata receives explicit non-secret fallback labels.
        inline Actor session_actor(std::string_view auth_token) {
            const auto token = std::string(auth_token);
            auto principal = HttpSessions::table_value(
                token, HttpSessions::ATT_PRINCIPAL);
            auto authentication_method = HttpSessions::table_value(
                token, HttpSessions::ATT_AUTHENTICATION_METHOD);
            if(principal.empty()) principal = "authenticated-session";
            if(authentication_method.empty()) authentication_method = "session";
            return {std::move(principal), std::move(authentication_method)};
        }

        // API keys currently identify a credential class rather than a named
        // administrator. Future key metadata can refine this identity here.
        inline Actor api_key_actor() {
            return {"api-key", "api_key"};
        }

        inline Actor gateway_actor() {

            return {"gateway", "gateway_token"};
        }

        inline std::optional<std::string> gui_runtime_key(MHD_Connection* connection) {
            const auto* value = MHD_lookup_connection_value(
                connection, MHD_HEADER_KIND, "X-API-Key");
            if(!value || !*value) return std::nullopt;
            const std::string key(value);
            return HttpSessions::has_gui_runtime_key(key)
                ? std::optional<std::string>(key)
                : std::nullopt;
        }

        inline std::optional<std::string> bearer_token(MHD_Connection* connection) {
            const auto* value = MHD_lookup_connection_value(
                connection, MHD_HEADER_KIND, MHD_HTTP_HEADER_AUTHORIZATION);
            if(!value) return std::nullopt;
            constexpr std::string_view prefix{"Bearer "};
            const std::string_view authorization(value);
            if(authorization.substr(0, prefix.size()) != prefix ||
               authorization.size() == prefix.size()) {
                return std::nullopt;
            }
            return std::string(authorization.substr(prefix.size()));
        }

        inline const Actor& current_actor() {
            return detail::active_actor();
        }

        // Browser sessions must prove CSRF intent for every state-changing
        // method. GET, HEAD and OPTIONS are the only safe methods here.
        [[nodiscard]] inline bool request_requires_csrf_header(
            std::string_view method) noexcept {
            const bool reads_resource = method == "GET" || method == "HEAD";
            const bool inspects_capabilities = method == "OPTIONS";
            return !reads_resource && !inspects_capabilities;
        }

        template<typename T>
        struct token_protected {
            using the_call = std::function<T(MHD_Connection*, std::string const&, std::string const&)>;

            explicit token_protected(the_call c, Access access = Access::standard)
                : Func(c), required_access_(access) {};
            Http_JsonResponseParams operator()(MHD_Connection *conn, std::string const& meth, std::string const &req) const;

            private:
                the_call Func;
                Access required_access_;
        };

        template<typename T>
        struct unprotected {
            using the_call = std::function<json(MHD_Connection*, std::string const&, std::string const&)>;

            explicit unprotected(the_call c) : Func(c) {};
            Http_JsonResponseParams operator()(MHD_Connection *conn, std::string const& meth, std::string const &req) const;

            private:
                the_call Func;
        };
    }

    namespace dispatchers {
        void controller_add_service_authorization(lmh::WebServer &server);
        void controller_add_authorization(lmh::WebServer &server);
    }
}


namespace sx::webserver::authorized {
    template<typename T>
    Http_JsonResponseParams token_protected<T>::operator()(MHD_Connection *conn, std::string const& meth, std::string const &req) const {

        Http_JsonResponseParams denied;
        denied.response = {{"error", "access denied"}};
        denied.response_code = MHD_HTTP_UNAUTHORIZED;

        auto authenticated_actor = detail::authenticate_actor(
            conn, meth, req, required_access_);

        if(!authenticated_actor) return denied;

        const ActorScope actor_scope(std::move(*authenticated_actor));
        if constexpr (std::is_same_v<T, Http_JsonResponseParams>) {
            return Func(conn, meth, req);
        }
        else {
            Http_JsonResponseParams response;
            response.response = Func(conn, meth, req);
            response.response_code = MHD_HTTP_OK;
            return response;
        }
    }


    template<typename T>
    Http_JsonResponseParams unprotected<T>::operator()(MHD_Connection *conn, std::string const& meth, std::string const &req) const {

        Http_JsonResponseParams ret;

        if (meth == "POST" and not req.empty()) {
            ret.response_code = MHD_HTTP_OK;

            try {
                json jreq = json::parse(req);
                ret.response = Func(conn, meth, req);
                ret.response_code = MHD_HTTP_OK;
            }
            catch (json::exception const &) {
                ret.response = {{"error", "unknown parameters"},};
            }

        }
        else if(meth == "POST") {
            ret.response = Func(conn, meth, req);
            ret.response_code = MHD_HTTP_OK;
        }
        else if(meth != "POST") {
            // we don't require json in other methods
            ret.response = Func(conn, meth, req);
            ret.response_code = MHD_HTTP_OK;
        }
        return ret;
    }
}

#endif
