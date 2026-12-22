#include <service/httpd/handlers/handlers.hpp>

namespace sx::webserver::authorized::detail {

    std::optional<std::string> parse_bearer_token(
        const std::optional<std::string>& authorization) {

        if(!authorization) return std::nullopt;
        constexpr std::string_view prefix{"Bearer "};
        const std::string_view value(*authorization);
        const bool valid_prefix = value.substr(0, prefix.size()) == prefix;
        const bool token_present = value.size() > prefix.size();
        if(!valid_prefix || !token_present) return std::nullopt;
        return std::string(value.substr(prefix.size()));
    }

    namespace {

        HttpSessions::AccessCapabilities required_capabilities(Access access) {

            HttpSessions::AccessCapabilities required;
            required.standard = access == Access::standard ||
                                access == Access::administrator;
            required.administrator = access == Access::administrator;
            required.archive = access == Access::archive;
            return required;
        }

    }

    ServiceAuthDecision authorize_service_credentials(
        const ServiceCredentialHeaders& credentials,
        const Access required_access) {

        const bool runtime_valid = credentials.runtime &&
            HttpSessions::has_gui_runtime_key(*credentials.runtime);
        const bool service_authority_present =
            credentials.authorization.has_value() || credentials.gateway.has_value();
        const bool service_request = runtime_valid || service_authority_present;
        if(!service_request) return ServiceAuthDecision::direct;
        if(!runtime_valid) return ServiceAuthDecision::denied;

        // Authorization is authoritative whenever the header exists. A
        // malformed or rejected Bearer must never fall back to gateway.
        if(credentials.authorization) {
            const auto bearer = parse_bearer_token(credentials.authorization);
            if(!bearer) return ServiceAuthDecision::denied;
            const auto required = required_capabilities(required_access);
            const bool bearer_allowed =
                HttpSessions::validate_gui_bearer(*bearer, required);
            if(bearer_allowed) return ServiceAuthDecision::bearer;
            return ServiceAuthDecision::denied;
        }

        const bool archive_requested = required_access == Access::archive;
        const bool gateway_allowed = credentials.gateway && !archive_requested &&
            HttpSessions::has_gateway_key(*credentials.gateway);
        if(gateway_allowed) return ServiceAuthDecision::gateway;
        return ServiceAuthDecision::denied;
    }

}
