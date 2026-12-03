#include "administrator_api.hpp"

#include <service/admin/administrator_authenticator.hpp>
#include <service/admin/cli_tickets.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cmd/cmdserver.hpp>
#include <service/httpd/admin_enrollment.hpp>
#include <service/httpd/handlers/handlers.hpp>

#include <exception>
#include <functional>
#include <mutex>
#include <string_view>
#include <utility>

namespace sx::webserver {
namespace {

constexpr std::string_view revision_header = "X-Smithproxy-Expected-Revision";
constexpr std::string_view archive_hash_header = "X-Smithproxy-Archive-SHA256";

Http_JsonResponseParams error_response(
    std::string code, std::string detail, unsigned int status) {
    Http_JsonResponseParams response;
    response.response_code = status;
    response.content_type = "application/json";
    response.response = {
        {"state", "error"},
        {"error", {{"code", std::move(code)}, {"detail", std::move(detail)}}},
    };
    return response;
}

struct Preconditions {
    std::string revision;
    std::string archive_hash;
};

std::optional<Preconditions> preconditions(MHD_Connection* connection) {
    const auto* revision = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, revision_header.data());
    const auto* archive_hash = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, archive_hash_header.data());
    if(!revision || !*revision || !archive_hash || !*archive_hash)
        return std::nullopt;
    return Preconditions{revision, archive_hash};
}

Http_JsonResponseParams invalid_json_request(std::string detail) {
    return error_response("invalid_administrator_request", std::move(detail),
                          MHD_HTTP_BAD_REQUEST);
}

Http_JsonResponseParams active_administrator_lockout() {
    return error_response(
        "active_administrator",
        "the active administrator cannot be disabled or removed; "
        "use a different administrator session",
        MHD_HTTP_CONFLICT);
}

bool is_active_managed_administrator(std::string_view administrator) {
    const auto& actor = authorized::current_actor();
    const bool password_session = actor.authentication_method == "password";
    const bool same_administrator = actor.principal == administrator;
    return password_session && same_administrator;
}

void revoke_administrator_access(std::string_view administrator) {
    const auto http_sessions =
        HttpSessions::revoke_administrator_sessions(administrator);
    const auto cli_sessions =
        revoke_administrator_cli_sessions(administrator);
    const auto cli_tickets =
        sx::admin::CliTickets::instance().revoke(administrator);

    Log::get()->events().insert(
        NOT,
        "administrator %.*s access revoked: HTTP sessions=%zu CLI sessions=%zu "
        "CLI tickets=%zu",
        static_cast<int>(administrator.size()), administrator.data(),
        http_sessions, cli_sessions, cli_tickets);
}

Http_JsonResponseParams change_response(
    const sx::admin::ChangeResult& result, std::string_view success_state,
    std::string_view administrator) {
    // Preserve Core's typed failure semantics at the HTTP boundary instead of
    // collapsing validation, conflicts and persistence failures into one code.
    if(result.ok()) {
        Http_JsonResponseParams response;
        response.response_code = MHD_HTTP_OK;
        response.content_type = "application/json";
        response.response = {
            {"state", success_state},
            {"administrator", administrator},
            {"revision", result.persistence.revision.current_id},
            {"content_hash", result.persistence.archive_hash},
            {"changed", result.changed},
            {"restart_required", CfgFactory::get()->startup_archive_pending()},
        };
        return response;
    }

    using Change = sx::admin::ChangeStatus;
    using Persistence = sx::cfg::ResourceWriteStatus;
    std::string code;
    unsigned int status = MHD_HTTP_CONFLICT;
    switch(result.status) {
        case Change::invalid_name:
            code = "invalid_administrator_name";
            status = MHD_HTTP_UNPROCESSABLE_CONTENT;
            break;
        case Change::invalid_password:
            code = "invalid_administrator_password";
            status = MHD_HTTP_UNPROCESSABLE_CONTENT;
            break;
        case Change::already_exists: code = "administrator_exists"; break;
        case Change::not_found:
            code = "administrator_not_found";
            status = MHD_HTTP_NOT_FOUND;
            break;
        case Change::last_enabled_administrator:
            code = "final_enabled_administrator";
            break;
        case Change::persistence_error:
            switch(result.persistence.status) {
                case Persistence::invalid_resource:
                    code = "administrator_config_invalid";
                    status = MHD_HTTP_UNPROCESSABLE_CONTENT;
                    break;
                case Persistence::hash_mismatch: code = "archive_hash_mismatch"; break;
                case Persistence::lease_busy: code = "write_lease_busy"; break;
                case Persistence::stale_revision: code = "stale_revision"; break;
                case Persistence::unsaved_running: code = "unsaved_running_config"; break;
                case Persistence::native_unavailable:
                    code = "native_archive_unavailable";
                    break;
                case Persistence::write_failed:
                    code = "administrator_write_failed";
                    status = MHD_HTTP_INTERNAL_SERVER_ERROR;
                    break;
                case Persistence::written:
                    code = "administrator_write_failed";
                    status = MHD_HTTP_INTERNAL_SERVER_ERROR;
                    break;
            }
            break;
        case Change::written: break;
    }

    auto response = error_response(std::move(code), result.detail, status);
    response.response["revision"] = result.persistence.revision.current_id;
    response.response["content_hash"] = result.persistence.archive_hash;
    return response;
}

template<class Request>
using ChangeGuard =
    std::function<std::optional<Http_JsonResponseParams>(const Request&)>;

template<class Request, class Parser, class Change, class Success>
Http_JsonResponseParams change_administrator(
    MHD_Connection* connection, const std::string& request, Parser parser,
    Change change, Success success, std::string_view success_state,
    ChangeGuard<Request> guard = {}) {
    // Every authenticated mutation follows the same optimistic-concurrency,
    // parsing, optional self-lockout guard, audit and session-invalidation path.
    const auto expected = preconditions(connection);
    if(!expected) {
        return error_response(
            "missing_administrator_precondition",
            "administrator changes require expected revision and archive SHA-256 headers",
            MHD_HTTP_BAD_REQUEST);
    }

    try {
        auto decoded = parser(nlohmann::json::parse(request));
        if(!decoded.request) return invalid_json_request(std::move(decoded.error));
        if(guard) {
            const auto rejection = guard(*decoded.request);
            if(rejection) return *rejection;
        }
        const auto result = change(*expected, *decoded.request);
        auto response = change_response(
            result, success_state, decoded.request->name);
        if(result.ok()) {
            const auto actor = authorized::current_actor();
            if(result.changed) success(*decoded.request);
            const auto action = std::string(success_state);
            Log::get()->events().insert(
                NOT, "administrator %s %s by %s via %s from %s changed=%s",
                decoded.request->name.c_str(), action.c_str(),
                actor.principal.c_str(), actor.authentication_method.c_str(),
                authorized::client_address(connection).c_str(),
                result.changed ? "true" : "false");
        }
        return response;
    }
    catch(const nlohmann::json::exception&) {
        return invalid_json_request("request body must be valid JSON");
    }
}

}  // namespace

Http_JsonResponseParams administrator_collection(
    MHD_Connection* connection, const std::string& method, const std::string& request) {
    if(method == "POST") {
        return change_administrator<AdministratorCreateRequest>(
            connection, request, parse_administrator_create_request,
            [](const Preconditions& expected, const AdministratorCreateRequest& decoded) {
                return CfgFactory::create_administrator(
                    expected.revision, expected.archive_hash, decoded.name, decoded.password);
            },
            [](const AdministratorCreateRequest&) {},
            "created");
    }
    if(method == "DELETE") {
        return change_administrator<AdministratorRemoveRequest>(
            connection, request, parse_administrator_remove_request,
            [](const Preconditions& expected, const AdministratorRemoveRequest& decoded) {
                return CfgFactory::remove_administrator(
                    expected.revision, expected.archive_hash, decoded.name);
            },
            [](const AdministratorRemoveRequest& decoded) {
                revoke_administrator_access(decoded.name);
            },
            "removed",
            [](const AdministratorRemoveRequest& decoded)
                -> std::optional<Http_JsonResponseParams> {
                if(is_active_managed_administrator(decoded.name))
                    return active_administrator_lockout();
                return std::nullopt;
            });
    }

    try {
        const auto guard = std::scoped_lock(CfgFactory::lock());
        const auto config = CfgFactory::administrator_config();
        const auto revision = CfgFactory::board()->revision_state();
        const auto archive = CfgFactory::get()->archive_info();
        auto administrators = nlohmann::json::array();
        for(const auto& administrator : config.administrators()) {
            administrators.push_back({
                {"name", administrator.name}, {"enabled", administrator.enabled},
            });
        }

        Http_JsonResponseParams response;
        response.response_code = MHD_HTTP_OK;
        response.content_type = "application/json";
        response.response = {
            {"state", "ready"},
            {"revision", revision.current_id},
            {"content_hash", archive.content_hash},
            {"restart_required", CfgFactory::get()->startup_archive_pending()},
            {"pam_login_available", sx::admin::pam_login_available()},
            {"administrators", std::move(administrators)},
        };
        return response;
    }
    catch(const std::exception& error) {
        return error_response("administrator_config_unavailable", error.what(),
                              MHD_HTTP_CONFLICT);
    }
}

Http_JsonResponseParams administrator_password(
    MHD_Connection* connection, const std::string&, const std::string& request) {
    return change_administrator<AdministratorPasswordRequest>(
        connection, request, parse_administrator_password_request,
        [](const Preconditions& expected, const AdministratorPasswordRequest& decoded) {
            return CfgFactory::change_administrator_password(
                expected.revision, expected.archive_hash, decoded.name, decoded.password);
        },
        [](const AdministratorPasswordRequest&) {},
        "password_changed");
}

Http_JsonResponseParams administrator_enabled(
    MHD_Connection* connection, const std::string&, const std::string& request) {
    return change_administrator<AdministratorEnabledRequest>(
        connection, request, parse_administrator_enabled_request,
        [](const Preconditions& expected, const AdministratorEnabledRequest& decoded) {
            return CfgFactory::set_administrator_enabled(
                expected.revision, expected.archive_hash, decoded.name, decoded.enabled);
        },
        [](const AdministratorEnabledRequest& decoded) {
            if(!decoded.enabled) revoke_administrator_access(decoded.name);
        },
        "enabled_changed",
        [](const AdministratorEnabledRequest& decoded)
            -> std::optional<Http_JsonResponseParams> {
            const bool disables_administrator = !decoded.enabled;
            if(disables_administrator && is_active_managed_administrator(decoded.name))
                return active_administrator_lockout();
            return std::nullopt;
        });
}

Http_JsonResponseParams administrator_enrollment(
    MHD_Connection* connection, const std::string&, const std::string& request) {
    // The high-entropy, short-lived, single-use enrollment token is the
    // authorization capability for this endpoint. Requiring an existing
    // administrator session here would make first-administrator bootstrap
    // impossible. Every other administrator change remains session
    // protected at controller registration.
    if(!authorized::gui_runtime_key(connection)) {
        return error_response(
            "gui_runtime_credential_required",
            "enrollment requires an accepted GUI runtime credential",
            MHD_HTTP_UNAUTHORIZED);
    }

    const auto expected = preconditions(connection);
    if(!expected) {
        return error_response(
            "missing_administrator_precondition",
            "enrollment requires expected revision and archive SHA-256 headers",
            MHD_HTTP_BAD_REQUEST);
    }

    try {
        auto decoded = parse_administrator_enrollment_request(
            nlohmann::json::parse(request));
        if(!decoded.request) return invalid_json_request(std::move(decoded.error));

        auto reservation = AdminEnrollmentStore::instance().reserve(
            decoded.request->enrollment_token);
        if(!reservation) {
            Log::get()->events().insert(
                WAR, "invalid, expired, or busy administrator enrollment attempt from %s",
                authorized::client_address(connection).c_str());
            return error_response(
                "invalid_enrollment_token", "enrollment token is invalid or unavailable",
                MHD_HTTP_FORBIDDEN);
        }

        const auto result = CfgFactory::create_administrator(
            expected->revision, expected->archive_hash, reservation->administrator(),
            decoded.request->password);
        auto response = change_response(
            result, "enrolled", reservation->administrator());
        if(!result.ok()) return response;

        const auto administrator = reservation->administrator();
        const bool consumed = reservation->commit();
        if(!consumed) {
            Log::get()->events().insert(
                WAR,
                "administrator %s persisted after its enrollment reservation was cleared",
                administrator.c_str());
        }
        Log::get()->events().insert(
            NOT, "administrator %s enrolled via enrollment-token from %s",
            administrator.c_str(),
            authorized::client_address(connection).c_str());
        return response;
    }
    catch(const nlohmann::json::exception&) {
        return invalid_json_request("request body must be valid JSON");
    }
}

Http_JsonResponseParams administrator_enrollment_status(
    MHD_Connection* connection, const std::string&, const std::string&) {
    if(!authorized::gui_runtime_key(connection)) {
        return error_response(
            "gui_runtime_credential_required",
            "enrollment status requires an accepted GUI runtime credential",
            MHD_HTTP_UNAUTHORIZED);
    }

    try {
        const auto guard = std::scoped_lock(CfgFactory::lock());
        const auto config = CfgFactory::administrator_config();
        const auto revision = CfgFactory::board()->revision_state();
        const auto archive = CfgFactory::get()->archive_info();

        Http_JsonResponseParams response;
        response.response_code = MHD_HTTP_OK;
        response.content_type = "application/json";
        response.response = {
            {"state", "ready"},
            {"revision", revision.current_id},
            {"content_hash", archive.content_hash},
            {"administrators_configured", !config.administrators().empty()},
            {"pam_login_available", sx::admin::pam_login_available()},
        };
        return response;
    }
    catch(const std::exception& error) {
        return error_response(
            "administrator_config_unavailable", error.what(), MHD_HTTP_CONFLICT);
    }
}

Http_JsonResponseParams administrator_cli_ticket(
    MHD_Connection*, const std::string&, const std::string&) {
    const auto actor = authorized::current_actor();
    const auto ticket = sx::admin::CliTickets::instance().issue(
        sx::comm::cli::HandoffComponent::gui,
        std::nullopt,
        {actor.principal});
    if(!ticket) {
        return error_response(
            "cli_ticket_unavailable",
            "a CLI session ticket could not be issued",
            MHD_HTTP_SERVICE_UNAVAILABLE);
    }

    Http_JsonResponseParams response;
    response.response_code = MHD_HTTP_OK;
    response.content_type = "application/json";
    response.response = {
        {"state", "ready"},
        {"ticket", *ticket},
        {"expires_in_seconds", 30},
    };
    return response;
}

}  // namespace sx::webserver
