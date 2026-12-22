#include <gtest/gtest.h>

#include <service/httpd/httpd.hpp>
#include <service/httpd/api_endpoints.hpp>
#include <service/httpd/handlers/handlers.hpp>
#include <service/httpd/login_throttle.hpp>
#include <service/httpd/wh/webhook_lease.hpp>

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <set>
#include <sys/socket.h>

namespace {

using sx::webserver::HttpSessions;
using sx::webserver::LoginThrottle;
using sx::webserver::TimedOptional;
using sx::webserver::WebhookOverrideLease;
using ServiceAuthDecision =
    sx::webserver::authorized::detail::ServiceAuthDecision;
using ServiceCredentialHeaders =
    sx::webserver::authorized::detail::ServiceCredentialHeaders;

ServiceCredentialHeaders service_headers(
    std::optional<std::string> runtime = std::nullopt,
    std::optional<std::string> authorization = std::nullopt,
    std::optional<std::string> gateway = std::nullopt) {

    return {
        std::move(runtime),
        std::move(authorization),
        std::move(gateway),
    };
}

void add_gui_bearer(
    const std::string& token,
    const bool service_bound,
    const bool standard,
    const bool administrator,
    const bool archive) {

    auto lock = std::scoped_lock(HttpSessions::lock);
    auto& session = HttpSessions::access_keys[token];
    session[HttpSessions::ATT_GUI_SERVICE_BOUND] =
        TimedOptional<std::string>(service_bound ? "1" : "0", 60);
    session[HttpSessions::ATT_STANDARD_ACCESS] =
        TimedOptional<std::string>(standard ? "1" : "0", 60);
    session[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
        TimedOptional<std::string>(administrator ? "1" : "0", 60);
    session[HttpSessions::ATT_ARCHIVE_ACCESS] =
        TimedOptional<std::string>(archive ? "1" : "0", 60);
}

std::set<int> listening_sockets() {
    std::set<int> result;
    std::error_code error;
    for(std::filesystem::directory_iterator entry("/proc/self/fd", error), end;
        not error && entry != end; entry.increment(error)) {
        auto const name = entry->path().filename().string();
        char* tail = nullptr;
        errno = 0;
        auto const value = std::strtol(name.c_str(), &tail, 10);
        if(errno or tail == name.c_str() or *tail != '\0' or value < 0) continue;

        int accepting = 0;
        socklen_t accepting_size = sizeof(accepting);
        if(::getsockopt(static_cast<int>(value), SOL_SOCKET, SO_ACCEPTCONN,
                        &accepting, &accepting_size) == 0 && accepting) {
            result.emplace(static_cast<int>(value));
        }
    }
    return result;
}

std::set<int> new_listening_sockets(std::set<int> const& before) {
    auto const after = listening_sockets();
    std::set<int> result;
    std::set_difference(after.begin(), after.end(), before.begin(), before.end(),
                        std::inserter(result, result.end()));
    return result;
}

unsigned short listening_port(int descriptor) {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    if(::getsockname(descriptor, reinterpret_cast<sockaddr*>(&address), &size) != 0)
        return 0;
    return ntohs(address.sin_port);
}

int request_status(unsigned short port) {
    const int descriptor = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if(descriptor < 0) return 0;
    timeval timeout{2, 0};
    ::setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if(::connect(descriptor, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(descriptor);
        return 0;
    }
    constexpr std::string_view request =
        "GET /missing HTTP/1.0\r\nHost: localhost\r\n\r\n";
    if(::send(descriptor, request.data(), request.size(), MSG_NOSIGNAL) !=
       static_cast<ssize_t>(request.size())) {
        ::close(descriptor);
        return 0;
    }
    std::array<char, 128> response{};
    const auto received = ::recv(descriptor, response.data(), response.size() - 1, 0);
    ::close(descriptor);
    if(received <= 0) return 0;
    int status = 0;
    return std::sscanf(response.data(), "HTTP/%*s %d", &status) == 1 ? status : 0;
}

class HttpSessionsTest : public ::testing::Test {
protected:
    void SetUp() override {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys.clear();
        HttpSessions::api_keys.clear();
        HttpSessions::gui_runtime_keys.clear();
        HttpSessions::gateway_credentials = {};
        HttpSessions::archive_keys.clear();
        HttpSessions::extend_on_access = false;
    }

    void TearDown() override {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys.clear();
        HttpSessions::api_keys.clear();
        HttpSessions::gui_runtime_keys.clear();
        HttpSessions::gateway_credentials = {};
        HttpSessions::archive_keys.clear();
        HttpSessions::extend_on_access = true;
    }
};

TEST_F(HttpSessionsTest, ExpiredValuesAreRejectedAndRemoved) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["auth"]["csrf"] = TimedOptional<std::string>("token", 0);
    }

    EXPECT_EQ(HttpSessions::table_value("auth", "csrf"), "");
    HttpSessions::cleanup();

    auto lock = std::scoped_lock(HttpSessions::lock);
    EXPECT_TRUE(HttpSessions::access_keys.empty());
}

TEST_F(HttpSessionsTest, ValidValuesAndApiKeySnapshotsRoundTrip) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["auth"]["csrf_token"] = TimedOptional<std::string>("token", 60);
    }

    EXPECT_EQ(HttpSessions::table_value("auth", "csrf_token"), "token");
    EXPECT_TRUE(HttpSessions::validate_tokens("auth", "token"));

    HttpSessions::replace_api_keys({"one", "two"});
    EXPECT_TRUE(HttpSessions::has_api_keys());
    EXPECT_TRUE(HttpSessions::has_api_key("one"));
    EXPECT_FALSE(HttpSessions::has_api_key("missing"));
    EXPECT_EQ(HttpSessions::api_keys_snapshot(),
              (std::set<std::string>{"one", "two"}));
}

TEST_F(HttpSessionsTest, InvalidCsrfDoesNotDestroyOtherwiseValidSession) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["auth"]["csrf_token"] = TimedOptional<std::string>("token", 60);
    }

    EXPECT_FALSE(HttpSessions::validate_tokens("auth", "wrong"));
    EXPECT_TRUE(HttpSessions::validate_tokens("auth", "token"));
}

TEST(HttpAuthorizationTest, EveryUnsafeMethodRequiresCsrfHeader) {
    using sx::webserver::authorized::request_requires_csrf_header;

    EXPECT_FALSE(request_requires_csrf_header("GET"));
    EXPECT_FALSE(request_requires_csrf_header("HEAD"));
    EXPECT_FALSE(request_requires_csrf_header("OPTIONS"));
    EXPECT_TRUE(request_requires_csrf_header("POST"));
    EXPECT_TRUE(request_requires_csrf_header("PUT"));
    EXPECT_TRUE(request_requires_csrf_header("PATCH"));
    EXPECT_TRUE(request_requires_csrf_header("DELETE"));
    EXPECT_TRUE(request_requires_csrf_header("CONNECT"));
}

TEST(HttpResponderTest, RecognizesEverySupportedBodyBearingMethod) {
    using lmh::request_method_accepts_body;

    EXPECT_FALSE(request_method_accepts_body("GET"));
    EXPECT_FALSE(request_method_accepts_body("HEAD"));
    EXPECT_FALSE(request_method_accepts_body("OPTIONS"));
    EXPECT_TRUE(request_method_accepts_body("POST"));
    EXPECT_TRUE(request_method_accepts_body("PUT"));
    EXPECT_TRUE(request_method_accepts_body("PATCH"));
    EXPECT_TRUE(request_method_accepts_body("DELETE"));
    EXPECT_FALSE(request_method_accepts_body("CONNECT"));
}

TEST(HttpApiEndpointRegistryTest, EveryMethodPathPairIsUniqueAndClassified) {
    using sx::webserver::api_endpoints;
    using sx::webserver::ApiEndpointId;

    std::set<std::pair<std::string_view, std::string_view>> routes;
    for(const auto& endpoint : api_endpoints) {
        EXPECT_EQ(endpoint.id, static_cast<ApiEndpointId>(routes.size()));
        EXPECT_TRUE(endpoint.path == "/cacert" || endpoint.path.substr(0, 5) == "/api/");
        EXPECT_TRUE(routes.emplace(endpoint.method, endpoint.path).second)
            << endpoint.method << ' ' << endpoint.path;
    }
    EXPECT_EQ(routes.size(), static_cast<std::size_t>(ApiEndpointId::count));
}

TEST_F(HttpSessionsTest, ApiKeyCapabilitiesRemainIndependent) {
    HttpSessions::replace_api_keys({"ordinary"});
    HttpSessions::replace_gui_runtime_keys({"management"});
    HttpSessions::replace_archive_keys({"backup"});

    EXPECT_TRUE(HttpSessions::has_standard_key("ordinary"));
    EXPECT_FALSE(HttpSessions::has_gui_runtime_key("ordinary"));
    EXPECT_FALSE(HttpSessions::has_archive_key("ordinary"));

    EXPECT_TRUE(HttpSessions::has_standard_key("management"));
    EXPECT_TRUE(HttpSessions::has_gui_runtime_key("management"));
    EXPECT_FALSE(HttpSessions::has_archive_key("management"));

    EXPECT_FALSE(HttpSessions::has_standard_key("backup"));
    EXPECT_FALSE(HttpSessions::has_gui_runtime_key("backup"));
    EXPECT_TRUE(HttpSessions::has_archive_key("backup"));
    EXPECT_TRUE(HttpSessions::has_any_key("backup"));
    EXPECT_EQ(HttpSessions::archive_keys_snapshot(),
              (std::set<std::string>{"backup"}));
}

TEST_F(HttpSessionsTest, GatewayCredentialsRemainIndependentFromRuntimeKeys) {
    HttpSessions::replace_gui_runtime_keys({"runtime-credential"});
    HttpSessions::GatewayCredentialGeneration generation;
    generation.current = "gateway-credential";
    HttpSessions::replace_gateway_credentials(std::move(generation));

    EXPECT_TRUE(HttpSessions::has_gui_runtime_key("runtime-credential"));
    EXPECT_FALSE(HttpSessions::has_gateway_key("runtime-credential"));
    EXPECT_TRUE(HttpSessions::has_gateway_key("gateway-credential"));
    EXPECT_FALSE(HttpSessions::has_gui_runtime_key("gateway-credential"));
    EXPECT_FALSE(HttpSessions::has_gateway_key("gateway-credential-extra"));
}

TEST_F(HttpSessionsTest, PreviousGatewayCredentialExpiresAtRequestTime) {
    const auto deadline = std::chrono::system_clock::now();
    HttpSessions::GatewayCredentialGeneration generation;
    generation.current = "current-gateway-credential";
    generation.previous = "previous-gateway-credential";
    generation.previous_valid_until = deadline;
    HttpSessions::replace_gateway_credentials(std::move(generation));

    EXPECT_TRUE(HttpSessions::has_gateway_key(
        "previous-gateway-credential", deadline));
    EXPECT_FALSE(HttpSessions::has_gateway_key(
        "previous-gateway-credential", deadline + std::chrono::seconds(1)));
    EXPECT_TRUE(HttpSessions::has_gateway_key(
        "current-gateway-credential", deadline + std::chrono::hours(24)));
}

TEST_F(HttpSessionsTest, ServiceCredentialPlacementMatrixIsFailClosed) {

    using sx::webserver::authorized::Access;
    using sx::webserver::authorized::detail::authorize_service_credentials;

    constexpr std::string_view runtime{"runtime-credential"};
    constexpr std::string_view bearer{"administrator-bearer"};
    constexpr std::string_view gateway{"gateway-credential"};
    HttpSessions::replace_gui_runtime_keys({std::string(runtime)});
    HttpSessions::GatewayCredentialGeneration generation;
    generation.current = gateway;
    HttpSessions::replace_gateway_credentials(std::move(generation));
    add_gui_bearer(std::string(bearer), true, true, true, false);

    struct TestCase {
        const char* name;
        ServiceCredentialHeaders headers;
        ServiceAuthDecision expected;
    };
    const std::array cases{
        TestCase{"no service credentials", service_headers(),
                 ServiceAuthDecision::direct},
        TestCase{"ordinary API key remains direct",
                 service_headers("ordinary-api-key"), ServiceAuthDecision::direct},
        TestCase{"runtime alone has no authority", service_headers(std::string(runtime)),
                 ServiceAuthDecision::denied},
        TestCase{"bearer without runtime", service_headers({}, "Bearer " + std::string(bearer)),
                 ServiceAuthDecision::denied},
        TestCase{"gateway without runtime", service_headers({}, {}, std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"valid bearer", service_headers(
                     std::string(runtime), "Bearer " + std::string(bearer)),
                 ServiceAuthDecision::bearer},
        TestCase{"valid gateway", service_headers(
                     std::string(runtime), {}, std::string(gateway)),
                 ServiceAuthDecision::gateway},
        TestCase{"bad bearer cannot fall back to gateway", service_headers(
                     std::string(runtime), "Bearer wrong", std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"valid bearer ignores invalid gateway", service_headers(
                     std::string(runtime), "Bearer " + std::string(bearer), "wrong"),
                 ServiceAuthDecision::bearer},
        TestCase{"empty authorization cannot fall back to gateway", service_headers(
                     std::string(runtime), "", std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"bearer without token cannot fall back to gateway", service_headers(
                     std::string(runtime), "Bearer ", std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"bearer scheme is strict", service_headers(
                     std::string(runtime), "bearer " + std::string(bearer),
                     std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"wrong authorization scheme cannot fall back to gateway", service_headers(
                     std::string(runtime), "Basic anything", std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"gateway token in bearer slot", service_headers(
                     std::string(runtime), "Bearer " + std::string(gateway)),
                 ServiceAuthDecision::denied},
        TestCase{"bearer token in gateway slot", service_headers(
                     std::string(runtime), {}, std::string(bearer)),
                 ServiceAuthDecision::denied},
        TestCase{"runtime and gateway slots exchanged", service_headers(
                     std::string(gateway), {}, std::string(runtime)),
                 ServiceAuthDecision::denied},
        TestCase{"empty gateway is explicitly invalid", service_headers(
                     std::string(runtime), {}, ""),
                 ServiceAuthDecision::denied},
    };

    for(const auto& test : cases) {
        SCOPED_TRACE(test.name);
        EXPECT_EQ(
            authorize_service_credentials(test.headers, Access::administrator),
            test.expected);
    }
}

TEST_F(HttpSessionsTest, BearerCapabilityMatrixMatchesEndpointAccess) {

    using sx::webserver::authorized::Access;
    using sx::webserver::authorized::detail::authorize_service_credentials;

    HttpSessions::replace_gui_runtime_keys({"runtime"});
    add_gui_bearer("admin", true, true, true, false);
    add_gui_bearer("standard", true, true, false, false);
    add_gui_bearer("unbound-admin", false, true, true, true);

    struct TestCase {
        const char* name;
        const char* bearer;
        Access access;
        ServiceAuthDecision expected;
    };
    const std::array cases{
        TestCase{"admin authenticated endpoint", "admin", Access::authenticated,
                 ServiceAuthDecision::bearer},
        TestCase{"admin standard endpoint", "admin", Access::standard,
                 ServiceAuthDecision::bearer},
        TestCase{"admin administrator endpoint", "admin", Access::administrator,
                 ServiceAuthDecision::bearer},
        TestCase{"admin lacks archive capability", "admin", Access::archive,
                 ServiceAuthDecision::denied},
        TestCase{"standard authenticated endpoint", "standard", Access::authenticated,
                 ServiceAuthDecision::bearer},
        TestCase{"standard standard endpoint", "standard", Access::standard,
                 ServiceAuthDecision::bearer},
        TestCase{"standard lacks administrator capability", "standard", Access::administrator,
                 ServiceAuthDecision::denied},
        TestCase{"standard lacks archive capability", "standard", Access::archive,
                 ServiceAuthDecision::denied},
        TestCase{"unbound bearer is rejected", "unbound-admin", Access::authenticated,
                 ServiceAuthDecision::denied},
        TestCase{"unknown bearer is rejected", "unknown", Access::authenticated,
                 ServiceAuthDecision::denied},
    };

    for(const auto& test : cases) {
        SCOPED_TRACE(test.name);
        const auto headers = service_headers(
            "runtime", "Bearer " + std::string(test.bearer));
        EXPECT_EQ(
            authorize_service_credentials(headers, test.access),
            test.expected);
    }
}

TEST_F(HttpSessionsTest, GatewayCapabilityMatrixExcludesArchiveAccess) {

    using sx::webserver::authorized::Access;
    using sx::webserver::authorized::detail::authorize_service_credentials;

    HttpSessions::replace_gui_runtime_keys({"runtime"});
    HttpSessions::GatewayCredentialGeneration generation;
    generation.current = "gateway";
    HttpSessions::replace_gateway_credentials(std::move(generation));
    const auto headers = service_headers("runtime", {}, "gateway");

    EXPECT_EQ(authorize_service_credentials(headers, Access::authenticated),
              ServiceAuthDecision::gateway);
    EXPECT_EQ(authorize_service_credentials(headers, Access::standard),
              ServiceAuthDecision::gateway);
    EXPECT_EQ(authorize_service_credentials(headers, Access::administrator),
              ServiceAuthDecision::gateway);
    EXPECT_EQ(authorize_service_credentials(headers, Access::archive),
              ServiceAuthDecision::denied);
}

TEST_F(HttpSessionsTest, StandardSessionCapabilityIsExplicit) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        auto& ordinary = HttpSessions::access_keys["ordinary"];
        ordinary["csrf_token"] = TimedOptional<std::string>("ordinary-csrf", 60);
        ordinary[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("1", 60);

        auto& archive = HttpSessions::access_keys["archive"];
        archive["csrf_token"] = TimedOptional<std::string>("archive-csrf", 60);
        archive[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("0", 60);
        archive[HttpSessions::ATT_ARCHIVE_ACCESS] =
            TimedOptional<std::string>("1", 60);
    }

    EXPECT_TRUE(HttpSessions::validate_standard_tokens("ordinary", "ordinary-csrf"));
    EXPECT_FALSE(HttpSessions::validate_archive_tokens("ordinary", "ordinary-csrf"));
    EXPECT_FALSE(HttpSessions::validate_standard_tokens("archive", "archive-csrf"));
    EXPECT_TRUE(HttpSessions::validate_archive_tokens("archive", "archive-csrf"));
}

TEST_F(HttpSessionsTest, ArchiveCapabilityRequiresValidCsrfAndExplicitGrant) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["ordinary"]["csrf_token"] =
            TimedOptional<std::string>("ordinary-csrf", 60);
        HttpSessions::access_keys["ordinary"]["archive_access"] =
            TimedOptional<std::string>("0", 60);
        HttpSessions::access_keys["archive"]["csrf_token"] =
            TimedOptional<std::string>("archive-csrf", 60);
        HttpSessions::access_keys["archive"]["archive_access"] =
            TimedOptional<std::string>("1", 60);
    }

    EXPECT_FALSE(HttpSessions::validate_archive_tokens(
        "ordinary", "ordinary-csrf"));
    EXPECT_FALSE(HttpSessions::validate_archive_tokens(
        "archive", "wrong-csrf"));
    EXPECT_TRUE(HttpSessions::validate_archive_tokens(
        "archive", "archive-csrf"));
}

TEST_F(HttpSessionsTest, AdministratorCapabilityIsIndependentFromOrdinaryAccess) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["ordinary"]["csrf_token"] =
            TimedOptional<std::string>("ordinary-csrf", 60);
        HttpSessions::access_keys["ordinary"]["administrator_access"] =
            TimedOptional<std::string>("0", 60);
        HttpSessions::access_keys["administrator"]["csrf_token"] =
            TimedOptional<std::string>("administrator-csrf", 60);
        HttpSessions::access_keys["administrator"]["administrator_access"] =
            TimedOptional<std::string>("1", 60);
    }

    EXPECT_FALSE(HttpSessions::validate_admin_tokens(
        "ordinary", "ordinary-csrf"));
    EXPECT_FALSE(HttpSessions::validate_admin_tokens(
        "administrator", "wrong-csrf"));
    EXPECT_TRUE(HttpSessions::validate_admin_tokens(
        "administrator", "administrator-csrf"));
}

TEST_F(HttpSessionsTest, GuiBearerRequiresServiceBindingAndRequestedCapabilities) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        auto& bound = HttpSessions::access_keys["bound"];
        bound[HttpSessions::ATT_GUI_SERVICE_BOUND] =
            TimedOptional<std::string>("1", 60);
        bound[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("1", 60);
        bound[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional<std::string>("1", 60);
        bound[HttpSessions::ATT_ARCHIVE_ACCESS] =
            TimedOptional<std::string>("1", 60);

        auto& browser = HttpSessions::access_keys["browser"];
        browser[HttpSessions::ATT_GUI_SERVICE_BOUND] =
            TimedOptional<std::string>("0", 60);
        browser[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("1", 60);
        browser[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional<std::string>("1", 60);

        auto& standard_only = HttpSessions::access_keys["standard-only"];
        standard_only[HttpSessions::ATT_GUI_SERVICE_BOUND] =
            TimedOptional<std::string>("1", 60);
        standard_only[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("1", 60);
        standard_only[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional<std::string>("0", 60);
        standard_only[HttpSessions::ATT_ARCHIVE_ACCESS] =
            TimedOptional<std::string>("0", 60);
    }

    HttpSessions::AccessCapabilities authenticated;
    EXPECT_TRUE(HttpSessions::validate_gui_bearer("bound", authenticated));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer("browser", authenticated));

    HttpSessions::AccessCapabilities standard;
    standard.standard = true;
    EXPECT_TRUE(HttpSessions::validate_gui_bearer("bound", standard));
    EXPECT_TRUE(HttpSessions::validate_gui_bearer("standard-only", standard));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer("browser", standard));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer("missing", standard));

    HttpSessions::AccessCapabilities administrator;
    administrator.standard = true;
    administrator.administrator = true;
    EXPECT_TRUE(HttpSessions::validate_gui_bearer("bound", administrator));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer(
        "standard-only", administrator));

    HttpSessions::AccessCapabilities archive;
    archive.archive = true;
    EXPECT_TRUE(HttpSessions::validate_gui_bearer("bound", archive));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer("browser", archive));
    EXPECT_FALSE(HttpSessions::validate_gui_bearer("standard-only", archive));
}

TEST_F(HttpSessionsTest, RevokesOnlySessionsForSelectedManagedAdministrator) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["alice-one"][HttpSessions::ATT_ADMINISTRATOR_NAME] =
            TimedOptional<std::string>("alice", 60);
        HttpSessions::access_keys["alice-two"][HttpSessions::ATT_ADMINISTRATOR_NAME] =
            TimedOptional<std::string>("alice", 60);
        HttpSessions::access_keys["bob"][HttpSessions::ATT_ADMINISTRATOR_NAME] =
            TimedOptional<std::string>("bob", 60);
        HttpSessions::access_keys["pam-or-boot"]["administrator_access"] =
            TimedOptional<std::string>("1", 60);
    }

    EXPECT_EQ(HttpSessions::revoke_administrator_sessions("alice"), 2U);

    auto lock = std::scoped_lock(HttpSessions::lock);
    EXPECT_EQ(HttpSessions::access_keys.find("alice-one"),
              HttpSessions::access_keys.end());
    EXPECT_EQ(HttpSessions::access_keys.find("alice-two"),
              HttpSessions::access_keys.end());
    EXPECT_NE(HttpSessions::access_keys.find("bob"), HttpSessions::access_keys.end());
    EXPECT_NE(HttpSessions::access_keys.find("pam-or-boot"),
              HttpSessions::access_keys.end());
}

TEST_F(HttpSessionsTest, DiagnosesAndRevokesManagedAndPamAdministratorSessions) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        auto& managed = HttpSessions::access_keys["managed-secret"];
        managed[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional<std::string>("1", 60);
        managed[HttpSessions::ATT_ADMINISTRATOR_NAME] =
            TimedOptional<std::string>("alice", 60);
        managed[HttpSessions::ATT_PRINCIPAL] =
            TimedOptional<std::string>("alice", 60);
        managed[HttpSessions::ATT_AUTHENTICATION_METHOD] =
            TimedOptional<std::string>("password", 60);
        managed[HttpSessions::ATT_CSRF_TOKEN] =
            TimedOptional<std::string>("managed-csrf-secret", 60);

        auto& pam = HttpSessions::access_keys["pam-secret"];
        pam[HttpSessions::ATT_ADMINISTRATOR_ACCESS] =
            TimedOptional<std::string>("1", 60);
        pam[HttpSessions::ATT_PRINCIPAL] =
            TimedOptional<std::string>("operator", 60);
        pam[HttpSessions::ATT_AUTHENTICATION_METHOD] =
            TimedOptional<std::string>("pam", 60);
        pam[HttpSessions::ATT_CSRF_TOKEN] =
            TimedOptional<std::string>("pam-csrf-secret", 60);

        auto& ordinary = HttpSessions::access_keys["ordinary-secret"];
        ordinary[HttpSessions::ATT_STANDARD_ACCESS] =
            TimedOptional<std::string>("1", 60);
    }

    const auto sessions = HttpSessions::administrator_sessions();
    ASSERT_EQ(sessions.size(), 2U);
    const auto pam_session = std::find_if(
        sessions.begin(), sessions.end(), [](const auto& session) {
            return session.administrator == "operator";
        });
    const auto managed_session = std::find_if(
        sessions.begin(), sessions.end(), [](const auto& session) {
            return session.administrator == "alice";
        });
    ASSERT_NE(pam_session, sessions.end());
    ASSERT_NE(managed_session, sessions.end());
    EXPECT_EQ(pam_session->authentication_method, "pam");
    EXPECT_FALSE(pam_session->managed);
    EXPECT_EQ(managed_session->authentication_method, "password");
    EXPECT_TRUE(managed_session->managed);

    EXPECT_EQ(
        HttpSessions::revoke_administrator_identity_sessions("operator"), 1U);
    EXPECT_EQ(
        HttpSessions::revoke_administrator_identity_sessions("alice"), 1U);

    auto lock = std::scoped_lock(HttpSessions::lock);
    EXPECT_EQ(HttpSessions::access_keys.size(), 1U);
    EXPECT_NE(HttpSessions::access_keys.find("ordinary-secret"),
              HttpSessions::access_keys.end());
}

TEST_F(HttpSessionsTest, CarriesAuthenticatedActorOnlyInsideResponderScope) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        auto& session = HttpSessions::access_keys["managed-session"];
        session[HttpSessions::ATT_PRINCIPAL] =
            TimedOptional<std::string>("alice", 60);
        session[HttpSessions::ATT_AUTHENTICATION_METHOD] =
            TimedOptional<std::string>("password", 60);
    }

    const auto actor = sx::webserver::authorized::session_actor("managed-session");
    EXPECT_EQ(actor.principal, "alice");
    EXPECT_EQ(actor.authentication_method, "password");
    EXPECT_EQ(sx::webserver::authorized::current_actor().principal, "<unknown>");

    {
        const sx::webserver::authorized::ActorScope scope(actor);
        EXPECT_EQ(sx::webserver::authorized::current_actor().principal, "alice");
        EXPECT_EQ(
            sx::webserver::authorized::current_actor().authentication_method,
            "password");
        {
            const sx::webserver::authorized::ActorScope nested(
                sx::webserver::authorized::api_key_actor());
            EXPECT_EQ(
                sx::webserver::authorized::current_actor().principal,
                "api-key");
        }
        EXPECT_EQ(sx::webserver::authorized::current_actor().principal, "alice");
    }
    EXPECT_EQ(sx::webserver::authorized::current_actor().principal, "<unknown>");
}

TEST_F(HttpSessionsTest, DescribesCredentialSessionsWithoutLoggingTheirSecret) {
    const auto session = sx::webserver::authorized::session_actor("missing-secret");
    EXPECT_EQ(session.principal, "authenticated-session");
    EXPECT_EQ(session.authentication_method, "session");

    const auto api_key = sx::webserver::authorized::api_key_actor();
    EXPECT_EQ(api_key.principal, "api-key");
    EXPECT_EQ(api_key.authentication_method, "api_key");
}

TEST_F(HttpSessionsTest, RevokesOneExplicitSessionWithoutTouchingOthers) {
    {
        auto lock = std::scoped_lock(HttpSessions::lock);
        HttpSessions::access_keys["current"]["csrf_token"] =
            TimedOptional<std::string>("current-csrf", 60);
        HttpSessions::access_keys["other"]["csrf_token"] =
            TimedOptional<std::string>("other-csrf", 60);
    }

    EXPECT_TRUE(HttpSessions::revoke_session("current"));
    EXPECT_FALSE(HttpSessions::revoke_session("current"));
    EXPECT_FALSE(HttpSessions::revoke_session(""));
    EXPECT_TRUE(HttpSessions::validate_tokens("other", "other-csrf"));
}

TEST_F(HttpSessionsTest, ArchiveKeyLoadsOnceFromEnvironmentAndIsRemoved) {
    const std::string secret(32, 'a');
    ASSERT_EQ(::setenv("SMITHPROXY_ARCHIVE_API_KEY", secret.c_str(), 1), 0);

    EXPECT_TRUE(HttpSessions::load_archive_key_from_environment());
    EXPECT_EQ(::getenv("SMITHPROXY_ARCHIVE_API_KEY"), nullptr);
    EXPECT_TRUE(HttpSessions::has_archive_key(secret));
    EXPECT_FALSE(HttpSessions::has_standard_key(secret));
    EXPECT_FALSE(HttpSessions::has_gui_runtime_key(secret));
}

TEST_F(HttpSessionsTest, ShortArchiveEnvironmentKeyIsRejectedAndRemoved) {
    ASSERT_EQ(::setenv("SMITHPROXY_ARCHIVE_API_KEY", "too-short", 1), 0);

    EXPECT_FALSE(HttpSessions::load_archive_key_from_environment());
    EXPECT_EQ(::getenv("SMITHPROXY_ARCHIVE_API_KEY"), nullptr);
    EXPECT_TRUE(HttpSessions::archive_keys_snapshot().empty());
}

TEST_F(HttpSessionsTest, GeneratedTokensAreNonEmptyAndIndependent) {
    auto const auth = HttpSessions::generate_auth_token();
    auto const csrf = HttpSessions::generate_csrf_token();

    EXPECT_EQ(auth.size(), 32U);
    EXPECT_EQ(csrf.size(), 32U);
    EXPECT_NE(auth, csrf);
}

class LoginThrottleTest : public testing::Test {
protected:
    void SetUp() override { LoginThrottle::instance().clear(); }
    void TearDown() override { LoginThrottle::instance().clear(); }
};

TEST_F(LoginThrottleTest, LimitsOnePrincipalAndResetsAfterTheWindow) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t attempt = 0; attempt < LoginThrottle::principal_attempt_limit;
        ++attempt) {
        EXPECT_TRUE(throttle.permit("192.0.2.1", "alice", 1000).allowed);
    }

    const auto denied = throttle.permit("192.0.2.1", "alice", 1000);
    EXPECT_FALSE(denied.allowed);
    EXPECT_EQ(denied.retry_after_seconds, LoginThrottle::window_seconds);
    EXPECT_TRUE(throttle.permit("192.0.2.1", "alice", 1060).allowed);
}

TEST_F(LoginThrottleTest, DoesNotLockAPrincipalOutFromAnotherSource) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t attempt = 0; attempt < LoginThrottle::principal_attempt_limit;
        ++attempt) {
        EXPECT_TRUE(throttle.permit("192.0.2.10", "alice", 1500).allowed);
    }

    EXPECT_FALSE(throttle.permit("192.0.2.10", "alice", 1500).allowed);
    EXPECT_TRUE(throttle.permit("192.0.2.11", "alice", 1500).allowed);
}

TEST_F(LoginThrottleTest, LimitsRotatingPrincipalsFromOneSource) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t attempt = 0; attempt < LoginThrottle::source_attempt_limit;
        ++attempt) {
        EXPECT_TRUE(throttle.permit(
            "192.0.2.2", "user-" + std::to_string(attempt), 2000).allowed);
    }

    const auto denied = throttle.permit("192.0.2.2", "another-user", 2000);
    EXPECT_FALSE(denied.allowed);
    EXPECT_EQ(denied.retry_after_seconds, LoginThrottle::window_seconds);
}

TEST_F(LoginThrottleTest, SuccessfulPrincipalDoesNotResetSourceCpuBudget) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t attempt = 0; attempt < LoginThrottle::principal_attempt_limit;
        ++attempt) {
        EXPECT_TRUE(throttle.permit("192.0.2.3", "alice", 3000).allowed);
    }
    throttle.record_success("192.0.2.3", "alice");

    EXPECT_TRUE(throttle.permit("192.0.2.3", "alice", 3000).allowed);
    const auto counts = throttle.entry_counts(3000);
    EXPECT_EQ(counts.first, 1U);
    EXPECT_EQ(counts.second, 1U);
}

TEST_F(LoginThrottleTest, BoundsRuntimeStateUnderHostileIdentifiers) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t index = 0; index < LoginThrottle::capacity + 50U; ++index) {
        throttle.permit(
            "source-" + std::to_string(index),
            "principal-" + std::to_string(index), 4000);
    }

    const auto counts = throttle.entry_counts(4000);
    EXPECT_EQ(counts.first, LoginThrottle::capacity);
    EXPECT_EQ(counts.second, LoginThrottle::capacity);
}

TEST_F(LoginThrottleTest, CollapsesOversizedSourceIdentifiersIntoOneBudget) {
    auto& throttle = LoginThrottle::instance();
    for(std::size_t attempt = 0; attempt < LoginThrottle::source_attempt_limit;
        ++attempt) {
        auto source = std::string(LoginThrottle::maximum_source_key_bytes + 1U, 'a');
        source += std::to_string(attempt);
        EXPECT_TRUE(throttle.permit(
            source, "principal-" + std::to_string(attempt), 5000).allowed);
    }

    const auto denied = throttle.permit(
        std::string(LoginThrottle::maximum_source_key_bytes + 2U, 'b'),
        "another-principal", 5000);
    EXPECT_FALSE(denied.allowed);
    EXPECT_EQ(denied.retry_after_seconds, LoginThrottle::window_seconds);
}

TEST(WebhookOverrideLeaseTest, OwnerCanRenewAndAnotherOwnerCannotReplace) {
    WebhookOverrideLease lease;
    auto acquired = lease.acquire_or_renew("http://first", false, 60, {}, "owner-a", 1000);
    EXPECT_EQ(acquired.outcome, WebhookOverrideLease::Outcome::acquired);
    EXPECT_EQ(acquired.lease_id, "owner-a");
    EXPECT_EQ(acquired.expires_at, 1060);

    auto conflict = lease.acquire_or_renew("http://second", true, 60, {}, "owner-b", 1001);
    EXPECT_EQ(conflict.outcome, WebhookOverrideLease::Outcome::conflict);
    EXPECT_EQ(lease.target(1001).url, "http://first");

    auto renewed = lease.acquire_or_renew("http://renewed", true, 30, "owner-a", {}, 1020);
    EXPECT_EQ(renewed.outcome, WebhookOverrideLease::Outcome::renewed);
    EXPECT_EQ(renewed.expires_at, 1050);
    EXPECT_EQ(lease.target(1020).url, "http://renewed");
}

TEST(WebhookOverrideLeaseTest, ExpiryAllowsNewOwnerAndReleaseChecksOwnership) {
    WebhookOverrideLease lease;
    lease.acquire_or_renew("http://first", true, 10, {}, "owner-a", 1000);

    auto acquired = lease.acquire_or_renew("http://second", false, 999, {}, "owner-b", 1010);
    EXPECT_EQ(acquired.outcome, WebhookOverrideLease::Outcome::acquired);
    EXPECT_EQ(acquired.expires_at, 1310); // TTL is capped at five minutes.

    EXPECT_EQ(lease.release("owner-a", 1011).outcome, WebhookOverrideLease::Outcome::conflict);
    EXPECT_TRUE(lease.target(1011).active);
    EXPECT_EQ(lease.release("owner-b", 1011).outcome, WebhookOverrideLease::Outcome::released);
    EXPECT_FALSE(lease.target(1011).active);

    lease.acquire_or_renew("http://third", true, 10, {}, "owner-c", 2000);
    auto reacquired = lease.acquire_or_renew("http://fourth", true, 10, "owner-c", "owner-d", 2010);
    EXPECT_EQ(reacquired.outcome, WebhookOverrideLease::Outcome::acquired);
    EXPECT_EQ(reacquired.lease_id, "owner-d");
}

TEST(WebhookOverrideLeaseTest, RejectsIncompleteAcquisitionAndClampsShortTtl) {
    WebhookOverrideLease lease;
    EXPECT_EQ(lease.release("nobody", 1000).outcome, WebhookOverrideLease::Outcome::absent);
    EXPECT_EQ(lease.acquire_or_renew({}, true, 60, {}, "owner", 1000).outcome,
              WebhookOverrideLease::Outcome::invalid);
    EXPECT_EQ(lease.acquire_or_renew("http://first", true, 1, {}, "owner", 1000).expires_at,
              1010);
}
TEST(HttpResponderTest, AccumulatesBinaryPostChunksAndBoundsTheBody) {
    unsigned calls = 0;
    std::string received;
    auto callback = [&](MHD_Connection*, std::string const&, std::string const& body) {
        ++calls;
        received = body;
        sx::webserver::Http_JsonResponseParams result;
        result.response_code = 200;
        result.response = {{"ok", true}};
        return result;
    };
    sx::webserver::Http_Responder responder("POST", "/upload", callback);

    void* state = new lmh::ConnectionState(responder);
    std::stringstream response;
    const char first[] = {'a', '\0', 'b'};
    std::size_t first_size = sizeof(first);
    auto pending = responder.createResponse(nullptr, "/upload", "POST", first,
                                            &first_size, &state, response);
    EXPECT_EQ(pending.response_code, MHD_YES);
    EXPECT_EQ(first_size, 0U);
    EXPECT_EQ(calls, 0U);

    const char second[] = {'c', 'd'};
    std::size_t second_size = sizeof(second);
    responder.createResponse(nullptr, "/upload", "POST", second,
                             &second_size, &state, response);
    EXPECT_EQ(calls, 0U);

    std::size_t complete_size = 0;
    auto complete = responder.createResponse(nullptr, "/upload", "POST", nullptr,
                                             &complete_size, &state, response);
    EXPECT_EQ(complete.response_code, 200);
    EXPECT_EQ(calls, 1U);
    EXPECT_EQ(received, std::string(first, sizeof(first)) + std::string(second, sizeof(second)));
    delete static_cast<lmh::ConnectionState*>(state);

    calls = 0;
    state = new lmh::ConnectionState(responder);
    std::string oversized(8U * 1024U * 1024U + 1U, 'x');
    std::size_t oversized_size = oversized.size();
    responder.createResponse(nullptr, "/upload", "POST", oversized.data(),
                             &oversized_size, &state, response);
    complete_size = 0;
    auto rejected = responder.createResponse(nullptr, "/upload", "POST", nullptr,
                                             &complete_size, &state, response);
    EXPECT_EQ(rejected.response_code, 413);
    EXPECT_EQ(calls, 0U);
    delete static_cast<lmh::ConnectionState*>(state);
}


TEST(HttpDaemonLifecycle, ListenerIsCloseOnExecAndCanRestart) {
    auto const before = listening_sockets();
    lmh::WebServer server(0);
    server.options().bind_loopback = true;

    server.start_daemon();
    ASSERT_TRUE(server.is_daemon_alive());
    auto first = new_listening_sockets(before);
    ASSERT_EQ(first.size(), 1U);
    EXPECT_NE(::fcntl(*first.begin(), F_GETFD) & FD_CLOEXEC, 0);

    server.stop_daemon();
    EXPECT_FALSE(server.is_daemon_alive());
    EXPECT_TRUE(new_listening_sockets(before).empty());

    server.start_daemon();
    ASSERT_TRUE(server.is_daemon_alive());
    auto second = new_listening_sockets(before);
    ASSERT_EQ(second.size(), 1U);
    EXPECT_NE(::fcntl(*second.begin(), F_GETFD) & FD_CLOEXEC, 0);
    server.stop_daemon();
}

TEST(HttpDaemonLifecycle, RepeatedEmptyErrorResponsesRemainUsable) {
    auto const before = listening_sockets();
    lmh::WebServer missing(0);
    missing.options().bind_loopback = true;
    missing.start_daemon();
    auto listener = new_listening_sockets(before);
    ASSERT_EQ(listener.size(), 1U);
    const auto missing_port = listening_port(*listener.begin());
    ASSERT_NE(missing_port, 0U);
    for(int i = 0; i < 64; ++i) EXPECT_EQ(request_status(missing_port), 404);
    missing.stop_daemon();

    lmh::WebServer forbidden(0);
    forbidden.options().bind_loopback = true;
    forbidden.options().allowed_ips = {"192.0.2.1"};
    forbidden.start_daemon();
    listener = new_listening_sockets(before);
    ASSERT_EQ(listener.size(), 1U);
    const auto forbidden_port = listening_port(*listener.begin());
    ASSERT_NE(forbidden_port, 0U);
    for(int i = 0; i < 64; ++i) EXPECT_EQ(request_status(forbidden_port), 403);
    forbidden.stop_daemon();
}


} // namespace
