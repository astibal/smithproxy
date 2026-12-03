#include <service/admin/auth_socket.hpp>
#include <service/admin/auth_challenges.hpp>
#include <service/admin/cli_tickets.hpp>
#include <service/httpd/admin_enrollment.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace {

class AdminAuthSocketTest : public ::testing::Test {
protected:
    void SetUp() override {
        auto pattern = (std::filesystem::temp_directory_path() /
                        "smithproxy-admin-auth-XXXXXX").string();
        auto buffer = std::vector<char>(pattern.begin(), pattern.end());
        buffer.push_back('\0');
        const auto* created = ::mkdtemp(buffer.data());
        ASSERT_NE(created, nullptr);
        directory_ = created;
        socket_path_ = directory_ / "auth.sock";
        sx::webserver::AdminEnrollmentStore::instance().clear();
    }

    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(directory_, error);
        sx::webserver::AdminEnrollmentStore::instance().clear();
    }

    nlohmann::json exchange_payload(const std::string& payload) const {
        const int descriptor = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        EXPECT_GE(descriptor, 0);
        if(descriptor < 0) return {};

        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        const auto path = socket_path_.string();
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
        const auto address_size = static_cast<socklen_t>(
            offsetof(sockaddr_un, sun_path) + path.size() + 1U);
        EXPECT_EQ(::connect(
            descriptor, reinterpret_cast<const sockaddr*>(&address), address_size), 0);

        EXPECT_EQ(::send(descriptor, payload.data(), payload.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(payload.size()));
        std::array<char, 4096> response {};
        const auto received = ::recv(descriptor, response.data(), response.size(), 0);
        EXPECT_GT(received, 0);
        ::close(descriptor);
        if(received <= 0) return {};
        return nlohmann::json::parse(response.data(), response.data() + received);
    }

    nlohmann::json exchange(const nlohmann::json& request) const {
        return exchange_payload(request.dump());
    }

    std::filesystem::path directory_;
    std::filesystem::path socket_path_;
};

TEST_F(AdminAuthSocketTest, NegotiatesPasswordOrInteractiveForNamedEnrollment) {
    sx::admin::AuthSocket server(
        socket_path_,
        [](std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{sx::admin::LoginStatus::rejected, {}, {}, false};
        });
    ASSERT_TRUE(server.start());

    const auto request = [](std::string username) {
        return nlohmann::json{
            {"version", 1},
            {"operation", "authentication_methods"},
            {"purpose", "cli"},
            {"username", std::move(username)},
        };
    };

    EXPECT_EQ(exchange(request("alice"))["methods"], nlohmann::json::array({"password"}));

    auto& enrollment = sx::webserver::AdminEnrollmentStore::instance();
    const auto issued = enrollment.issue("alice");
    ASSERT_TRUE(issued);
    EXPECT_EQ(
        exchange(request("alice"))["methods"],
        nlohmann::json::array({"keyboard-interactive"}));
    EXPECT_EQ(exchange(request("bob"))["methods"], nlohmann::json::array({"password"}));

    EXPECT_EQ(enrollment.consume(issued->token), "alice");
    EXPECT_EQ(exchange(request("alice"))["methods"], nlohmann::json::array({"password"}));
}

TEST(AdminAuthChallengesTest, BindsTicketToPeerAndConsumesItOnce) {
    auto& challenges = sx::admin::AuthChallenges::instance();
    challenges.clear();
    const auto now = sx::admin::AuthChallenges::Clock::now();
    const uid_t owner = 1001;
    const auto ticket = challenges.issue(
        owner, {"ssh:192.0.2.1", "alice", "enrollment"}, now);
    ASSERT_TRUE(ticket);

    EXPECT_FALSE(challenges.consume(*ticket, owner + 1, now));
    const auto context = challenges.consume(*ticket, owner, now);
    ASSERT_TRUE(context);
    EXPECT_EQ(context->username, "alice");
    EXPECT_EQ(context->kind, "enrollment");
    EXPECT_FALSE(challenges.consume(*ticket, owner, now));
}

TEST(AdminAuthChallengesTest, RejectsExpiredTicket) {
    auto& challenges = sx::admin::AuthChallenges::instance();
    challenges.clear();
    const auto issued_at = sx::admin::AuthChallenges::Clock::now();
    const auto ticket = challenges.issue(
        1001, {"ssh:192.0.2.1", "alice", "enrollment"}, issued_at);
    ASSERT_TRUE(ticket);

    EXPECT_FALSE(challenges.consume(
        *ticket, 1001, issued_at + std::chrono::minutes(3)));
}

TEST_F(AdminAuthSocketTest, ExchangesVersionedJsonWithoutExposingCredentials) {
    std::string observed_source;
    std::string observed_username;
    std::string observed_password;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](const std::string_view source,
            const std::string_view username,
            const std::string_view password) {
            observed_source = source;
            observed_username = username;
            observed_password = password;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                "alice",
                "password",
                true,
            };
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", "correct horse battery staple"},
    });

    EXPECT_EQ(response["version"], 1);
    EXPECT_EQ(response["status"], "accepted");
    EXPECT_EQ(response["identity"], "alice");
    EXPECT_EQ(response["authentication_method"], "password");
    EXPECT_EQ(response.dump().find("correct horse battery staple"), std::string::npos);
    EXPECT_EQ(observed_username, "alice");
    EXPECT_EQ(observed_password, "correct horse battery staple");
    EXPECT_EQ(observed_source, "unix:uid=" + std::to_string(::geteuid()));

    server.stop();
    EXPECT_FALSE(std::filesystem::exists(socket_path_));
}

TEST_F(AdminAuthSocketTest, BindsOneShotChallengeToCoreSelectedIdentity) {
    sx::admin::AuthChallenges::instance().clear();
    std::string answered_source;
    std::string answered_username;
    std::string answered_kind;
    sx::admin::AuthSocket server(
        socket_path_,
        [](std::string_view, std::string_view, std::string_view password) {
            if(!password.empty()) {
                return sx::admin::LoginResult{
                    sx::admin::LoginStatus::rejected, {}, {}, false};
            }
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::challenge_required,
                {},
                {},
                false,
                0,
                sx::admin::AuthenticationChallenge{
                    "enrollment",
                    {
                        {"enrollment_token", "Enrollment token:", false},
                        {"new_password", "New password:", false},
                        {"confirmation", "Confirm new password:", false},
                    },
                },
            };
        },
        {},
        [&](std::string_view source,
            std::string_view username,
            std::string_view kind,
            const std::map<std::string, std::string>& answers) {
            answered_source = source;
            answered_username = username;
            answered_kind = kind;
            const bool accepted = answers.at("enrollment_token") == "token" &&
                answers.at("new_password") == "new-password" &&
                answers.at("confirmation") == "new-password";
            return sx::admin::LoginResult{
                accepted ? sx::admin::LoginStatus::accepted
                         : sx::admin::LoginStatus::rejected,
                accepted ? "alice" : "",
                accepted ? "enrollment" : "",
                accepted,
            };
        });
    ASSERT_TRUE(server.start());

    const auto challenge = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"username", "alice"},
        {"password", ""},
    });
    ASSERT_EQ(challenge.at("status"), "challenge_required");
    ASSERT_EQ(challenge.at("challenge").at("kind"), "enrollment");
    ASSERT_EQ(challenge.at("challenge").at("prompts").size(), 3U);
    const auto challenge_ticket =
        challenge.at("challenge").at("ticket").get<std::string>();

    const nlohmann::json answer{
        {"version", 1},
        {"operation", "answer_challenge"},
        {"purpose", "cli"},
        {"challenge_ticket", challenge_ticket},
        {"answers", {
            {"enrollment_token", "token"},
            {"new_password", "new-password"},
            {"confirmation", "new-password"},
        }},
    };
    const auto accepted = exchange(answer);
    EXPECT_EQ(accepted.at("status"), "accepted");
    EXPECT_TRUE(accepted.contains("cli_ticket"));
    EXPECT_EQ(answered_username, "alice");
    EXPECT_EQ(answered_kind, "enrollment");
    EXPECT_NE(answered_source.find("unix:uid="), std::string::npos);

    const auto replay = exchange(answer);
    EXPECT_EQ(replay.at("status"), "rejected");
    sx::admin::AuthChallenges::instance().clear();
}

TEST_F(AdminAuthSocketTest, AddsValidatedSshPeerAddressToLocalSource) {
    std::string observed_source;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](const std::string_view source, std::string_view, std::string_view) {
            observed_source = source;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted, "alice", "password", true};
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"username", "alice"},
        {"password", "password"},
        {"source", {{"transport", "ssh"}, {"remote_address", "192.0.2.15"}}},
    });

    EXPECT_EQ(response["status"], "accepted");
    EXPECT_EQ(
        observed_source,
        "ssh:192.0.2.15|unix:uid=" + std::to_string(::geteuid()));
}

TEST_F(AdminAuthSocketTest, RejectsInvalidSshPeerAddressWithoutAuthentication) {
    std::size_t authentication_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](std::string_view, std::string_view, std::string_view) {
            ++authentication_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted, "alice", "password", true};
        });
    ASSERT_TRUE(server.start());

    const std::vector<nlohmann::json> invalid_sources = {
        {{"transport", "http"}, {"remote_address", "192.0.2.15"}},
        {{"transport", "ssh"}},
        {{"transport", "ssh"}, {"remote_address", 15}},
        {{"transport", "ssh"}, {"remote_address", "192.0.2.15"}, {"extra", true}},
        {{"transport", "ssh"}, {"remote_address", "not-an-ip"}},
        {{"transport", "ssh"}, {"remote_address", " 192.0.2.15"}},
        {{"transport", "ssh"}, {"remote_address", "192.0.2.15:22"}},
        {{"transport", "ssh"}, {"remote_address", "2001:db8::g"}},
    };

    for(const auto& source : invalid_sources) {
        const auto response = exchange({
            {"version", 1},
            {"operation", "authenticate"},
            {"purpose", "cli"},
            {"username", "alice"},
            {"password", "password"},
            {"source", source},
        });

        EXPECT_EQ(response["status"], "invalid_request") << source.dump();
    }

    EXPECT_EQ(authentication_calls, 0U);
}

TEST_F(AdminAuthSocketTest, RejectsUnknownAndOversizedRequestsWithoutAuthentication) {
    std::size_t authentication_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](std::string_view, std::string_view, std::string_view) {
            ++authentication_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted, {}, {}, false, 0};
        });
    ASSERT_TRUE(server.start());

    const auto wrong_version = exchange({
        {"version", 2},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", "password"},
    });
    EXPECT_EQ(wrong_version["status"], "invalid_request");

    const auto unknown_operation = exchange({
        {"version", 1},
        {"operation", "change_password"},
        {"username", "alice"},
        {"password", "password"},
    });
    EXPECT_EQ(unknown_operation["status"], "invalid_request");

    const auto oversized_username = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", std::string(256U, 'a')},
        {"password", "password"},
    });
    EXPECT_EQ(oversized_username["status"], "invalid_request");

    const auto oversized_packet = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", std::string(5000U, 'p')},
    });
    EXPECT_EQ(oversized_packet["status"], "invalid_request");
    EXPECT_EQ(authentication_calls, 0U);
    EXPECT_EQ(server.invalid_requests(), 4U);
}

TEST_F(AdminAuthSocketTest, RejectsMalformedAndIncompleteJsonWithoutAuthentication) {
    std::size_t authentication_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](std::string_view, std::string_view, std::string_view) {
            ++authentication_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted, {}, {}, false, 0};
        });
    ASSERT_TRUE(server.start());

    const auto malformed = exchange_payload("{not-json");
    EXPECT_EQ(malformed["status"], "invalid_request");

    const auto missing_password = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
    });
    EXPECT_EQ(missing_password["status"], "invalid_request");

    const auto wrong_password_type = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", 42},
    });
    EXPECT_EQ(wrong_password_type["status"], "invalid_request");

    const auto empty_username = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", ""},
        {"password", "password"},
    });
    EXPECT_EQ(empty_username["status"], "invalid_request");

    const auto empty_password = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", ""},
    });
    EXPECT_EQ(empty_password["status"], "invalid_request");
    EXPECT_EQ(authentication_calls, 0U);
    EXPECT_EQ(server.invalid_requests(), 5U);
}

TEST_F(AdminAuthSocketTest, PreservesThrottleResultInProtocol) {
    sx::admin::AuthSocket server(
        socket_path_,
        [](std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::throttled, {}, {}, false, 17};
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", "password"},
    });

    EXPECT_EQ(response["status"], "throttled");
    EXPECT_EQ(response["retry_after_seconds"], 17);
}

TEST_F(AdminAuthSocketTest, DoesNotReplaceAnotherLiveServer) {
    const auto accepted = [](std::string_view, std::string_view, std::string_view) {
        return sx::admin::LoginResult{
            sx::admin::LoginStatus::accepted,
            "first-server",
            "password",
            true,
            0,
        };
    };
    sx::admin::AuthSocket first(socket_path_, accepted);
    sx::admin::AuthSocket second(socket_path_, accepted);
    ASSERT_TRUE(first.start());

    EXPECT_FALSE(second.start());
    const auto response = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", "password"},
    });
    EXPECT_EQ(response["status"], "accepted");
    EXPECT_EQ(response["identity"], "first-server");
}

TEST_F(AdminAuthSocketTest, RejectsUnsafeDirectoryWithoutChangingItsMode) {
    ASSERT_EQ(::chmod(directory_.c_str(), 0777), 0);
    sx::admin::AuthSocket server(
        socket_path_,
        [](std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted, {}, {}, false, 0};
        });

    EXPECT_FALSE(server.start());
    EXPECT_FALSE(std::filesystem::exists(socket_path_));

    struct stat metadata {};
    ASSERT_EQ(::stat(directory_.c_str(), &metadata), 0);
    EXPECT_EQ(metadata.st_mode & 0777, 0777);
}

} // namespace

TEST(CliTickets, BoundUidSingleUseAndDeadline) {
    auto now = sx::admin::CliTickets::Clock::now();
    sx::admin::CliTickets tickets([&now] { return now; });
    const auto token = tickets.issue(1000, {"alice"});
    ASSERT_TRUE(token);
    EXPECT_FALSE(tickets.consume(*token, 1001));
    const auto identity = tickets.consume(*token, 1000);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(tickets.consume(*token, 1000));
    const auto expired = tickets.issue(1000, {"alice"});
    ASSERT_TRUE(expired);
    now += std::chrono::seconds(30);
    EXPECT_FALSE(tickets.consume(*expired, 1000));
}

TEST(CliTickets, ComponentBindingPreventsCrossFrontendUse) {
    sx::admin::CliTickets tickets;
    const auto token = tickets.issue(
        sx::comm::cli::HandoffComponent::gui,
        std::nullopt,
        {"alice"});
    ASSERT_TRUE(token);
    EXPECT_FALSE(tickets.consume(
        *token, sx::comm::cli::HandoffComponent::ssh, 1000));
    const auto identity = tickets.consume(
        *token, sx::comm::cli::HandoffComponent::gui, std::nullopt);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(tickets.consume(
        *token, sx::comm::cli::HandoffComponent::gui, std::nullopt));
}

TEST(CliTickets, CapacityIsBoundedAndExpiredTicketsAreReclaimed) {
    auto now = sx::admin::CliTickets::Clock::now();
    sx::admin::CliTickets tickets([&now] { return now; });
    for(unsigned i = 0; i < 256; ++i) {
        ASSERT_TRUE(tickets.issue(1000, {"alice"}));
    }
    EXPECT_FALSE(tickets.issue(1000, {"alice"}));
    now += std::chrono::seconds(30);
    EXPECT_TRUE(tickets.issue(1000, {"alice"}));
}

TEST(CliTickets, RevokesOnlyTicketsForSelectedAdministrator) {
    sx::admin::CliTickets tickets;
    const auto alice = tickets.issue(1000, {"alice"});
    const auto bob = tickets.issue(1000, {"bob"});
    ASSERT_TRUE(alice);
    ASSERT_TRUE(bob);

    EXPECT_EQ(tickets.revoke("alice"), 1U);
    EXPECT_FALSE(tickets.consume(*alice, 1000));
    EXPECT_TRUE(tickets.consume(*bob, 1000));
}

TEST_F(AdminAuthSocketTest, CliLoginIssuesCoreCapabilityOnlyOnSuccess) {
    sx::admin::AuthSocket server(socket_path_, [](auto, auto, auto password) {
        if(password != "correct") {
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::rejected,
                {},
                {},
                false,
                0,
            };
        }
        return sx::admin::LoginResult{
            sx::admin::LoginStatus::accepted, "alice", "password", true, 0};
    });
    ASSERT_TRUE(server.start());
    const auto denied = exchange_payload(R"({"version":1,"operation":"authenticate","purpose":"cli","username":"alice","password":"wrong"})");
    EXPECT_FALSE(denied.contains("cli_ticket"));
    const auto accepted = exchange_payload(R"({"version":1,"operation":"authenticate","purpose":"cli","username":"alice","password":"correct"})");
    ASSERT_EQ(accepted.at("status"), "accepted");
    const auto ticket = accepted.at("cli_ticket").get<std::string>();
    const auto identity = sx::admin::CliTickets::instance().consume(ticket, ::geteuid());
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(sx::admin::CliTickets::instance().consume(ticket, ::geteuid()));
}
