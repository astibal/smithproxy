#include <service/admin/auth_socket.hpp>
#include <service/admin/cli_tickets.hpp>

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
    }

    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(directory_, error);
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

TEST_F(AdminAuthSocketTest, ExchangesVersionedJsonWithoutExposingCredentials) {
    std::string observed_source;
    std::string observed_username;
    std::string observed_password;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](auto, const std::string_view source,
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

TEST_F(AdminAuthSocketTest, AddsValidatedSshPeerAddressToLocalSource) {
    std::string observed_source;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](auto, const std::string_view source, std::string_view, std::string_view) {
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
        [&](auto, std::string_view, std::string_view, std::string_view) {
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
        [&](auto, std::string_view, std::string_view, std::string_view) {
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

    const auto control_password = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"username", "alice"},
        {"password", "line\nbreak"},
    });
    EXPECT_EQ(control_password["status"], "invalid_request");
    EXPECT_EQ(authentication_calls, 0U);
    EXPECT_EQ(server.invalid_requests(), 5U);
}

TEST_F(AdminAuthSocketTest, RejectsMalformedAndIncompleteJsonWithoutAuthentication) {
    std::size_t authentication_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [&](auto, std::string_view, std::string_view, std::string_view) {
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
        [](auto, std::string_view, std::string_view, std::string_view) {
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

TEST_F(AdminAuthSocketTest, ReportsRequiredPasswordChangeWithoutIssuingCliTicket) {
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, std::string_view, std::string_view username, std::string_view) {
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::password_change_required,
                std::string(username),
                {},
                true,
            };
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"username", "admin"},
        {"password", ""},
    });

    EXPECT_EQ(response["status"], "password_change_required");
    EXPECT_EQ(response["identity"], "admin");
    EXPECT_FALSE(response.contains("cli_ticket"));
}

TEST_F(AdminAuthSocketTest, InitializesFirstPasswordWithoutCreatingSession) {
    std::string observed_username;
    std::string observed_password;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{};
        },
        [&](const std::string_view username, const std::string_view password) {
            observed_username = username;
            observed_password = password;
            return sx::admin::InitialPasswordStatus::initialized;
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "initialize_password"},
        {"username", "admin"},
        {"password", "new password"},
    });

    EXPECT_EQ(response["status"], "password_initialized");
    EXPECT_EQ(observed_username, "admin");
    EXPECT_EQ(observed_password, "new password");
    EXPECT_FALSE(response.contains("cli_ticket"));
}

TEST_F(AdminAuthSocketTest, RejectsInvalidInitialPasswordRequest) {
    std::size_t initialization_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{};
        },
        [&](std::string_view, std::string_view) {
            ++initialization_calls;
            return sx::admin::InitialPasswordStatus::initialized;
        });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "initialize_password"},
        {"username", "admin"},
        {"password", ""},
    });

    EXPECT_EQ(response["status"], "invalid_request");
    EXPECT_EQ(initialization_calls, 0U);
}

TEST_F(AdminAuthSocketTest, DoesNotReplaceAnotherLiveServer) {
    const auto accepted = [](auto, std::string_view, std::string_view, std::string_view) {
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
        [](auto, std::string_view, std::string_view, std::string_view) {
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
    EXPECT_FALSE(tickets.redeem_ticket(*token, 1001));
    const auto identity = tickets.redeem_ticket(*token, 1000);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(tickets.redeem_ticket(*token, 1000));
    const auto expired = tickets.issue(1000, {"alice"});
    ASSERT_TRUE(expired);
    now += std::chrono::seconds(30);
    EXPECT_FALSE(tickets.redeem_ticket(*expired, 1000));
}

TEST(CliTickets, RejectsEmptyAdministratorIdentity) {
    sx::admin::CliTickets tickets;

    EXPECT_FALSE(tickets.issue(1000, {""}));
}

TEST(CliTickets, ComponentBindingPreventsCrossFrontendUse) {
    sx::admin::CliTickets tickets;
    const auto token = tickets.issue(
        sx::comm::cli::HandoffComponent::gui,
        std::nullopt,
        {"alice"});
    ASSERT_TRUE(token);
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::ssh, 1000));
    const auto identity = tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::gui, std::nullopt);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::gui, std::nullopt));
}

TEST(CliTickets, LocalBindingRequiresUidPidProofAndTransport) {
    sx::admin::CliTickets tickets;
    const std::string proof(sx::comm::cli::component_proof_size, 'a');
    const auto token = tickets.issue(
        sx::comm::cli::HandoffComponent::local,
        1000,
        4242,
        proof,
        {"alice"});
    ASSERT_TRUE(token);

    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::ssh, 1000, 4242, proof));
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::local, 1001, 4242, proof));
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::local, 1000, 4243, proof));
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::local, 1000, 4242,
        std::string(proof.size(), 'b')));

    const auto identity = tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::local, 1000, 4242, proof);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(tickets.redeem_ticket(
        *token, sx::comm::cli::HandoffComponent::local, 1000, 4242, proof));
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
    EXPECT_FALSE(tickets.redeem_ticket(*alice, 1000));
    EXPECT_TRUE(tickets.redeem_ticket(*bob, 1000));
}

TEST_F(AdminAuthSocketTest, CliLoginIssuesCoreCapabilityOnlyOnSuccess) {
    sx::admin::AuthSocket server(socket_path_, [](auto, auto, auto, auto password) {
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
    const auto identity = sx::admin::CliTickets::instance().redeem_ticket(ticket, ::geteuid());
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
    EXPECT_FALSE(sx::admin::CliTickets::instance().redeem_ticket(ticket, ::geteuid()));
}

TEST_F(AdminAuthSocketTest, LocalCliTicketBindsKernelIdentityAndEphemeralProof) {
    sx::admin::AuthSocket server(socket_path_, [](auto, auto, auto, auto password) {
        if(password != "correct") {
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::rejected, {}, {}, false};
        }
        return sx::admin::LoginResult{
            sx::admin::LoginStatus::accepted, "alice", "password", true,
        };
    });
    ASSERT_TRUE(server.start());

    const std::string proof(sx::comm::cli::component_proof_size, 'a');
    const auto accepted = exchange({
        {"version", 1},
        {"operation", "authenticate"},
        {"purpose", "cli"},
        {"transport", "local"},
        {"handoff_proof", proof},
        {"username", "alice"},
        {"password", "correct"},
    });
    ASSERT_EQ(accepted.at("status"), "accepted");
    const auto ticket = accepted.at("cli_ticket").get<std::string>();

    EXPECT_FALSE(sx::admin::CliTickets::instance().redeem_ticket(
        ticket, sx::comm::cli::HandoffComponent::local,
        ::geteuid(), ::getpid() + 1, proof));
    const auto identity = sx::admin::CliTickets::instance().redeem_ticket(
        ticket, sx::comm::cli::HandoffComponent::local,
        ::geteuid(), ::getpid(), proof);
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
}

TEST_F(AdminAuthSocketTest, RejectsMalformedLocalBindingBeforePasswordVerification) {
    std::size_t authentication_calls = 0;
    sx::admin::AuthSocket server(socket_path_, [&](auto, auto, auto, auto) {
        ++authentication_calls;
        return sx::admin::LoginResult{
            sx::admin::LoginStatus::accepted, "alice", "password", true};
    });
    ASSERT_TRUE(server.start());

    for(const auto& proof : {
            std::string{},
            std::string(sx::comm::cli::component_proof_size - 1U, 'a'),
            std::string(sx::comm::cli::component_proof_size, 'g')}) {
        const auto response = exchange({
            {"version", 1},
            {"operation", "authenticate"},
            {"purpose", "cli"},
            {"transport", "local"},
            {"handoff_proof", proof},
            {"username", "alice"},
            {"password", "correct"},
        });
        EXPECT_EQ(response.at("status"), "invalid_request");
    }
    EXPECT_EQ(authentication_calls, 0U);
}

TEST_F(AdminAuthSocketTest, RejectsMalformedPublicKeyRequestsBeforeCoreAuthorization) {
    std::size_t authorization_calls = 0;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, auto, auto, auto) { return sx::admin::LoginResult{}; },
        {},
        {},
        [&](auto, auto, auto) {
            ++authorization_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                "alice",
                "public-key",
                true,
            };
        });
    ASSERT_TRUE(server.start());

    const std::string valid_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";
    const std::vector<nlohmann::json> malformed_requests{
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"username", "alice"}, {"public_key", valid_key}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"public_key", valid_key}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", 7}, {"public_key", valid_key}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", ""}, {"public_key", valid_key}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"}, {"public_key", 7}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"}, {"public_key", ""}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"},
         {"public_key", valid_key + std::string{"\0suffix", 7U}}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"},
         {"public_key", "ssh-ed25519 not-base64"}},
        {{"version", 1}, {"operation", "authorize_public_key"},
         {"purpose", "cli"}, {"username", "alice"},
         {"public_key", valid_key},
         {"source", {{"transport", "ssh"}, {"remote_address", "invalid"}}}},
    };

    for(const auto& request : malformed_requests) {
        const auto response = exchange(request);
        EXPECT_EQ(response.at("status"), "invalid_request") << request.dump();
    }
    EXPECT_EQ(authorization_calls, 0U);
}

TEST_F(AdminAuthSocketTest, PublicKeyAuthorizationIssuesTicketOnlyOnSuccess) {
    const std::string authorized_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";
    const std::string unauthorized_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D+";
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, auto, auto, auto) { return sx::admin::LoginResult{}; },
        {},
        {},
        [&](std::string_view, std::string_view username, std::string_view key) {
            const bool authorized = username == "alice" && key == authorized_key;
            if(!authorized) {
                return sx::admin::LoginResult{
                    sx::admin::LoginStatus::rejected, {}, {}, false};
            }
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                "alice",
                "public-key",
                true,
            };
        },
        [](const pid_t peer_pid) { return peer_pid == ::getpid(); });
    ASSERT_TRUE(server.start());

    const auto request = [](const std::string& key) {
        return nlohmann::json{
            {"version", 1},
            {"operation", "authorize_public_key"},
            {"purpose", "cli"},
            {"username", "alice"},
            {"public_key", key},
            {"source", {
                {"transport", "ssh"},
                {"remote_address", "192.0.2.10"},
            }},
        };
    };
    const auto rejected = exchange(request(unauthorized_key));
    EXPECT_EQ(rejected.at("status"), "rejected");
    EXPECT_FALSE(rejected.contains("cli_ticket"));

    const auto accepted = exchange(request(authorized_key));
    ASSERT_EQ(accepted.at("status"), "accepted");
    const auto ticket = accepted.at("cli_ticket").get<std::string>();
    const auto identity = sx::admin::CliTickets::instance().redeem_ticket(
        ticket, ::geteuid());
    ASSERT_TRUE(identity);
    EXPECT_EQ(identity->username, "alice");
}

TEST_F(AdminAuthSocketTest, PublicKeyAuthorizationRejectsLocalHandoffBinding) {
    std::size_t authorization_calls = 0U;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, auto, auto, auto) { return sx::admin::LoginResult{}; },
        {},
        {},
        [&](auto, auto, auto) {
            ++authorization_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                "alice",
                "public-key",
                true,
            };
        },
        [](const pid_t peer_pid) { return peer_pid == ::getpid(); });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authorize_public_key"},
        {"purpose", "cli"},
        {"username", "alice"},
        {"public_key",
         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/"},
        {"transport", "local"},
        {"handoff_proof", std::string(sx::comm::cli::component_proof_size, 'a')},
    });

    EXPECT_EQ(response.at("status"), "invalid_request");
    EXPECT_FALSE(response.contains("cli_ticket"));
    EXPECT_EQ(authorization_calls, 0U);
}

TEST_F(AdminAuthSocketTest, PublicKeyAuthorizationRejectsUntrustedSshPeer) {
    std::size_t authorization_calls = 0U;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, auto, auto, auto) { return sx::admin::LoginResult{}; },
        {},
        {},
        [&](auto, auto, auto) {
            ++authorization_calls;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                "alice",
                "public-key",
                true,
            };
        },
        [](pid_t) { return false; });
    ASSERT_TRUE(server.start());

    const auto response = exchange({
        {"version", 1},
        {"operation", "authorize_public_key"},
        {"purpose", "cli"},
        {"username", "alice"},
        {"public_key",
         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/"},
        {"source", {
            {"transport", "ssh"},
            {"remote_address", "192.0.2.10"},
        }},
    });

    EXPECT_EQ(response.at("status"), "invalid_request");
    EXPECT_FALSE(response.contains("cli_ticket"));
    EXPECT_EQ(authorization_calls, 0U);
}
