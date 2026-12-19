#include <service/admin/auth_socket.hpp>
#include <service/cli/auth_socket_client.hpp>

#include <gtest/gtest.h>

#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace {

using Client = sx::comm::cli::AuthSocketClient;

// Polls the nonblocking client for the short, process-local test exchange.
Client::State finish(Client& client) {
    for(unsigned attempt = 0; attempt < 1000U; ++attempt) {
        const auto state = client.poll();
        if(state != Client::State::pending) return state;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return Client::State::unavailable;
}

class AuthSocketClientTest : public ::testing::Test {
protected:
    void SetUp() override {
        auto pattern = (std::filesystem::temp_directory_path() /
                        "smithproxy-auth-client-XXXXXX").string();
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

    std::filesystem::path directory_;
    std::filesystem::path socket_path_;
};

TEST_F(AuthSocketClientTest, ReportsRequiredPasswordChangeWithoutTicket) {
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

    Client client;
    ASSERT_TRUE(client.start(
        socket_path_.string(), "admin", "", ::geteuid()));

    EXPECT_EQ(finish(client), Client::State::password_change_required);
    EXPECT_TRUE(client.ticket.empty());
}

TEST_F(AuthSocketClientTest, InitializesPasswordWithoutAcceptingSession) {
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

    Client client;
    ASSERT_TRUE(client.start_password_initialization(
        socket_path_.string(), "admin", "new password", ::geteuid()));

    EXPECT_EQ(finish(client), Client::State::password_initialized);
    EXPECT_EQ(observed_username, "admin");
    EXPECT_EQ(observed_password, "new password");
    EXPECT_TRUE(client.ticket.empty());
}

TEST_F(AuthSocketClientTest, ReportsMissingInitializationBackendAsUnavailable) {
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

    Client client;
    ASSERT_TRUE(client.start_password_initialization(
        socket_path_.string(), "admin", "new password", ::geteuid()));

    EXPECT_EQ(finish(client), Client::State::unavailable);
}

TEST_F(AuthSocketClientTest, PublicKeyAuthorizationUsesDedicatedCoreBackend) {
    std::string observed_username;
    std::string observed_key;
    sx::admin::AuthSocket server(
        socket_path_,
        [](auto, std::string_view, std::string_view, std::string_view) {
            return sx::admin::LoginResult{};
        },
        {},
        {},
        [&](std::string_view, const std::string_view username,
            const std::string_view public_key) {
            observed_username = username;
            observed_key = public_key;
            return sx::admin::LoginResult{
                sx::admin::LoginStatus::accepted,
                std::string(username),
                "public-key",
                true,
            };
        },
        [](const pid_t peer_pid) { return peer_pid == ::getpid(); });
    ASSERT_TRUE(server.start());

    Client client;
    const auto key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";
    ASSERT_TRUE(client.start_public_key(
        socket_path_.string(), "admin", key, ::geteuid(), "192.0.2.10"));

    EXPECT_EQ(finish(client), Client::State::accepted);
    EXPECT_EQ(observed_username, "admin");
    EXPECT_EQ(observed_key, key);
    EXPECT_FALSE(client.ticket.empty());
}

} // namespace
