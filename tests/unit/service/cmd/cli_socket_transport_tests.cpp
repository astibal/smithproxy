#include <service/cmd/libcli2_socket.hpp>

#include <gtest/gtest.h>

#include <array>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {
class CliSocketTransportTest : public ::testing::Test {
protected:
    int sockets[2]{-1, -1};
    std::thread worker;
    bool command_executed = false;

    void SetUp() override {
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets), 0);
    }
    void TearDown() override {
        if(sockets[0] >= 0) {
            ::shutdown(sockets[0], SHUT_RDWR);
            ::close(sockets[0]);
        }
        if(worker.joinable()) worker.join();
        else if(sockets[1] >= 0) ::close(sockets[1]);
    }
    std::string run(bool telnet, std::string_view input, bool valid_session = true) {
        worker = std::thread([this, telnet, valid_session] {
            libcli2::FdTransport transport(libcli2::FdPair(sockets[1], sockets[1]));
            Libcli2SocketOptions options;
            options.telnet = telnet;
            options.session_valid = [valid_session] { return valid_session; };
            options.register_commands = [this](libcli2::Cli& cli) {
                cli.command("probe").handler([this](libcli2::Context&, const libcli2::Invocation&) {
                    command_executed = true;
                    return 0;
                });
            };
            options.banner = "transport-test";
            options.prompt = [](const libcli2::Context&) { return "test> "; };
            libcli2_socket_loop(transport, std::move(options));
        });
        EXPECT_EQ(::send(sockets[0], input.data(), input.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(input.size()));
        std::string output;
        std::array<char, 4096> buffer{};
        for(;;) {
            pollfd fd{sockets[0], POLLIN, 0};
            const int ready = ::poll(&fd, 1, 2000);
            EXPECT_GT(ready, 0) << "CLI failed to finish the command";
            if(ready <= 0) break;
            const auto count = ::recv(sockets[0], buffer.data(), buffer.size(), MSG_DONTWAIT);
            if(count <= 0) break;
            output.append(buffer.data(), static_cast<std::size_t>(count));
        }
        if(worker.joinable()) worker.join();
        sockets[1] = -1;
        return output;
    }
};

TEST_F(CliSocketTransportTest, LegacyCliStillNegotiatesTelnet) {
    const auto output = run(true, "quit\r");
    EXPECT_EQ(output.substr(0, 12), std::string("\xff\xfb\x03\xff\xfb\x01\xff\xfd\x03\xff\xfd\x01", 12));
    EXPECT_NE(output.find("transport-test"), std::string::npos);
}

TEST_F(CliSocketTransportTest, SshCliStartsWithTextWithoutTelnetNegotiation) {
    const auto output = run(false, "quit\r");
    EXPECT_EQ(output.find('\xff'), std::string::npos);
    EXPECT_NE(output.find("transport-test"), std::string::npos);
    EXPECT_NE(output.find("test> "), std::string::npos);
}

TEST_F(CliSocketTransportTest, SshCliPreservesCursorEditingAndBackspace) {
    // Build 'quit' by moving left over X, deleting q, and reinserting q.
    const auto output = run(false, "qX\033[D\177q\033[C\177uit\r");
    EXPECT_EQ(output.find('\xff'), std::string::npos);
    EXPECT_NE(output.find("test> quit"), std::string::npos);
}
TEST_F(CliSocketTransportTest, RevokedSessionCannotExecuteAlreadyQueuedCommand) {
    run(false, "probe\r", false);
    EXPECT_FALSE(command_executed);
}

TEST_F(CliSocketTransportTest, ValidSessionCanExecuteCommand) {
    run(false, "probe\rquit\r");
    EXPECT_TRUE(command_executed);
}

} // namespace
