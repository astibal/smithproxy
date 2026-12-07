#include <service/admin/access_revocation.hpp>
#include <service/admin/cli_session_registry.hpp>
#include <service/admin/cli_tickets.hpp>

#include <log/logger.hpp>

#include <gtest/gtest.h>

#include <array>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

namespace {

class SocketPair {
public:
    SocketPair() { valid_ = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds_) == 0; }
    ~SocketPair() {
        for(const int fd : fds_) if(fd >= 0) ::close(fd);
    }
    bool valid() const { return valid_; }
    int session() const { return fds_[0]; }
    int peer() const { return fds_[1]; }

private:
    int fds_[2] {-1, -1};
    bool valid_ {false};
};

TEST(AdministratorCliSessionRegistry, ReportsLocalTransportAndRevokesSocket) {
    SocketPair sockets;
    ASSERT_TRUE(sockets.valid());
    {
        sx::admin::AdministratorCliSessionRegistration registration(
            "alice", "unix:uid=1000,pid=42", "local broker",
            sx::comm::cli::Transport::local, sockets.session());
        const auto sessions = sx::admin::administrator_cli_sessions();
        ASSERT_EQ(sessions.size(), 1U);
        EXPECT_EQ(sessions.front().administrator, "alice");
        EXPECT_EQ(sessions.front().transport, sx::comm::cli::Transport::local);
        EXPECT_EQ(sessions.front().source, "unix:uid=1000,pid=42");
        EXPECT_EQ(sx::admin::revoke_administrator_cli_sessions("bob"), 0U);
        EXPECT_EQ(sx::admin::revoke_administrator_cli_sessions("alice"), 1U);

        pollfd peer {sockets.peer(), POLLIN | POLLHUP, 0};
        ASSERT_GT(::poll(&peer, 1, 100), 0);
        char byte = 0;
        EXPECT_EQ(::recv(sockets.peer(), &byte, sizeof(byte), 0), 0);
    }
    EXPECT_TRUE(sx::admin::administrator_cli_sessions().empty());
}

TEST(AdministratorCliSessionRegistry, RejectsEmptyAdministratorIdentity) {
    SocketPair sockets;
    ASSERT_TRUE(sockets.valid());

    EXPECT_THROW(
        sx::admin::AdministratorCliSessionRegistration(
            "", "unix:uid=1000,pid=42", "local broker",
            sx::comm::cli::Transport::local, sockets.session()),
        std::invalid_argument);
    EXPECT_TRUE(sx::admin::administrator_cli_sessions().empty());
}

TEST(AdministratorAccessRevocation, TerminatesLocalSessionAndPendingTicket) {
    if(!Log::instance()) Log::init();
    SocketPair sockets;
    ASSERT_TRUE(sockets.valid());
    const std::string proof(sx::comm::cli::component_proof_size, 'a');
    const auto ticket = sx::admin::CliTickets::instance().issue(
        sx::comm::cli::HandoffComponent::local,
        1000, 42, proof, {"alice"});
    ASSERT_TRUE(ticket);

    sx::admin::AdministratorCliSessionRegistration registration(
        "alice", "unix:uid=1000,pid=42", "local broker",
        sx::comm::cli::Transport::local, sockets.session());
    sx::admin::revoke_administrator_access("alice");

    EXPECT_FALSE(sx::admin::CliTickets::instance().redeem_ticket(
        *ticket, sx::comm::cli::HandoffComponent::local,
        1000, 42, proof));
    pollfd peer {sockets.peer(), POLLIN | POLLHUP, 0};
    ASSERT_GT(::poll(&peer, 1, 100), 0);
    char byte = 0;
    EXPECT_EQ(::recv(sockets.peer(), &byte, sizeof(byte), 0), 0);
}

} // namespace
