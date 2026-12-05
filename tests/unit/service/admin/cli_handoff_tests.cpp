#include <service/admin/cli_tickets.hpp>
#include <service/cli/ssh_handoff.hpp>
#include <service/cmd/cli_handoff.hpp>

#include <gtest/gtest.h>
#include <log/logger.hpp>

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <string>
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
    int client() const { return fds_[0]; }
    int core() const { return fds_[1]; }

private:
    int fds_[2] {-1, -1};
    bool valid_ {false};
};

TEST(CliHandoff, LocalTicketCreatesFullAdministratorMetadata) {
    if(!Log::instance()) Log::init();
    SocketPair sockets;
    ASSERT_TRUE(sockets.valid());

    const std::string proof(sx::comm::cli::component_proof_size, 'a');
    auto ticket = sx::admin::CliTickets::instance().issue(
        sx::comm::cli::HandoffComponent::local,
        ::geteuid(), ::getpid(), proof, {"alice"});
    ASSERT_TRUE(ticket);

    const std::uint32_t uid = htonl(static_cast<std::uint32_t>(::geteuid()));
    const std::uint32_t pid = htonl(static_cast<std::uint32_t>(::getpid()));
    std::string handoff;
    handoff.append(reinterpret_cast<const char*>(&uid), sizeof(uid));
    handoff.append(reinterpret_cast<const char*>(&pid), sizeof(pid));
    handoff.append(proof);
    handoff.append(*ticket);
    ASSERT_TRUE(sx::comm::cli::send_exact(
        sockets.client(), handoff.data(), handoff.size(), 1000));

    CliSessionMetadata metadata;
    metadata.transport = sx::comm::cli::Transport::local;
    metadata.broker = "local broker";
    ASSERT_TRUE(accept_cli_handoff(sockets.core(), metadata));
    EXPECT_EQ(metadata.authenticated_user, "alice");
    EXPECT_EQ(metadata.source,
              "unix:uid=" + std::to_string(::geteuid()) +
              ",pid=" + std::to_string(::getpid()));
    EXPECT_TRUE(cli_session_is_authenticated_administrator(metadata));

    std::string acknowledgement(sx::comm::cli::handoff_ack.size(), '\0');
    ASSERT_TRUE(sx::comm::cli::receive_exact(
        sockets.client(), acknowledgement.data(), acknowledgement.size(), 1000));
    EXPECT_EQ(acknowledgement, sx::comm::cli::handoff_ack);
}

} // namespace
