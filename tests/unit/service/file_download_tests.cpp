#include <service/file_download.hpp>

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <utility>
#include <unistd.h>

namespace {

class HttpReplyServer {
public:
    HttpReplyServer(std::string response, std::chrono::milliseconds delay = {}):
        response_(std::move(response)), delay_(delay) {
        socket_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if(socket_ < 0) throw std::runtime_error(std::strerror(errno));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if(::bind(socket_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
           ::listen(socket_, 1) != 0) {
            const auto reason = std::string(std::strerror(errno));
            ::close(socket_);
            throw std::runtime_error(reason);
        }
        socklen_t size = sizeof(address);
        if(::getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &size) != 0)
            throw std::runtime_error(std::strerror(errno));
        port_ = ntohs(address.sin_port);
        thread_ = std::thread([this] { serve(); });
    }

    ~HttpReplyServer() {
        ::shutdown(socket_, SHUT_RDWR);
        ::close(socket_);
        if(thread_.joinable()) thread_.join();
    }

    std::string url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/artifact";
    }

private:
    void serve() {
        const int client = ::accept4(socket_, nullptr, nullptr, SOCK_CLOEXEC);
        if(client < 0) return;
        char request[1024];
        (void)::recv(client, request, sizeof(request), 0);
        std::this_thread::sleep_for(delay_);
        (void)::send(client, response_.data(), response_.size(), MSG_NOSIGNAL);
        ::close(client);
    }

    int socket_ = -1;
    std::uint16_t port_ = 0;
    std::string response_;
    std::chrono::milliseconds delay_;
    std::thread thread_;
};

sx::download::Request request_for(const HttpReplyServer& server) {
    sx::download::Request request;
    request.url = server.url();
    request.maximum_attempts = 1;
    request.timeout = std::chrono::seconds(3);
    return request;
}

TEST(FileDownload, ReturnsSuccessfulResponseBody) {
    HttpReplyServer server("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    auto client = sx::download::make_client();
    const auto reply = client->get(request_for(server));
    EXPECT_TRUE(reply.successful());
    EXPECT_EQ(reply.status, 200);
    EXPECT_EQ(reply.content, "hello");
}

TEST(FileDownload, PreservesHttpErrorStatus) {
    HttpReplyServer server("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    auto client = sx::download::make_client();
    const auto reply = client->get(request_for(server));
    EXPECT_FALSE(reply.successful());
    EXPECT_EQ(reply.status, 503);
}

TEST(FileDownload, RejectsResponseAboveConfiguredLimit) {
    HttpReplyServer server("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n123456");
    auto request = request_for(server);
    request.maximum_size = 5;
    auto client = sx::download::make_client();
    const auto reply = client->get(request);
    EXPECT_FALSE(reply.successful());
    EXPECT_EQ(reply.status, 600);
}

TEST(FileDownload, FailsIncompleteResponse) {
    HttpReplyServer server("HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort");
    auto client = sx::download::make_client();
    const auto reply = client->get(request_for(server));
    EXPECT_FALSE(reply.successful());
    EXPECT_EQ(reply.status, 600);
}

TEST(FileDownload, EnforcesOverallTimeout) {
    HttpReplyServer server(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        std::chrono::milliseconds(1500));
    auto request = request_for(server);
    request.timeout = std::chrono::seconds(1);
    auto client = sx::download::make_client();
    const auto started = std::chrono::steady_clock::now();
    const auto reply = client->get(request);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_FALSE(reply.successful());
    EXPECT_EQ(reply.status, 600);
    EXPECT_LT(elapsed, std::chrono::milliseconds(1400));
}

} // namespace
