#include <service/comm.hpp>
#include <service/comm_frame.hpp>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <poll.h>
#include <unordered_set>
#include <unistd.h>
#include <fcntl.h>

namespace {} // namespace

namespace sx::comm {

Reply error_reply(int error) {
    return {error == 0 ? EIO : error, {}, -1};
}

Client::Client(int fd, std::chrono::milliseconds timeout, helper_debug::Service service)
    : channel_(fd), timeout_(timeout), service_(service) {}

int Client::set_nonblocking() {
    const int flags = ::fcntl(channel_.fd(), F_GETFL);
    return flags < 0 ? -1 : ::fcntl(channel_.fd(), F_SETFL, flags | O_NONBLOCK);
}

int Client::wait_readable() const {
    pollfd descriptor{channel_.fd(), POLLIN, 0};
    const int timeout = static_cast<int>(std::min<std::int64_t>(timeout_.count(), INT_MAX));
    int result;
    do {
        result = ::poll(&descriptor, 1, timeout);
    } while (result < 0 && errno == EINTR);
    if (result == 0) {
        errno = ETIMEDOUT;
        return -1;
    }
    if (result < 0)
        return -1;
    if ((descriptor.revents & POLLIN) == 0) {
        errno = ECONNRESET;
        return -1;
    }
    return 0;
}

void Client::break_channel() noexcept {
    broken_ = true;
    channel_.close();
}

int Client::request(std::uint8_t opcode, const std::string &request_payload, int passed_fd,
                    Reply &response) {
    std::unique_lock lock(mutex_);

    helper_debug::Exchange trace(service_, "transport=seqpacket opcode=" + std::to_string(opcode));

    if (broken_) {
        errno = ECONNRESET;
        trace.finish("broken");
        return -1;
    }

    if (helper_debug::enabled(service_))
        helper_debug::emit(service_, trace.id(), "send",
                           "bytes=" + std::to_string(request_payload.size()) +
                               " passed_fd=" + std::to_string(passed_fd >= 0));

    // Send one framed request; only a matching reply can complete this exchange.
    const auto wire_request = wire::encode(opcode, 0, request_payload);
    socle::privsep::Message wire_response;
    if (channel_.send(wire_request, passed_fd) != 0) {
        const int error = errno == 0 ? EIO : errno;
        const bool would_block = error == EAGAIN || error == EWOULDBLOCK;
        const bool backpressure = would_block || error == ENOBUFS;

        if (!backpressure)
            break_channel();

        lock.unlock();
        trace.finish(backpressure ? "send-error" : "channel-retired",
                     "phase=send opcode=" + std::to_string(opcode) + " errno=" + std::to_string(error));
        errno = error;
        return -1;
    }

    // Retire the channel after receive/protocol failure to avoid reusing a stale reply.
    const bool ready = wait_readable() == 0;
    const auto received = ready ? channel_.receive(wire_response) : -1;
    const int receive_error = errno;
    wire::Header response_header;
    std::string response_payload;
    const bool decoded = received > 0 && wire::decode(wire_response.data, response_header, response_payload);
    const bool matching_opcode = decoded && (response_header.opcode == opcode || response_header.opcode == 0);

    if (!matching_opcode) {
        if (wire_response.fd >= 0)
            ::close(wire_response.fd);

        break_channel();
        lock.unlock();

        int error = EPROTO;
        const char* phase = decoded ? "opcode-mismatch" : "invalid-frame";
        if (received < 0) {
            error = receive_error == 0 ? EIO : receive_error;
            phase = ready ? "receive" : "wait-readable";
            if (error == ETIMEDOUT) phase = "timeout";
        } else if (received == 0) {
            error = ECONNRESET;
            phase = "peer-closed";
        }

        trace.finish("receive-error", std::string("phase=") + phase + " opcode=" +
                     std::to_string(opcode) + " errno=" + std::to_string(error));
        errno = error;
        return -1;
    }

    const int status = response_header.status;
    trace.finish("reply", "status=" + std::to_string(status) +
                              " bytes=" + std::to_string(response_payload.size()) +
                              " passed_fd=" + std::to_string(wire_response.fd >= 0));

    if (status != 0) {
        if (wire_response.fd >= 0)
            ::close(wire_response.fd);
        errno = status;
        return -1;
    }

    // Transfer the received descriptor only after a successful helper status.
    response = {0, std::move(response_payload), wire_response.fd};
    wire_response.fd = -1;
    return 0;
}

int Client::notify(std::uint8_t opcode, const std::string &value, int passed_fd) {
    std::lock_guard lock(mutex_);

    helper_debug::Exchange trace(service_, "transport=seqpacket opcode=" + std::to_string(opcode));

    if (broken_) {
        errno = ECONNRESET;
        trace.finish("broken");
        return -1;
    }

    const int result = channel_.send(wire::encode(opcode, 0, value), passed_fd);
    trace.finish(result == 0 ? "notified" : "send-error",
                 "bytes=" + std::to_string(value.size()) +
                     " errno=" + std::to_string(result == 0 ? 0 : errno));
    return result;
}

Server::Server(int fd) : channel_(fd) {}
Server::~Server() {
    shutdown_operations();
}

int Server::register_operation(std::uint8_t opcode, std::shared_ptr<Operation> operation) {
    if (running_) {
        errno = EBUSY;
        return -1;
    }
    if (opcode == 0 || !operation) {
        errno = EINVAL;
        return -1;
    }
    if (!operations_.emplace(opcode, std::move(operation)).second) {
        errno = EEXIST;
        return -1;
    }
    return 0;
}

int Server::respond(std::uint8_t opcode, Reply reply) {
    const int result = channel_.send(wire::encode(opcode, reply.status, reply.payload), reply.fd);
    const int saved = errno;
    if (reply.fd >= 0)
        ::close(reply.fd);
    errno = saved;
    return result;
}

int Server::dispatch(socle::privsep::Message &wire) {
    sx::comm::wire::Header header;
    std::string request_payload;
    if (!sx::comm::wire::decode(wire.data, header, request_payload))
        return respond(0, error_reply(EPROTO));
    const auto opcode = header.opcode;
    const auto found = operations_.find(opcode);
    if (found == operations_.end())
        return respond(opcode, error_reply(EOPNOTSUPP));
    Request request{opcode, std::move(request_payload), wire.fd};
    try {
        auto reply = found->second->execute(request);
        return found->second->one_way() ? 0 : respond(opcode, std::move(reply));
    } catch (...) {
        return found->second->one_way() ? 0 : respond(opcode, error_reply(EIO));
    }
}

int Server::serve_once() {
    running_ = true;
    socle::privsep::Message request;
    const int received = channel_.receive(request);
    // SOCK_SEQPACKET discarded the complete offending datagram. A malformed
    // or ancillary-truncated packet must not let a client terminate the broker.
    if (received < 0 && (errno == EMSGSIZE || errno == EPROTO))
        return 1;
    if (received <= 0)
        return received;
    const int result = dispatch(request);
    if (request.fd >= 0)
        ::close(request.fd);
    return result == 0 ? 1 : -1;
}

int Server::run() {
    for (;;) {
        const int result = serve_once();
        if (result <= 0) {
            shutdown_operations();
            return result;
        }
    }
}

int Server::run_until(const std::function<bool()> &stop, std::chrono::milliseconds poll_interval) {
    if (!stop || poll_interval.count() < 1) {
        errno = EINVAL;
        return -1;
    }
    while (!stop()) {
        pollfd descriptor{channel_.fd(), POLLIN, 0};
        const int timeout =
            static_cast<int>(std::min<std::int64_t>(poll_interval.count(), INT_MAX));
        int ready;
        do {
            ready = ::poll(&descriptor, 1, timeout);
        } while (ready < 0 && errno == EINTR);
        if (ready < 0)
            return -1;
        if (ready == 0)
            continue;
        if ((descriptor.revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            errno = EIO;
            return -1;
        }
        const int result = serve_once();
        if (result <= 0) {
            shutdown_operations();
            return result;
        }
    }
    shutdown_operations();
    return 0;
}

void Server::shutdown_operations() noexcept {
    if (shutdown_complete_)
        return;
    std::unordered_set<Operation *> invoked;
    for (auto &[opcode, operation] : operations_) {
        (void)opcode;
        if (operation && invoked.insert(operation.get()).second)
            operation->shutdown();
    }
    shutdown_complete_ = true;
}

} // namespace sx::comm
