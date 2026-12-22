#pragma once

#include <service/libcli/fd_transport.hpp>

#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>

namespace sx::cli {

inline bool make_nonblocking(libcli2::FdTransport& transport) {
    const int descriptors[] {transport.input_fd(), transport.output_fd()};
    for(unsigned i = 0; i < 2; ++i) {
        const int descriptor = descriptors[i];
        if(descriptor < 0 || (i > 0 && descriptor == descriptors[0])) continue;
        const int flags = ::fcntl(descriptor, F_GETFL);
        if(flags < 0 || ::fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != 0)
            return false;
    }
    return true;
}

inline bool write_all(libcli2::FdTransport& transport, std::string_view text,
                      int stall_timeout_ms = 1000) {
    std::size_t written = 0;
    while(written < text.size()) {
        const auto count = transport.write_some(
            text.data() + written, text.size() - written);
        if(count > 0) {
            written += static_cast<std::size_t>(count);
            continue;
        }
        if(count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            pollfd descriptor {transport.output_fd(), POLLOUT, 0};
            int ready;
            do {
                ready = ::poll(&descriptor, 1, stall_timeout_ms);
            } while(ready < 0 && errno == EINTR);
            if(ready > 0 && (descriptor.revents & POLLOUT) != 0) continue;
        }
        return false;
    }
    return true;
}

// Write an asynchronous CLI response without assuming that the session socket
// is blocking.  The caller must keep descriptor alive for the whole call.
inline bool write_all(int descriptor, std::string_view text,
                      int stall_timeout_ms = 1000) {
    std::size_t written = 0;
    while(written < text.size()) {
        const auto count = ::send(descriptor, text.data() + written,
                                  text.size() - written, MSG_NOSIGNAL);
        if(count > 0) {
            written += static_cast<std::size_t>(count);
            continue;
        }

        const bool would_block = count < 0 &&
                                 (errno == EAGAIN || errno == EWOULDBLOCK);
        const bool interrupted = count < 0 && errno == EINTR;
        if(interrupted) {
            continue;
        }
        if(!would_block) {
            return false;
        }

        pollfd output {descriptor, POLLOUT, 0};
        int ready;
        do {
            ready = ::poll(&output, 1, stall_timeout_ms);
        } while(ready < 0 && errno == EINTR);

        const bool can_write = ready > 0 && (output.revents & POLLOUT) != 0;
        if(!can_write) {
            return false;
        }
    }
    return true;
}

} // namespace sx::cli
