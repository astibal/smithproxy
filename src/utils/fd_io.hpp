#pragma once

#include <cerrno>
#include <string_view>
#include <sys/types.h>
#include <unistd.h>

namespace sx::io {

using WriteOperation = ssize_t (*)(int, const void*, std::size_t);

// Writes the complete byte sequence to a blocking file descriptor. Short
// writes are continued and interrupted writes are retried; every other error,
// including a zero-byte write that cannot make progress, is reported to the
// caller. The operation argument exists so callers can test error handling
// without changing process-wide file descriptors.
inline bool write_all(
    const int descriptor,
    const std::string_view bytes,
    const WriteOperation operation = ::write) {
    std::size_t offset = 0;
    while(offset < bytes.size()) {
        const auto count = operation(
            descriptor, bytes.data() + offset, bytes.size() - offset);
        if(count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }

        const bool interrupted = count < 0 && errno == EINTR;
        if(interrupted) {
            continue;
        }
        return false;
    }
    return true;
}

} // namespace sx::io
