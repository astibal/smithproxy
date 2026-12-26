#pragma once

#include <cerrno>
#include <charconv>
#include <cstring>
#include <dirent.h>
#include <spawn.h>

namespace sx::priv_broker::detail {

// Add portable POSIX close actions instead of the glibc-only closefrom action.
// The broker is single-threaded: no descriptors may be opened between this
// snapshot and posix_spawn. Enumerating live descriptors also covers descriptors
// above a subsequently lowered RLIMIT_NOFILE. Failure must prevent the spawn.
inline int close_inherited_descriptors(posix_spawn_file_actions_t& actions, int first_fd) {
    if(first_fd < 0) {
        return EINVAL;
    }

    auto* directory = ::opendir("/proc/self/fd");

    if(!directory) {
        return errno;
    }

    const int snapshot_fd = ::dirfd(directory);
    int error = 0;

    while(true) {
        errno = 0;
        const auto* entry = ::readdir(directory);

        if(!entry) {
            error = errno;
            break;
        }

        int fd = -1;
        const char* end = entry->d_name + std::strlen(entry->d_name);
        const auto parsed = std::from_chars(entry->d_name, end, fd);
        const bool descriptor_name = parsed.ec == std::errc{} && parsed.ptr == end;
        const bool should_close = descriptor_name && fd >= first_fd && fd != snapshot_fd;

        if(!should_close) {
            continue;
        }

        error = ::posix_spawn_file_actions_addclose(&actions, fd);

        if(error) {
            break;
        }
    }

    if(::closedir(directory) != 0 && !error) {
        error = errno;
    }

    return error;
}

} // namespace sx::priv_broker::detail
