#pragma once

#include <filesystem>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#if !defined(__GLIBC__)
#include <linux/fs.h>
#include <sys/syscall.h>
#endif

namespace sx::cfg::paths {
namespace fs = std::filesystem;

// A broken link counts as present. Never fall back to another policy on error.
inline bool present(const fs::path& path) {
    return fs::symlink_status(path).type() != fs::file_type::not_found;
}

// Keep backups among the sidecars excluded from legacy tree retirement.
inline fs::path backup_path(const fs::path& source) {
    auto suffix = source.filename().string().substr(sizeof("smithproxy.") - 1);
    return source.parent_path() / ("smithproxy.cftar." + suffix + ".bak");
}

// Check the whole set before changing even the startup script.
inline void check_move(const fs::path& source, const fs::path& target) {
    if(!fs::is_regular_file(fs::symlink_status(source))) {
        throw fs::filesystem_error("Expected regular configuration", source,
                                   std::make_error_code(std::errc::invalid_argument));
    }

    for(const auto& path : {target, backup_path(source)}) {
        if(present(path)) {
            throw fs::filesystem_error("Refusing to overwrite configuration", path,
                                       std::make_error_code(std::errc::file_exists));
        }
    }
}

// Flush the backup and its directory entry before changing the active name.
inline void sync_path(const fs::path& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if(fd < 0) {
        throw fs::filesystem_error("Open for sync", path, std::error_code(errno, std::generic_category()));
    }

    const int result = ::fsync(fd);
    const int saved = errno;
    ::close(fd);

    if(result != 0) {
        throw fs::filesystem_error("Sync configuration", path, std::error_code(saved, std::generic_category()));
    }
}

// Some libcs, including Alpine's musl, expose only the Linux syscall.
inline int rename_no_replace(const fs::path& source, const fs::path& target) {
#if defined(__GLIBC__)
    return ::renameat2(AT_FDCWD, source.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE);
#else
    return static_cast<int>(::syscall(SYS_renameat2, AT_FDCWD, source.c_str(),
                                      AT_FDCWD, target.c_str(), RENAME_NOREPLACE));
#endif
}

// Renaming preserves ownership and permissions. Never replace a racing writer.
inline void promote(const fs::path& source, const fs::path& target) {
    const auto backup = backup_path(source);
    fs::copy_file(source, backup);
    sync_path(backup);
    sync_path(source.parent_path());

    if(rename_no_replace(source, target) != 0) {
        throw fs::filesystem_error("Normalize configuration name", source, target,
                                   std::error_code(errno, std::generic_category()));
    }
    sync_path(source.parent_path());
}

// Return the CFG basename. CfgArchive owns native selection and schema upgrades.
inline fs::path select(const fs::path& root, bool check_only) {
    const auto current = root / "smithproxy.cfg";
    const auto legacy = root / "smithproxy.default.cfg";
    const auto archive = root / "smithproxy.default.cftar";

    if(present(root / "smithproxy.cftar") || present(current) || present(root / "smithproxy.cfg.old")) {
        return current;
    }

    const bool native = present(archive);
    if(!native && !present(legacy)) return current;

    if(native) {
        check_move(archive, root / "smithproxy.cftar");
        if(check_only) return legacy;

        promote(archive, root / "smithproxy.cftar");
    } else {
        const auto startup = root / "smithproxy.default.startup.cfg";
        const auto shared = root / "smithproxy.startup.cfg";
        check_move(legacy, current);
        const bool has_startup = present(startup);
        if(has_startup) check_move(startup, shared);
        if(check_only) return legacy;

        if(has_startup) {
            promote(startup, shared);
        }
        promote(legacy, current);
    }
    return current;
}
} // namespace sx::cfg::paths
