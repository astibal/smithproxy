#include <gtest/gtest.h>
#include <utils/atomic_json.hpp>

namespace {
// Used only by the dedicated linker-wrapped test executable.
int fail_stage = 0;
int sync_calls = 0;
bool root_metadata = false;
ino_t original_inode = 0;
int owner_calls = 0;
int group_error = 0;
}

// Model a root-owned fixture without requiring privileged CI setup. fchown
// still reaches the real kernel, so an unprivileged writer gets real EPERM.
extern "C" int __real_lstat(char const*, struct stat*);
extern "C" int __real_fstat(int, struct stat*);
extern "C" int __real_fchown(int, uid_t, gid_t);

extern "C" int __wrap_lstat(char const* path, struct stat* st) {
    int result = __real_lstat(path, st);
    if (result == 0 && root_metadata) {
        original_inode = st->st_ino;
        st->st_uid = 0;
    }
    return result;
}
extern "C" int __wrap_fstat(int fd, struct stat* st) {
    int result = __real_fstat(fd, st);
    if (result == 0 && root_metadata && st->st_ino == original_inode) st->st_uid = 0;
    return result;
}
extern "C" int __wrap_fchown(int fd, uid_t owner, gid_t group) {
    ++owner_calls;
    if (owner == static_cast<uid_t>(-1) && group_error) {
        errno = group_error;
        return -1;
    }
    return __real_fchown(fd, owner, group);
}

extern "C" int __real_fsync(int);
extern "C" int __real_fclose(FILE*);
extern "C" int __real_rename(char const*, char const*);

extern "C" int __wrap_fsync(int fd) {
    ++sync_calls;
    if ((fail_stage == 1 && sync_calls == 1) || (fail_stage == 2 && sync_calls == 2)) {
        errno = ENOSPC;
        return -1;
    }
    return __real_fsync(fd);
}

extern "C" int __wrap_fclose(FILE* file) {
    int result = __real_fclose(file);
    if (fail_stage == 3) {
        fail_stage = 0;
        errno = ENOSPC;
        return EOF;
    }
    return result;
}

extern "C" int __wrap_rename(char const* source, char const* target) {
    if (fail_stage == 4) {
        errno = ENOSPC;
        return -1;
    }
    return __real_rename(source, target);
}

TEST(AtomicJsonFaults, SyncCloseAndRenameFailuresHaveExplicitPublicationBoundary) {
    char pattern[] = "/tmp/smithproxy-atomic-json-faults-XXXXXX";
    auto* directory = ::mkdtemp(pattern);
    ASSERT_NE(directory, nullptr);
    auto target = (std::filesystem::path(directory) / "neighbors.json").string();
    for (int stage: {1, 2, 3, 4}) {
        SCOPED_TRACE(stage); // file fsync, directory fsync, fclose, rename
        std::ofstream(target) << "[\"old\"]";
        sync_calls = 0;
        fail_stage = stage;
        std::string error;
        int code = 0;
        try {
            sx::atomic_json::replace(target, [](FILE* file) {
                sx::atomic_json::write(file, "[\"new\"]");
            });
        }
        catch (std::system_error const& e) {
            error = e.what();
            code = e.code().value();
        }
        fail_stage = 0;
        EXPECT_EQ(code, ENOSPC);
        if (stage == 2) {
            EXPECT_NE(error.find("replaced"), std::string::npos);
        }
        std::ifstream input(target);
        auto saved = nlohmann::json::parse(input);
        // Directory sync is necessarily after rename: publication has already
        // succeeded, so report uncertain durability, not a retained old file.
        EXPECT_EQ(saved[0], stage == 2 ? "new" : "old");
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                                std::filesystem::directory_iterator()), 1);
    }
    std::filesystem::remove_all(directory);
}

TEST(AtomicJsonFaults, RootOwnershipAdoptionUsesRealPermissionDenialAndPreservesGroup) {
    if (::geteuid() == 0) GTEST_SKIP() << "requires an unprivileged writer";
    char pattern[] = "/tmp/smithproxy-atomic-json-owner-XXXXXX";
    auto* directory = ::mkdtemp(pattern);
    ASSERT_NE(directory, nullptr);
    auto target = (std::filesystem::path(directory) / "neighbors.json").string();
    for (int injected_error: {0, EPERM, EIO}) {
        SCOPED_TRACE(injected_error);
        std::ofstream(target) << "[\"old\"]";
        ASSERT_EQ(::chmod(target.c_str(), 0664), 0);
        root_metadata = true;
        group_error = injected_error;
        owner_calls = 0;
        sync_calls = 0;
        int code = 0;
        std::string error;
        try {
            sx::atomic_json::replace(target, [](FILE* file) { sx::atomic_json::write(file, "[]"); });
        }
        catch (std::system_error const& e) { code = e.code().value(); error = e.what(); }
        root_metadata = false;
        group_error = 0;
        EXPECT_EQ(code, injected_error);
        EXPECT_EQ(owner_calls, 2);
        EXPECT_EQ(sync_calls, injected_error ? 0 : 2);
        if (injected_error) {
            EXPECT_NE(error.find("preserve group"), std::string::npos);
        }
        struct stat saved{};
        ASSERT_EQ(::stat(target.c_str(), &saved), 0);
        EXPECT_EQ(saved.st_uid, ::geteuid());
        EXPECT_EQ(saved.st_gid, ::getegid());
        EXPECT_EQ(saved.st_mode & 0777, 0664);
        std::ifstream input(target);
        EXPECT_EQ(nlohmann::json::parse(input), nlohmann::json::parse(injected_error ? "[\"old\"]" : "[]"));
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                                std::filesystem::directory_iterator()), 1);
    }
    std::filesystem::remove_all(directory);
}

TEST(AtomicJsonFaults, OwnershipAdoptionRequiresGroupWriteAndWritableOriginal) {
    if (::geteuid() == 0) GTEST_SKIP() << "requires an unprivileged writer";
    char pattern[] = "/tmp/smithproxy-atomic-json-denial-XXXXXX";
    auto* directory = ::mkdtemp(pattern);
    ASSERT_NE(directory, nullptr);
    auto target = (std::filesystem::path(directory) / "neighbors.json").string();
    for (mode_t mode: {0644, 0464}) {
        SCOPED_TRACE(mode);
        std::ofstream(target) << "[\"old\"]";
        ASSERT_EQ(::chmod(target.c_str(), mode), 0);
        root_metadata = true;
        owner_calls = 0;
        int code = 0;
        std::string error;
        try {
            sx::atomic_json::replace(target, [](FILE* file) { sx::atomic_json::write(file, "[]"); });
        }
        catch (std::system_error const& e) { code = e.code().value(); error = e.what(); }
        root_metadata = false;
        EXPECT_EQ(code, mode == 0644 ? EPERM : EACCES);
        EXPECT_EQ(owner_calls, 1);
        EXPECT_NE(error.find(mode == 0644 ? "fchown" : "open original"), std::string::npos);
        std::ifstream input(target);
        EXPECT_EQ(nlohmann::json::parse(input), nlohmann::json::parse("[\"old\"]"));
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                                std::filesystem::directory_iterator()), 1);
        ASSERT_EQ(::chmod(target.c_str(), 0600), 0);
    }
    std::filesystem::remove_all(directory);
}
