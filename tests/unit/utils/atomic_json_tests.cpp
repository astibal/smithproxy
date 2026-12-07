#include <gtest/gtest.h>
#include <utils/atomic_json.hpp>

#include <grp.h>
#include <sys/wait.h>

namespace {
class AtomicJson : public testing::Test {
protected:
    std::filesystem::path directory;
    std::string target;

    void SetUp() override {
        // The hardened test host keeps /tmp root-only. Use the conventional
        // public persistent temporary directory so the privilege-dropped
        // writer can traverse the parent after the fixture changes ownership.
        char pattern[] = "/var/tmp/smithproxy-atomic-json-XXXXXX";
        auto* name = ::mkdtemp(pattern);
        ASSERT_NE(name, nullptr);
        directory = name;
        target = (directory / "neighbors.json").string();
        std::ofstream(target) << "[{\"old\":true}]";
    }
    void TearDown() override {
        if (!directory.empty()) std::filesystem::remove_all(directory);
    }
    std::string contents() const {
        std::ifstream input(target);
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }
    void expect_original() const {
        EXPECT_EQ(contents(), "[{\"old\":true}]");
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                                std::filesystem::directory_iterator()), 1);
    }
};

TEST_F(AtomicJson, ReplacesCompleteJsonAndPreservesPermissions) {
    struct stat previous{};
    ASSERT_EQ(::stat(target.c_str(), &previous), 0);
    ASSERT_EQ(::chmod(target.c_str(), 0640), 0);
    sx::atomic_json::replace(target, [](FILE* file) {
        sx::atomic_json::write(file, "[{\"new\":18446744073709551615}]");
    });
    EXPECT_EQ(nlohmann::json::parse(contents())[0]["new"].get<uint64_t>(), UINT64_MAX);
    struct stat st{};
    ASSERT_EQ(::stat(target.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0640);
    EXPECT_EQ(st.st_uid, previous.st_uid);
    EXPECT_EQ(st.st_gid, previous.st_gid);
    EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                            std::filesystem::directory_iterator()), 1);
}

TEST_F(AtomicJson, CreatesFirstSnapshotWithPrivatePermissions) {
    ASSERT_TRUE(std::filesystem::remove(target));
    sx::atomic_json::replace(target, [](FILE* file) { sx::atomic_json::write(file, "[]"); });
    EXPECT_EQ(contents(), "[]");
    struct stat st{};
    ASSERT_EQ(::stat(target.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600);
}

TEST_F(AtomicJson, InvalidJsonAndTrailingDataNeverReplaceOriginal) {
    for (std::string const text: {"", "[", "[{\"x\":1}", "[] garbage", "[] []"}) {
        EXPECT_THROW(sx::atomic_json::replace(target, [&](FILE* file) {
            sx::atomic_json::write(file, text);
        }), std::runtime_error);
        expect_original();
    }
}

TEST_F(AtomicJson, WriterExceptionNeverReplacesOriginal) {
    EXPECT_THROW(sx::atomic_json::replace(target, [](FILE* file) {
        sx::atomic_json::write(file, "[");
        throw std::runtime_error("serialization failed");
    }), std::runtime_error);
    expect_original();
}

// /dev/full produces real ENOSPC without filling the machine's filesystem.
// Replacing the temporary stream descriptor exercises both buffered flush
// failure and immediate fwrite failure with the exact production error paths.
TEST_F(AtomicJson, NoSpaceOnWriteOrFlushPreservesOriginalAndRemovesTemporaryFile) {
    for (size_t size: {size_t{2}, size_t{1024 * 1024}}) {
        bool failed = false;
        try {
            sx::atomic_json::replace(target, [size](FILE* file) {
                int full = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
                if (full < 0) throw std::runtime_error("open /dev/full failed");
                int result = ::dup2(full, ::fileno(file));
                ::close(full);
                if (result < 0) throw std::runtime_error("dup2 /dev/full failed");
                sx::atomic_json::write(file, std::string(size, ' '));
            });
        }
        catch (std::system_error const& e) {
            failed = true;
            EXPECT_EQ(e.code().value(), ENOSPC);
        }
        EXPECT_TRUE(failed);
        expect_original();
    }
}

TEST_F(AtomicJson, RejectsSymlinkWithoutTouchingItsTarget) {
    auto link = (directory / "link.json").string();
    ASSERT_EQ(::symlink(target.c_str(), link.c_str()), 0);
    EXPECT_THROW(sx::atomic_json::replace(link, [](FILE* file) {
        sx::atomic_json::write(file, "[]");
    }), std::runtime_error);
    EXPECT_EQ(contents(), "[{\"old\":true}]");
    EXPECT_TRUE(std::filesystem::is_symlink(link));
}

TEST_F(AtomicJson, RenameFailureCleansTemporaryFile) {
    auto blocked = (directory / "blocked.json").string();
    EXPECT_THROW(sx::atomic_json::replace(blocked, [&](FILE* file) {
        sx::atomic_json::write(file, "[]");
        std::filesystem::create_directory(blocked);
    }), std::system_error);
    EXPECT_TRUE(std::filesystem::is_directory(blocked));
    std::filesystem::remove(blocked);
    expect_original();
}
// Run this test as root in an isolated test environment. The writer child
// drops all privileges; the parent only prepares and inspects temporary files.
TEST_F(AtomicJson, UnprivilegedWriterHandlesRootOwnedSnapshots) {
    if (::geteuid() != 0) GTEST_SKIP() << "requires root to prepare ownership and drop privileges";
    constexpr uid_t service_uid = 65534;
    constexpr gid_t service_gid = 65534;
    ASSERT_EQ(::chown(directory.c_str(), service_uid, service_gid), 0);
    for (mode_t mode: {0664, 0644, 0640}) {
        SCOPED_TRACE(mode);
        std::ofstream(target) << "[{\"old\":true}]";
        ASSERT_EQ(::chown(target.c_str(), 0, service_gid), 0);
        ASSERT_EQ(::chmod(target.c_str(), mode), 0);
        const pid_t child = ::fork();
        ASSERT_GE(child, 0);
        if (child == 0) {
            if (::setgroups(0, nullptr) || ::setgid(service_gid) || ::setuid(service_uid)) ::_exit(10);
            try {
                sx::atomic_json::replace(target, [](FILE* file) { sx::atomic_json::write(file, "[]"); });
                ::_exit(mode == 0664 ? 0 : 11);
            }
            catch (std::system_error const& e) {
                std::fprintf(stderr, "%s\n", e.what());
                const bool expected_denial = mode != 0664 && e.code().value() == EPERM;
                ::_exit(expected_denial ? 0 : 12);
            }
            catch (...) { ::_exit(13); }
        }
        int status = 0;
        ASSERT_EQ(::waitpid(child, &status, 0), child);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
        struct stat saved{};
        ASSERT_EQ(::stat(target.c_str(), &saved), 0);
        EXPECT_EQ(saved.st_uid, mode == 0664 ? service_uid : 0);
        EXPECT_EQ(saved.st_gid, service_gid);
        EXPECT_EQ(saved.st_mode & 0777, mode);
        EXPECT_EQ(contents(), mode == 0664 ? "[]" : "[{\"old\":true}]");
        EXPECT_EQ(std::distance(std::filesystem::directory_iterator(directory),
                                std::filesystem::directory_iterator()), 1);
    }
}
} // namespace
