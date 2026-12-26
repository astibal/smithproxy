#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <future>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>

#include <service/priv_broker.hpp>
#include <service/spawn_actions.hpp>

namespace {

TEST(PrivBrokerSpawnTest, PreservesChannelAndClosesInheritedDescriptors) {
    // Deliberately omit CLOEXEC: the close actions must prevent this leak.
    const int source = ::open("/dev/null", O_RDONLY);
    ASSERT_GE(source, 0);
    const int inherited = ::fcntl(source, F_DUPFD, 64);
    ::close(source);
    ASSERT_GE(inherited, 64);

    auto spawn_shell = [](std::string script, posix_spawn_file_actions_t* actions) {
        char shell[] = "/bin/sh";
        char command[] = "-c";
        char* args[] = {shell, command, script.data(), nullptr};
        char* environment[] = {nullptr};
        pid_t child = -1;
        const int error = ::posix_spawn(&child, shell, actions, nullptr, args, environment);

        if(error) {
            return error;
        }

        int status = 0;
        pid_t waited;

        do {
            waited = ::waitpid(child, &status, 0);
        } while(waited < 0 && errno == EINTR);

        const bool succeeded = waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        return succeeded ? 0 : EIO;
    };

    const auto descriptor_path = "/proc/self/fd/" + std::to_string(inherited);
    EXPECT_EQ(spawn_shell("test -e " + descriptor_path, nullptr), 0);

    posix_spawn_file_actions_t actions;
    int error = ::posix_spawn_file_actions_init(&actions);

    if(!error) {
        error = ::posix_spawn_file_actions_adddup2(&actions, inherited, 3);

        if(!error) {
            error = sx::priv_broker::detail::close_inherited_descriptors(actions, 4);
        }

        if(!error) {
            error = spawn_shell("test -e /proc/self/fd/3 && test ! -e " + descriptor_path, &actions);
        }

        ::posix_spawn_file_actions_destroy(&actions);
    }

    ::close(inherited);
    EXPECT_EQ(error, 0);
}

class TestOperation final: public sx::priv_broker::Operation {
public:
    sx::priv_broker::Reply execute(const sx::priv_broker::Request& request) override {
        ++calls;
        last_opcode = request.opcode;
        return {0, "handled:" + request.payload, -1};
    }

    void shutdown() noexcept override { ++shutdowns; }

    int calls = 0;
    int shutdowns = 0;
    std::uint8_t last_opcode = 0;
};

class ThrowingOperation final: public sx::priv_broker::Operation {
public:
    sx::priv_broker::Reply execute(const sx::priv_broker::Request&) override {
        throw std::runtime_error("test failure");
    }
};

class PrivBrokerTest : public ::testing::Test {
protected:
    void SetUp() override {
        char pattern[] = "./smithproxy-priv-broker-test-XXXXXX";
        const char* created = ::mkdtemp(pattern);
        ASSERT_NE(created, nullptr);
        root_ = created;
        targets_.config = (root_ / "smithproxy.cfg").string();
        targets_.pid = (root_ / "smithproxy.pid").string();
    }

    void TearDown() override {
        sx::priv_broker::stop_local_broker();
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    std::filesystem::path root_;
    sx::priv_broker::Targets targets_;
};

TEST_F(PrivBrokerTest, DirectConfigReadAndAtomicReplacement) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "first\n"), 0);
    struct stat original{};
    ASSERT_EQ(::stat(targets_.config.c_str(), &original), 0);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "first\n");

    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "second\n"), 0);
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "second\n");

    struct stat state{};
    ASSERT_EQ(::stat(targets_.config.c_str(), &state), 0);
    EXPECT_TRUE(S_ISREG(state.st_mode));
    EXPECT_EQ(state.st_mode & 0777, 0640);
    EXPECT_EQ(state.st_uid, original.st_uid);
    EXPECT_EQ(state.st_gid, original.st_gid);
}

TEST_F(PrivBrokerTest, AtomicReplacementPreservesRestrictiveMetadata) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "first\n"), 0);
    ASSERT_EQ(::chmod(targets_.config.c_str(), 0600), 0);

    const int group_count = ::getgroups(0, nullptr);
    ASSERT_GE(group_count, 0);
    std::vector<gid_t> groups(static_cast<std::size_t>(group_count));
    ASSERT_EQ(::getgroups(group_count, groups.data()), group_count);
    const auto alternate_group = std::find_if(groups.begin(), groups.end(), [](gid_t group) {
        return group != ::getegid();
    });
    if(alternate_group == groups.end()) GTEST_SKIP() << "no alternate supplementary group";
    if(::chown(targets_.config.c_str(), static_cast<uid_t>(-1), *alternate_group) != 0) {
        if(errno == EPERM || errno == EINVAL)
            GTEST_SKIP() << "cannot assign alternate supplementary group";
        FAIL() << "cannot assign alternate supplementary group: " << std::strerror(errno);
    }

    struct stat original{};
    ASSERT_EQ(::stat(targets_.config.c_str(), &original), 0);
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "second\n"), 0);

    struct stat replaced{};
    ASSERT_EQ(::stat(targets_.config.c_str(), &replaced), 0);
    EXPECT_EQ(replaced.st_mode & 0777, 0600);
    EXPECT_EQ(replaced.st_uid, original.st_uid);
    EXPECT_EQ(replaced.st_gid, original.st_gid);
}

TEST_F(PrivBrokerTest, DirectReadRejectsSymlink) {
    const auto actual = root_ / "actual.cfg";
    ASSERT_EQ(sx::priv_broker::write_file_atomic(actual.string(), "secret"), 0);
    ASSERT_EQ(::symlink(actual.c_str(), targets_.config.c_str()), 0);
    std::string content;
    errno = 0;
    EXPECT_EQ(sx::priv_broker::read_file(targets_.config, content), -1);
    EXPECT_EQ(errno, ELOOP);
}

TEST_F(PrivBrokerTest, DirectReadRejectsNonRegularFilesWithoutBlocking) {
    ASSERT_EQ(::mkfifo(targets_.config.c_str(), 0600), 0);
    std::string content;
    errno = 0;
    EXPECT_EQ(sx::priv_broker::read_file(targets_.config, content), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(PrivBrokerTest, AtomicWriteRejectsSymlinkAndDirectoryTargets) {
    const auto actual = root_ / "actual.cfg";
    ASSERT_EQ(sx::priv_broker::write_file_atomic(actual.string(), "original"), 0);
    ASSERT_EQ(::symlink(actual.c_str(), targets_.config.c_str()), 0);
    errno = 0;
    EXPECT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "replacement"), -1);
    EXPECT_EQ(errno, EINVAL);

    ASSERT_EQ(::unlink(targets_.config.c_str()), 0);
    ASSERT_EQ(::mkdir(targets_.config.c_str(), 0750), 0);
    errno = 0;
    EXPECT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "replacement"), -1);
    EXPECT_EQ(errno, EINVAL);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(actual.string(), content), 0);
    EXPECT_EQ(content, "original");
}

TEST_F(PrivBrokerTest, ConfigSupportsNativeArchiveSizedPayload) {
    const std::string archive(20U * 1024U * 1024U, 'x');
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, archive), 0);
    EXPECT_EQ(std::filesystem::file_size(targets_.config), archive.size());
}

TEST_F(PrivBrokerTest, ConcurrentAtomicReplacementNeverMixesPayloadsOrLeavesTemps) {
    constexpr unsigned writer_count = 8;
    constexpr unsigned writes_per_writer = 10;
    std::vector<std::string> payloads;
    for(unsigned writer = 0; writer < writer_count; ++writer)
        payloads.emplace_back(4096, static_cast<char>('A' + writer));
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> writers;
    for(unsigned writer = 0; writer < writer_count; ++writer) {
        writers.emplace_back([&, writer] {
            for(unsigned iteration = 0; iteration < writes_per_writer; ++iteration) {
                if(sx::priv_broker::write_file_atomic(targets_.config, payloads[writer]) != 0)
                    failures.fetch_add(1);
            }
        });
    }
    for(auto& writer: writers) writer.join();
    EXPECT_EQ(failures.load(), 0U);
    std::string result;
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, result), 0);
    EXPECT_NE(std::find(payloads.begin(), payloads.end(), result), payloads.end());
    for(const auto& entry: std::filesystem::directory_iterator(root_))
        EXPECT_EQ(entry.path().filename().string().find(".tmp."), std::string::npos);
}

TEST_F(PrivBrokerTest, BackupSuffixIsRestrictedAndComputedByHelper) {
    EXPECT_EQ(sx::priv_broker::write_backup_atomic(targets_.config, "1.2.3", "backup"), 0);
    std::string content;
    EXPECT_EQ(sx::priv_broker::read_file(targets_.config + ".1.2.3.bak.cfg", content), 0);
    EXPECT_EQ(content, "backup");

    errno = 0;
    EXPECT_EQ(sx::priv_broker::write_backup_atomic(targets_.config, "../../escape", "bad"), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(PrivBrokerTest, CfgTarBackupKeepsNativeExtension) {
    const auto archive = (root_ / "smithproxy.cftar").string();
    EXPECT_EQ(sx::priv_broker::write_backup_atomic(archive, "1.2.3", "backup"), 0);

    std::string content;
    EXPECT_EQ(sx::priv_broker::read_file(archive + ".1.2.3.bak.cftar", content), 0);
    EXPECT_EQ(content, "backup");
}

TEST_F(PrivBrokerTest, ConfigInstallBacksUpAndReplacesExpectedGeneration) {
    const auto archive = (root_ / "smithproxy.cftar").string();
    ASSERT_EQ(sx::priv_broker::write_file_atomic(archive, "generation one"), 0);

    ASSERT_EQ(sx::priv_broker::config_install(
                  archive, "generation one", "generation two"), 0);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(archive, content), 0);
    EXPECT_EQ(content, "generation two");
    ASSERT_EQ(sx::priv_broker::read_file(
                  archive + ".previous.bak.cftar", content), 0);
    EXPECT_EQ(content, "generation one");
}

TEST_F(PrivBrokerTest, ConfigInstallRefusesStaleExpectedGeneration) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "current"), 0);

    errno = 0;
    EXPECT_EQ(sx::priv_broker::config_install(
                  targets_.config, "stale", "replacement"), -1);
    EXPECT_EQ(errno, ESTALE);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "current");
    EXPECT_FALSE(std::filesystem::exists(
        targets_.config + ".previous.bak.cfg"));
}

TEST_F(PrivBrokerTest, ConfigInstallSharesOfflineDirectoryLockDomain) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "first"), 0);
    const int directory = ::open(root_.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(directory, 0);
    ASSERT_EQ(::flock(directory, LOCK_EX), 0);

    auto install = std::async(std::launch::async, [&] {
        return sx::priv_broker::config_install(targets_.config, "first", "second");
    });
    EXPECT_EQ(install.wait_for(std::chrono::milliseconds(100)),
              std::future_status::timeout);

    ASSERT_EQ(::flock(directory, LOCK_UN), 0);
    ASSERT_EQ(::close(directory), 0);
    EXPECT_EQ(install.get(), 0);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "second");
}

TEST_F(PrivBrokerTest, ConfigInstallTimesOutWithoutDelayedPublication) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "first"), 0);
    const int directory = ::open(root_.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(directory, 0);
    ASSERT_EQ(::flock(directory, LOCK_EX), 0);

    errno = 0;
    EXPECT_EQ(sx::priv_broker::config_install(
                  targets_.config, "first", "must-not-appear"), -1);
    EXPECT_EQ(errno, ETIMEDOUT);
    ASSERT_EQ(::flock(directory, LOCK_UN), 0);
    ASSERT_EQ(::close(directory), 0);

    std::string content;
    ASSERT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "first");
}

TEST_F(PrivBrokerTest, ServerReadsWritesAndBacksUpOnlyConfiguredTarget) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "initial"), 0);
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    std::string content;
    EXPECT_EQ(client->ping(), 0);
    EXPECT_EQ(client->config_read(content), 0);
    EXPECT_EQ(content, "initial");
    EXPECT_EQ(client->config_write("replacement"), 0);
    EXPECT_EQ(client->config_install("replacement", "installed"), 0);
    EXPECT_EQ(client->config_backup("2.0", "saved"), 0);
    std::string backup;
    EXPECT_EQ(client->config_backup_read("2.0", backup), 0);
    EXPECT_EQ(backup, "saved");
    EXPECT_EQ(client->config_backup("0.9.50.0+10-mod", "git-version"), 0);
    EXPECT_EQ(client->config_backup_read("0.9.50.0+10-mod", backup), 0);
    EXPECT_EQ(backup, "git-version");
    EXPECT_NE(client->config_backup("../escape", "invalid"), 0);
    client.reset();
    helper.join();

    EXPECT_EQ(sx::priv_broker::read_file(targets_.config, content), 0);
    EXPECT_EQ(content, "installed");
    EXPECT_EQ(sx::priv_broker::read_file(
                  targets_.config + ".previous.bak.cfg", content), 0);
    EXPECT_EQ(content, "replacement");
    EXPECT_EQ(sx::priv_broker::read_file(targets_.config + ".2.0.bak.cfg", content), 0);
    EXPECT_EQ(content, "saved");
}

TEST_F(PrivBrokerTest, BackupReadRejectsUnsafeVersionAndMissingFile) {
    std::string content;
    errno = 0;
    EXPECT_EQ(sx::priv_broker::config_backup_read(
                  targets_.config, "../../escape", content), -1);
    EXPECT_EQ(errno, EINVAL);

    errno = 0;
    EXPECT_EQ(sx::priv_broker::config_backup_read(
                  targets_.config, "missing", content), -1);
    EXPECT_EQ(errno, ENOENT);
}

TEST_F(PrivBrokerTest, RegisteredVirtualOperationExtendsProtocolWithoutDispatcherChanges) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    auto operation = std::make_shared<TestOperation>();
    ASSERT_EQ(server.register_operation(200, operation), 0);
    ASSERT_EQ(server.register_operation(201, operation), 0);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_unique<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    sx::priv_broker::Reply response;
    EXPECT_EQ(client->request(200, "alpha", -1, response), 0);
    EXPECT_EQ(response.payload, "handled:alpha");
    EXPECT_EQ(client->request(201, "beta", -1, response), 0);
    EXPECT_EQ(response.payload, "handled:beta");

    // Client destruction closes the channel; one shared capability receives
    // one shutdown callback even when it owns several opcodes.
    client.reset();
    helper.join();
    EXPECT_EQ(operation->calls, 2);
    EXPECT_EQ(operation->last_opcode, 201);
    EXPECT_EQ(operation->shutdowns, 1);
}

TEST_F(PrivBrokerTest, RegistryRejectsInvalidAndDuplicateOpcodes) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    auto operation = std::make_shared<TestOperation>();
    EXPECT_EQ(server.register_operation(202, operation), 0);
    errno = 0;
    EXPECT_EQ(server.register_operation(202, operation), -1);
    EXPECT_EQ(errno, EEXIST);
    errno = 0;
    EXPECT_EQ(server.register_operation(0, operation), -1);
    EXPECT_EQ(errno, EINVAL);
    errno = 0;
    EXPECT_EQ(server.register_operation(203, nullptr), -1);
    EXPECT_EQ(errno, EINVAL);
    ::close(channels[0]);
    ::close(channels[1]);
}

TEST_F(PrivBrokerTest, UnknownAndThrowingOperationsReturnStableErrors) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    ASSERT_EQ(server.register_operation(204, std::make_shared<ThrowingOperation>()), 0);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_unique<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    sx::priv_broker::Reply response;
    errno = 0;
    EXPECT_EQ(client->request(250, {}, -1, response), -1);
    EXPECT_EQ(errno, EOPNOTSUPP);
    errno = 0;
    EXPECT_EQ(client->request(204, {}, -1, response), -1);
    EXPECT_EQ(errno, EIO);
    client.reset();
    helper.join();
}

TEST_F(PrivBrokerTest, PidLifecycleIsExclusiveAndOwned) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    bool exists = true;
    EXPECT_EQ(client->pid_exists(exists), 0);
    EXPECT_FALSE(exists);
    EXPECT_EQ(client->pid_write(12345), 0);
    EXPECT_EQ(client->pid_exists(exists), 0);
    EXPECT_TRUE(exists);
    errno = 0;
    EXPECT_EQ(client->pid_write(12346), -1);
    EXPECT_EQ(errno, EALREADY);
    EXPECT_EQ(client->pid_remove(), 0);
    EXPECT_EQ(client->pid_exists(exists), 0);
    EXPECT_FALSE(exists);
    client.reset();
    helper.join();
}

TEST_F(PrivBrokerTest, PidIsRemovedWhenOwnerChannelCloses) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);
    ASSERT_EQ(client->pid_write(12345), 0);
    ASSERT_TRUE(std::filesystem::exists(targets_.pid));
    client.reset();
    helper.join();
    EXPECT_FALSE(std::filesystem::exists(targets_.pid));
}

TEST_F(PrivBrokerTest, PreexistingPidIsNeverClaimedOrRemoved) {
    {
        std::ofstream pid(targets_.pid);
        ASSERT_TRUE(pid.good());
        pid << "777";
    }
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    errno = 0;
    EXPECT_EQ(client->pid_write(12345), -1);
    EXPECT_EQ(errno, EEXIST);
    client.reset();
    helper.join();

    std::ifstream pid(targets_.pid);
    std::string content;
    pid >> content;
    EXPECT_EQ(content, "777");
}

TEST_F(PrivBrokerTest, RemoveRequiresPidOwnership) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    errno = 0;
    EXPECT_EQ(client->pid_remove(), -1);
    EXPECT_EQ(errno, EPERM);
    client.reset();
    helper.join();
}

TEST_F(PrivBrokerTest, CleanupDoesNotRemoveReplacementAtPidPath) {
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    auto client = std::make_shared<sx::priv_broker::Client>(channels[0], std::chrono::seconds(1));
    ::close(channels[0]);
    ::close(channels[1]);

    ASSERT_EQ(client->pid_write(12345), 0);
    ASSERT_EQ(::unlink(targets_.pid.c_str()), 0);
    {
        std::ofstream replacement(targets_.pid);
        ASSERT_TRUE(replacement.good());
        replacement << "replacement";
        replacement.close();
        ASSERT_TRUE(replacement.good());
    }
    client.reset();
    helper.join();

    std::ifstream replacement(targets_.pid);
    std::string content;
    replacement >> content;
    EXPECT_EQ(content, "replacement");
}

TEST_F(PrivBrokerTest, FacadeRejectsPathsOutsideInstalledAllowlist) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "allowed"), 0);
    ASSERT_EQ(sx::priv_broker::start_local_broker(targets_), 0);
    std::string content;
    EXPECT_EQ(sx::priv_broker::config_read(targets_.config, content), 0);
    EXPECT_EQ(content, "allowed");
    errno = 0;
    EXPECT_EQ(sx::priv_broker::config_read((root_ / "other.cfg").string(), content), -1);
    EXPECT_EQ(errno, EACCES);
    EXPECT_EQ(sx::priv_broker::stop_local_broker(), 0);
}

TEST_F(PrivBrokerTest, MalformedOperationsDoNotPoisonFollowingRequests) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "original"), 0);
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    {
        sx::priv_broker::Client client(channels[0], std::chrono::seconds(1));
        ::close(channels[0]);
        ::close(channels[1]);
        sx::priv_broker::Reply response;
        errno = 0;
        EXPECT_EQ(client.request(static_cast<std::uint8_t>(sx::priv_broker::Opcode::ConfigWrite),
                                 "unexpected-payload", -1, response), -1);
        EXPECT_EQ(errno, EINVAL);
        errno = 0;
        EXPECT_EQ(client.request(static_cast<std::uint8_t>(sx::priv_broker::Opcode::PidWrite),
                                 std::string("12\0injected", 11), -1, response), -1);
        EXPECT_EQ(errno, EINVAL);
        // Neither opcode accepts a path, extra arguments or a caller-owned FD.
        for(auto op : {sx::priv_broker::Opcode::NetworkdStart, sx::priv_broker::Opcode::NetworkdStop}) {
            const auto code = static_cast<std::uint8_t>(op);
            EXPECT_EQ(client.request(code, "unexpected", -1, response), -1);
            EXPECT_EQ(errno, EINVAL);
            const int fd = ::open(targets_.config.c_str(), O_RDONLY);
            EXPECT_GE(fd, 0);
            EXPECT_EQ(client.request(code, {}, fd, response), -1);
            EXPECT_EQ(errno, EINVAL);
            ::close(fd);
        }
        EXPECT_EQ(client.ping(), 0);
        std::string content;
        EXPECT_EQ(client.config_read(content), 0);
        EXPECT_EQ(content, "original");
    }
    helper.join();
}

TEST_F(PrivBrokerTest, OversizedDescriptorContentDoesNotReplaceConfig) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "original"), 0);
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    {
        sx::priv_broker::Client client(channels[0], std::chrono::seconds(2));
        ::close(channels[0]);
        ::close(channels[1]);
        const int content = ::memfd_create("oversized-config", MFD_CLOEXEC);
        ASSERT_GE(content, 0);
        ASSERT_EQ(::ftruncate(content,
                             sx::priv_broker::max_config_payload + 1U), 0);
        sx::priv_broker::Reply response;
        errno = 0;
        EXPECT_EQ(client.request(static_cast<std::uint8_t>(sx::priv_broker::Opcode::ConfigWrite),
                                 {}, content, response), -1);
        EXPECT_EQ(errno, EFBIG);
        ::close(content);
        EXPECT_EQ(client.ping(), 0);
        std::string current;
        EXPECT_EQ(client.config_read(current), 0);
        EXPECT_EQ(current, "original");
    }
    helper.join();
}

TEST_F(PrivBrokerTest, NonSeekableDescriptorCannotReplaceConfig) {
    ASSERT_EQ(sx::priv_broker::write_file_atomic(targets_.config, "original"), 0);
    int channels[2] = {-1, -1};
    ASSERT_EQ(socle::privsep::make_channel_pair(channels), 0);
    sx::priv_broker::Server server(channels[1], targets_);
    std::thread helper([&server] { EXPECT_EQ(server.run(), 0); });
    {
        sx::priv_broker::Client client(channels[0], std::chrono::seconds(1));
        ::close(channels[0]);
        ::close(channels[1]);
        int pipefd[2] = {-1, -1};
        ASSERT_EQ(::pipe2(pipefd, O_CLOEXEC), 0);
        sx::priv_broker::Reply response;
        errno = 0;
        EXPECT_EQ(client.request(static_cast<std::uint8_t>(sx::priv_broker::Opcode::ConfigWrite),
                                 {}, pipefd[0], response), -1);
        EXPECT_EQ(errno, ESPIPE);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        std::string current;
        EXPECT_EQ(client.config_read(current), 0);
        EXPECT_EQ(current, "original");
    }
    helper.join();
}

} // namespace
