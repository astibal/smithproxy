#include <service/auth/runtime_credentials.hpp>

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

class RuntimeCredentialsTest : public ::testing::Test {
protected:
    void SetUp() override {
        auto pattern = (std::filesystem::temp_directory_path() /
                        "smithproxy-runtime-credentials-XXXXXX").string();
        auto buffer = std::vector<char>(pattern.begin(), pattern.end());
        buffer.push_back('\0');
        const auto* created = ::mkdtemp(buffer.data());
        ASSERT_NE(created, nullptr);
        directory_ = created;
    }

    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(directory_, error);
    }

    sx::auth::RuntimeCredentialSpec spec() const {
        return {
            true,
            directory_ / "current.key",
            directory_ / "previous.key",
            std::chrono::minutes(5),
            std::chrono::hours(24),
            std::chrono::hours(1),
        };
    }

    void write(const std::filesystem::path& path, const std::string& value) {
        std::ofstream output(path);
        ASSERT_TRUE(output.good());
        output << value;
        output.close();
        ASSERT_EQ(::chmod(path.c_str(), 0640), 0);
    }

    void set_modified_time(
        const std::filesystem::path& path,
        const std::chrono::system_clock::time_point value) {
        const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(value);
        const auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(
            value - seconds);
        const struct timespec timestamps[2] = {
            {seconds.time_since_epoch().count(), nanoseconds.count()},
            {seconds.time_since_epoch().count(), nanoseconds.count()},
        };
        ASSERT_EQ(::utimensat(AT_FDCWD, path.c_str(), timestamps, 0), 0);
    }

    std::filesystem::path directory_;
};

TEST_F(RuntimeCredentialsTest, AdoptsFreshLauncherSeed) {
    const std::string seed(64U, 'a');
    write(spec().current_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        spec(), [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    ASSERT_TRUE(published.current);
    EXPECT_EQ(*published.current, seed);
    EXPECT_FALSE(published.previous);
}

TEST_F(RuntimeCredentialsTest, RotatesStaleBootSeedIntoBoundedOverlap) {
    const std::string seed(64U, 'b');
    const auto policy = spec();
    write(policy.current_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    const auto now = std::chrono::system_clock::now();
    ASSERT_TRUE(pair.reconcile(now + std::chrono::minutes(10)));
    ASSERT_TRUE(published.current);
    ASSERT_TRUE(published.previous);
    EXPECT_NE(*published.current, seed);
    EXPECT_EQ(*published.previous, seed);
}

TEST_F(RuntimeCredentialsTest, RejectsAncientBootSeedFromOverlap) {
    const std::string seed(64U, 'c');
    const auto policy = spec();
    write(policy.current_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    const auto now = std::chrono::system_clock::now();
    ASSERT_TRUE(pair.reconcile(now + std::chrono::hours(30)));
    ASSERT_TRUE(published.current);
    EXPECT_NE(*published.current, seed);
    EXPECT_FALSE(published.previous);
    EXPECT_FALSE(std::filesystem::exists(policy.previous_path));
}

TEST_F(RuntimeCredentialsTest, RemovesPreviousAfterOverlap) {
    const auto policy = spec();
    write(policy.current_path, std::string(64U, 'd'));
    write(policy.previous_path, std::string(64U, 'e'));
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    const auto initial = std::chrono::system_clock::now();
    ASSERT_TRUE(pair.reconcile(initial));
    ASSERT_TRUE(published.previous);
    ASSERT_TRUE(pair.reconcile(initial + std::chrono::hours(2)));
    EXPECT_FALSE(published.previous);
    EXPECT_FALSE(std::filesystem::exists(policy.previous_path));
}

TEST_F(RuntimeCredentialsTest, ReconciliationDoesNotRefreshPreviousDeadline) {
    const auto policy = spec();
    const auto generation_time = std::chrono::system_clock::now();
    write(policy.current_path, std::string(64U, 'f'));
    write(policy.previous_path, std::string(64U, 'g'));
    set_modified_time(policy.previous_path, generation_time);

    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile(generation_time + std::chrono::minutes(10)));
    ASSERT_TRUE(published.previous_valid_until);
    const auto original_deadline = *published.previous_valid_until;

    // Changing only filesystem metadata must not create a fresh overlap.
    set_modified_time(policy.previous_path, generation_time + std::chrono::minutes(19));
    ASSERT_TRUE(pair.reconcile(generation_time + std::chrono::minutes(20)));
    ASSERT_TRUE(published.previous_valid_until);
    EXPECT_EQ(*published.previous_valid_until, original_deadline);
}

TEST_F(RuntimeCredentialsTest, ChangesCurrentCredentialOnSchedule) {
    const auto policy = spec();
    const std::string seed(64U, 'j');
    write(policy.current_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    const auto initial = std::chrono::system_clock::now();
    ASSERT_TRUE(pair.reconcile(initial));
    ASSERT_TRUE(pair.reconcile(initial + policy.rotation_interval));
    ASSERT_TRUE(published.current);
    EXPECT_NE(*published.current, seed);
}

TEST_F(RuntimeCredentialsTest, RejectsFutureDatedLauncherSeed) {
    const auto policy = spec();
    const std::string seed(64U, 'k');
    const auto now = std::chrono::system_clock::now();
    write(policy.current_path, seed);
    set_modified_time(policy.current_path, now + std::chrono::minutes(2));
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile(now));
    ASSERT_TRUE(published.current);
    EXPECT_NE(*published.current, seed);
}

TEST_F(RuntimeCredentialsTest, ReplacesCredentialWithUnsafePermissions) {
    const auto policy = spec();
    const std::string unsafe(64U, 'l');
    write(policy.current_path, unsafe);
    ASSERT_EQ(::chmod(policy.current_path.c_str(), 0660), 0);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    ASSERT_TRUE(published.current);
    EXPECT_NE(*published.current, unsafe);

    struct stat metadata {};
    ASSERT_EQ(::stat(policy.current_path.c_str(), &metadata), 0);
    EXPECT_EQ(metadata.st_mode & 0777, 0640);
}

TEST_F(RuntimeCredentialsTest, ReplacesSymlinkWithoutFollowingIt) {
    const auto policy = spec();
    const auto target = directory_ / "outside.key";
    const std::string outside(64U, 'm');
    write(target, outside);
    ASSERT_EQ(::symlink(target.c_str(), policy.current_path.c_str()), 0);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    ASSERT_TRUE(published.current);
    EXPECT_NE(*published.current, outside);
    EXPECT_FALSE(std::filesystem::is_symlink(policy.current_path));

    std::ifstream preserved(target);
    std::string preserved_value;
    preserved >> preserved_value;
    EXPECT_EQ(preserved_value, outside);
}

TEST_F(RuntimeCredentialsTest, RemovesDuplicatePreviousGeneration) {
    const auto policy = spec();
    const std::string seed(64U, 'n');
    write(policy.current_path, seed);
    write(policy.previous_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    ASSERT_TRUE(published.current);
    EXPECT_FALSE(published.previous);
    EXPECT_FALSE(std::filesystem::exists(policy.previous_path));
}

TEST_F(RuntimeCredentialsTest, RejectsUnsafeParentWithoutChangingItsMode) {
    const auto shared = directory_ / "shared";
    ASSERT_TRUE(std::filesystem::create_directory(shared));
    ASSERT_EQ(::chmod(shared.c_str(), 0777), 0);
    auto policy = spec();
    policy.current_path = shared / "current.key";
    policy.previous_path = shared / "previous.key";
    sx::auth::RuntimeCredentialSnapshot published{
        std::string(64U, 'o'), std::string(64U, 'p'), std::nullopt};
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    EXPECT_FALSE(pair.reconcile());
    EXPECT_FALSE(published.current);
    EXPECT_FALSE(published.previous);

    struct stat metadata {};
    ASSERT_EQ(::stat(shared.c_str(), &metadata), 0);
    EXPECT_EQ(metadata.st_mode & 0777, 0777);
}

TEST_F(RuntimeCredentialsTest, IgnoresReplacementAfterCoreAssumesOwnership) {
    const auto policy = spec();
    const std::string seed(64U, 'f');
    const std::string replacement(64U, 'g');
    write(policy.current_path, seed);
    sx::auth::RuntimeCredentialSnapshot published;
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    write(policy.current_path, replacement);
    ASSERT_TRUE(pair.reconcile());
    ASSERT_TRUE(published.current);
    EXPECT_EQ(*published.current, seed);

    std::ifstream current(policy.current_path);
    std::string restored;
    current >> restored;
    EXPECT_EQ(restored, seed);
}

TEST_F(RuntimeCredentialsTest, DisabledCredentialRemovesPublishedGenerations) {
    auto policy = spec();
    write(policy.current_path, std::string(64U, 'h'));
    write(policy.previous_path, std::string(64U, 'i'));
    policy.enabled = false;
    sx::auth::RuntimeCredentialSnapshot published{
        std::string(64U, 'h'), std::string(64U, 'i'), std::nullopt};
    sx::auth::RuntimeCredentialPair pair(
        policy, [&published](const auto& snapshot) { published = snapshot; });

    ASSERT_TRUE(pair.reconcile());
    EXPECT_FALSE(published.current);
    EXPECT_FALSE(published.previous);
    EXPECT_FALSE(std::filesystem::exists(policy.current_path));
    EXPECT_FALSE(std::filesystem::exists(policy.previous_path));
}

TEST(RuntimeCredentialConfigTest, ParsesIndependentCredentialPolicies) {
    const auto policy = sx::auth::parse_gui_runtime_credentials(R"(
        gui = {
          smithproxy = {
            credential_enabled = false;
            api_token_file = "/run/custom/api";
            previous_api_token_file = "/run/custom/api.previous";
            credential_rotation_seconds = 7200L;
          };
          gateway = {
            credential_enabled = true;
            secret_file = "/run/custom/gateway";
            previous_secret_file = "/run/custom/gateway.previous";
            credential_overlap_seconds = 120L;
          };
        };
    )");

    EXPECT_FALSE(policy.management_api.enabled);
    EXPECT_EQ(policy.management_api.current_path, "/run/custom/api");
    EXPECT_EQ(policy.management_api.rotation_interval, std::chrono::hours(2));
    EXPECT_TRUE(policy.gateway.enabled);
    EXPECT_EQ(policy.gateway.previous_path, "/run/custom/gateway.previous");
    EXPECT_EQ(policy.gateway.overlap, std::chrono::minutes(2));
}

TEST(RuntimeCredentialConfigTest, IsolatesDefaultRuntimePathsByTenant) {
    const auto primary = sx::auth::default_gui_runtime_credentials(0);
    const auto tenant = sx::auth::default_gui_runtime_credentials(7);

    EXPECT_EQ(primary.management_api.current_path, "/run/smithproxy/gui-api.key");
    EXPECT_EQ(
        tenant.management_api.current_path,
        "/run/smithproxy/tenant-7/gui-api.key");
    EXPECT_EQ(
        tenant.gateway.previous_path,
        "/run/smithproxy/tenant-7/gui-gateway.previous.key");
}

TEST(RuntimeCredentialConfigTest, KeepsTenantDefaultsForUnspecifiedPaths) {
    const auto policy = sx::auth::parse_gui_runtime_credentials(R"(
        gui = {
          smithproxy = { credential_rotation_seconds = 7200L; };
        };
    )", 3);

    EXPECT_EQ(
        policy.management_api.current_path,
        "/run/smithproxy/tenant-3/gui-api.key");
}

TEST(RuntimeCredentialConfigTest, DerivesPreviousGenerationBesideCustomCurrentPath) {
    const auto policy = sx::auth::parse_gui_runtime_credentials(R"(
        gui = {
          smithproxy = { api_token_file = "/srv/runtime/api-token"; };
          gateway = { secret_file = "/srv/runtime/gateway-secret"; };
        };
    )");

    EXPECT_EQ(policy.management_api.previous_path, "/srv/runtime/api-token.previous");
    EXPECT_EQ(policy.gateway.previous_path, "/srv/runtime/gateway-secret.previous");
}

TEST(RuntimeCredentialConfigTest, RejectsUnsafeCredentialGenerationLayout) {
    EXPECT_THROW(
        sx::auth::parse_gui_runtime_credentials(R"(
            gui = { smithproxy = {
              api_token_file = "/run/current/api";
              previous_api_token_file = "/run/previous/api";
            }; };
        )"),
        std::invalid_argument);
    EXPECT_THROW(
        sx::auth::parse_gui_runtime_credentials(R"(
            gui = { gateway = {
              secret_file = "/run/shared/gateway";
              previous_secret_file = "/run/shared/gateway";
            }; };
        )"),
        std::invalid_argument);
}

} // namespace
