#include <gtest/gtest.h>

#include <service/admin/admin_config.hpp>
#include <utils/crypto.hpp>

#include <string>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view test_public_key =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";
constexpr std::string_view test_public_key_with_comment =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/ astib@razer";
constexpr std::string_view test_rsa_public_key =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDIlbkckYNvZ3SaAZ5dDP5kAQQXk5Zymi1jYeM22ASecZjrxasiCDvOu7mmuctbSfUqwIPlLL/RjO91kPX4VvRE3kSFsCK9+xa+3T//jGeXXnw+4u3pJ3M8KGgrqmn5kwg9lVCTCNfUK+AfTqhSClA/6yjdUsPragi5yC4rjJaS86QSLmtRuKQiyyv2UJpWAaHgx6r/W77b9E3fp0lVzuJH1Qa+2W24/KEf3gJtIdVipPSAABfPp0wJTkOhtFJNEF8LpcenK892ILbNpVEewxEykj/QIjEpzpIY/tp0lwKxgUFOBEcvwagij2Az6lPnq8dZZkYnDJMD+CsN2PA3vn3b";
constexpr std::string_view test_ecdsa_p256_public_key =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKLbD77qhjRCu23y1q2WWPbVEkRgyHY8fmPUNRpsXkQT9ggxVP2LayBfGXW9LJHpgzqMJB/kHPjJ3LGpXvA1HiU=";
constexpr std::string_view test_ecdsa_p384_public_key =
    "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJfXqYtTfNyXisUBHgFLjF9/oPvHEapo6GwEAqm4AdGYetUuySyuCZa47DKcvgTQJE8mdjgwN9VwirNjI+lZRbEDPOjeJ1vediwH9iw1hlbpoWKuVsKCJpkUezDw+Nf/ZA==";
constexpr std::string_view test_ecdsa_p521_public_key =
    "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACmU1neiimEKtEh+7HIyH8hro+hkMz+p7tRRlgmDKRZTb/cvEbqjHPtdIh6CuWG0Z32B+3+GphVCjkOfwCuOe1BRwDF7aSBBkZj9+KTsGB8pVmBPppD4x6zNBLQ5QeTbq46COKzdURndtc1x9MOqp+xuktvUTh2zzrpVUFvWWXRZLNhoQ==";

std::string verifier(std::string_view password = "test password") {
    auto result = sx::crypto::password_verifier(password);
    if(!result) throw std::runtime_error("cannot create test password verifier");
    return std::move(*result);
}

} // namespace

TEST(AdminConfig, InitialConfigContainsOnlyEnabledAdminWithUnsetPassword) {
    const auto initial = sx::admin::Admins::initial();

    ASSERT_EQ(initial.administrators().size(), 1U);
    const auto& admin = initial.administrators().front();
    EXPECT_EQ(admin.name, "admin");
    EXPECT_TRUE(admin.enabled);
    EXPECT_FALSE(admin.password_verifier.has_value());
    EXPECT_EQ(
        initial.authenticate_password("admin", ""),
        sx::admin::AuthenticationStatus::password_change_required);
}

TEST(AdminConfig, RoundTripsTypedAdministratorRecords) {
    sx::admin::Admins config;
    const auto first_verifier = verifier("first password");
    const auto second_verifier = verifier("second password");
    config.upsert({
        "alice@example.test", true, first_verifier,
        {std::string(test_public_key_with_comment)},
    });
    config.upsert({"disabled-admin", false, second_verifier});

    const auto parsed = sx::admin::Admins::parse(config.serialize());

    ASSERT_EQ(parsed.administrators().size(), 2U);
    EXPECT_EQ(parsed.administrators()[0],
              (sx::admin::Administrator{
                  "alice@example.test", true, first_verifier,
                  {std::string(test_public_key_with_comment)},
              }));
    EXPECT_EQ(parsed.administrators()[1],
              (sx::admin::Administrator{"disabled-admin", false, second_verifier}));
}

TEST(AdminConfig, PublicKeysAuthorizeOnlyTheirEnabledNativeAdministrator) {
    sx::admin::Admins config;
    config.upsert({
        "alice", true, verifier("alice password"),
        {std::string(test_public_key_with_comment)},
    });
    config.upsert({
        "disabled", false, verifier("disabled password"),
        {std::string(test_public_key)},
    });

    EXPECT_TRUE(config.authorize_public_key("alice", test_public_key));
    EXPECT_FALSE(config.authorize_public_key("bob", test_public_key));
    EXPECT_FALSE(config.authorize_public_key("disabled", test_public_key));
    EXPECT_FALSE(config.authorize_public_key(
        "alice", "ssh-ed25519 AAAAC3NzaWrongKey"));
}

TEST(AdminConfig, ValidatesAuthorizedKeyInputMatrix) {
    const std::string valid_key{test_public_key};
    const std::string valid_key_with_long_comment =
        valid_key + " deployment key on workstation";
    const std::string embedded_nul = valid_key + std::string{"\0suffix", 7U};
    const std::string oversized = "ssh-ed25519 " + std::string(
        sx::admin::maximum_authorized_key_bytes, 'A');

    const std::vector<std::pair<std::string, bool>> cases{
        {valid_key, true},
        {std::string(test_public_key_with_comment), true},
        {valid_key_with_long_comment, true},
        {std::string(test_rsa_public_key), true},
        {std::string(test_ecdsa_p256_public_key), true},
        {std::string(test_ecdsa_p384_public_key), true},
        {std::string(test_ecdsa_p521_public_key), true},
        {"", false},
        {"ssh-ed25519", false},
        {"ssh-ed25519 ", false},
        {valid_key + " ", false},
        {"ssh-ed25519 AAAA!3NzaC1lZDI1NTE5AAAAIA==", false},
        {"ssh-ed25519 AAAA=3NzaC1lZDI1NTE5AAAAIA==", false},
        {"ssh-ed25519 AAA", false},
        {"ssh-ed25519 AAAAAA==", false},
        {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", false},
        {"ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/", false},
        {"ssh-dss AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/", false},
        {valid_key + " comment\ncontrol", false},
        {embedded_nul, false},
        {oversized, false},
    };

    for(const auto& [key, expected] : cases) {
        SCOPED_TRACE(::testing::PrintToString(key));
        EXPECT_EQ(sx::admin::valid_authorized_key(key), expected);
    }
}

TEST(AdminConfig, SshKeyOnlyAdministratorRetainsLocalAndWebPasswordLogin) {
    sx::admin::Admins config;
    config.upsert({
        "alice", true, verifier("alice password"),
        {std::string(test_public_key)}, false,
    });

    EXPECT_EQ(
        config.authenticate_password("alice", "alice password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_TRUE(config.authorize_public_key("alice", test_public_key));

    const auto parsed = sx::admin::Admins::parse(config.serialize());
    ASSERT_NE(parsed.find("alice"), nullptr);
    EXPECT_FALSE(parsed.find("alice")->password_authentication);
    using Transport = sx::admin::PasswordTransport;
    using Status = sx::admin::AuthenticationStatus;
    for(const auto transport : {Transport::local, Transport::http}) {
        EXPECT_EQ(parsed.authenticate_password("alice", "alice password", transport),
                  Status::authenticated);
        EXPECT_EQ(parsed.authenticate_password("alice", "wrong", transport), Status::denied);
    }

    auto legacy = parsed.serialize();
    for(const auto field : {"ssh_password_authentication", "ssh_authorized_keys"}) {
        const auto offset = legacy.find(field);
        ASSERT_NE(offset, std::string::npos);
        legacy.erase(offset, 4);
    }
    const auto migrated = sx::admin::Admins::parse(legacy);
    EXPECT_EQ(migrated.serialize(), parsed.serialize());
    EXPECT_EQ(migrated.authenticate_password("alice", "alice password", Transport::ssh),
              Status::denied);
    legacy.insert(legacy.find("password_authentication"), "ssh_password_authentication = true; ");
    EXPECT_THROW(sx::admin::Admins::parse(legacy), std::invalid_argument);
}

TEST(AdminConfig, MissingPasswordAuthenticationFieldDefaultsToEnabled) {
    const auto password = verifier("alice password");
    const auto parsed = sx::admin::Admins::parse(
        "admin = { schema_version = 1; administrators = ("
        "{ name = \"alice\"; enabled = true; password_verifier = \"" +
        password + "\"; } ); };"
    );

    ASSERT_NE(parsed.find("alice"), nullptr);
    EXPECT_TRUE(parsed.find("alice")->password_authentication);
    EXPECT_EQ(
        parsed.authenticate_password("alice", "alice password"),
        sx::admin::AuthenticationStatus::authenticated);
}

TEST(AdminConfig, RoundTripsExplicitUnsetCredential) {
    sx::admin::Admins config;
    config.upsert({"admin", true, std::nullopt});

    const auto serialized = config.serialize();
    const auto parsed = sx::admin::Admins::parse(serialized);

    EXPECT_EQ(serialized.find("password_verifier"), std::string::npos);
    ASSERT_NE(parsed.find("admin"), nullptr);
    EXPECT_FALSE(parsed.find("admin")->password_verifier.has_value());
    EXPECT_EQ(
        parsed.authenticate_password("admin", ""),
        sx::admin::AuthenticationStatus::password_change_required);
    EXPECT_EQ(
        parsed.authenticate_password("admin", "arbitrary password"),
        sx::admin::AuthenticationStatus::password_change_required);
}

TEST(AdminConfig, UpdatesAndRemovesAdministratorsByStableName) {
    sx::admin::Admins config;
    config.upsert({"admin", true, verifier("initial password")});
    const auto replacement = verifier("replacement password");

    config.upsert({"admin", false, replacement});

    ASSERT_EQ(config.administrators().size(), 1U);
    ASSERT_NE(config.find("admin"), nullptr);
    EXPECT_FALSE(config.find("admin")->enabled);
    EXPECT_EQ(config.find("admin")->password_verifier, std::optional{replacement});
    EXPECT_TRUE(config.remove("admin"));
    EXPECT_FALSE(config.remove("admin"));
    EXPECT_EQ(config.find("admin"), nullptr);
}

TEST(AdminConfig, AuthenticatesEnabledAdministratorsWithoutLeakingUnknownNames) {
    sx::admin::Admins config;
    config.upsert({"alice", true, verifier("correct password")});
    config.upsert({"disabled", false, verifier("disabled password")});
    config.upsert({"initial", true, std::nullopt});
    config.upsert({"disabled-initial", false, std::nullopt});

    EXPECT_EQ(config.authenticate_password("alice", "correct password"),
              sx::admin::AuthenticationStatus::authenticated);
    EXPECT_EQ(config.authenticate_password("alice", "wrong password"),
              sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(config.authenticate_password("disabled", "disabled password"),
              sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(config.authenticate_password("initial", ""),
              sx::admin::AuthenticationStatus::password_change_required);
    EXPECT_EQ(config.authenticate_password("disabled-initial", ""),
              sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(config.authenticate_password("missing", "correct password"),
              sx::admin::AuthenticationStatus::pam_candidate);
}

TEST(AdminConfig, RejectsUnknownSchemaIncompleteRecordsAndDuplicateNames) {
    const auto password = verifier();
    EXPECT_THROW(sx::admin::Admins::parse(R"(
        admin = { schema_version = 2; administrators = (); };
    )"), std::invalid_argument);
    EXPECT_THROW(sx::admin::Admins::parse(R"(
        admin = { schema_version = 1; administrators = ({ name = "admin"; }); };
    )"), std::invalid_argument);
    EXPECT_THROW(sx::admin::Admins::parse(
        "admin = { schema_version = 1; administrators = ("
        "{ name = \"admin\"; enabled = true; password_verifier = \"" + password + "\"; },"
        "{ name = \"admin\"; enabled = false; password_verifier = \"" + password + "\"; }"
        "); };"), std::invalid_argument);
    EXPECT_THROW(sx::admin::Admins::parse(R"(
        admin = { schema_version = 1; administrators = (); unexpected = true; };
    )"), std::invalid_argument);
    EXPECT_THROW(sx::admin::Admins::parse(R"(
        admin = { schema_version = 1; administrators = (
            { name = "admin"; enabled = true; password_authentication = false; }
        ); };
    )"), std::invalid_argument);
}

TEST(AdminConfig, RejectsInvalidNamesAndPasswordVerifiersBeforeSerialization) {
    sx::admin::Admins config;

    EXPECT_THROW(config.upsert({"name with spaces", true, verifier()}), std::invalid_argument);
    EXPECT_THROW(config.upsert({u8"ádmin", true, verifier()}), std::invalid_argument);
    EXPECT_THROW(config.upsert({"admin", true, "plaintext"}), std::invalid_argument);
    EXPECT_THROW(config.upsert({
        "admin", true, verifier(), {"ssh-ed25519 not+a+key comment"},
    }), std::invalid_argument);
    EXPECT_THROW(config.upsert({
        "admin", true, verifier(),
        {std::string(test_public_key), std::string(test_public_key_with_comment)},
    }), std::invalid_argument);
    EXPECT_THROW(config.upsert({
        "admin", true, verifier(), {}, false,
    }), std::invalid_argument);
    EXPECT_TRUE(config.administrators().empty());
}
