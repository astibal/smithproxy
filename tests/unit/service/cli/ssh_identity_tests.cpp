#include <service/cli/ssh_identity.hpp>

#include <gtest/gtest.h>
#include <libssh/libssh.h>
#include <libssh/libssh_version.h>

TEST(SshIdentity, GeneratesEd25519PrivateKey) {
    const auto encoded = sx::comm::cli::generate_admin_host_key();
    ASSERT_TRUE(encoded);
    EXPECT_FALSE(encoded->empty());

    ssh_key key = nullptr;
    ASSERT_EQ(SSH_OK, ssh_pki_import_privkey_base64(
        encoded->c_str(), nullptr, nullptr, nullptr, &key));
    ASSERT_NE(nullptr, key);
    EXPECT_EQ(SSH_KEYTYPE_ED25519, ssh_key_type(key));
    EXPECT_EQ(1, ssh_key_is_private(key));
    ssh_key_free(key);
    EXPECT_TRUE(sx::comm::cli::valid_admin_host_key(*encoded));
}

TEST(SshIdentity, RejectsMissingAndMalformedPrivateKeys) {
    EXPECT_FALSE(sx::comm::cli::valid_admin_host_key(""));
    EXPECT_FALSE(sx::comm::cli::valid_admin_host_key("not a private key"));

    ssh_key generated = nullptr;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 2)
    ASSERT_EQ(SSH_OK, ssh_pki_generate_key(SSH_KEYTYPE_RSA, nullptr, &generated));
#else
    ASSERT_EQ(SSH_OK, ssh_pki_generate(SSH_KEYTYPE_RSA, 2048, &generated));
#endif
    ASSERT_NE(nullptr, generated);
    char* exported = nullptr;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 11, 0)
    ASSERT_EQ(SSH_OK, ssh_pki_export_privkey_base64_format(
        generated, nullptr, nullptr, nullptr, &exported, SSH_FILE_FORMAT_OPENSSH));
#else
    ASSERT_EQ(SSH_OK, ssh_pki_export_privkey_base64(
        generated, nullptr, nullptr, nullptr, &exported));
#endif
    ASSERT_NE(nullptr, exported);
    EXPECT_FALSE(sx::comm::cli::valid_admin_host_key(exported));
    ssh_string_free_char(exported);
    ssh_key_free(generated);
}
