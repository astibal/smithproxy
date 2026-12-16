#include <service/cli/ssh_identity.hpp>

#include <libssh/libssh.h>
#include <libssh/libssh_version.h>

#include <memory>

namespace sx::comm::cli {
namespace {

struct KeyDeleter {
    void operator()(ssh_key value) const noexcept {
        if(value) ssh_key_free(value);
    }
};

struct TextDeleter {
    void operator()(char* value) const noexcept {
        if(value) ssh_string_free_char(value);
    }
};

} // namespace

std::optional<std::string> generate_admin_host_key() {
    ssh_key generated = nullptr;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 2)
    if(ssh_pki_generate_key(SSH_KEYTYPE_ED25519, nullptr, &generated) != SSH_OK ||
       !generated) {
#else
    if(ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &generated) != SSH_OK || !generated) {
#endif
        return std::nullopt;
    }
    const std::unique_ptr<ssh_key_struct, KeyDeleter> key(generated);

    char* exported = nullptr;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 11, 0)
    const int result = ssh_pki_export_privkey_base64_format(
        key.get(), nullptr, nullptr, nullptr, &exported, SSH_FILE_FORMAT_OPENSSH);
#else
    const int result = ssh_pki_export_privkey_base64(
        key.get(), nullptr, nullptr, nullptr, &exported);
#endif
    if(result != SSH_OK || !exported) {
        return std::nullopt;
    }
    const std::unique_ptr<char, TextDeleter> text(exported);
    return std::string(text.get());
}

bool valid_admin_host_key(const std::string& content) {
    if(content.empty() || content.size() > 65536) return false;

    ssh_key imported = nullptr;
    const int result = ssh_pki_import_privkey_base64(
        content.c_str(), nullptr, nullptr, nullptr, &imported);
    const std::unique_ptr<ssh_key_struct, KeyDeleter> key(imported);
    return result == SSH_OK && key &&
        ssh_key_is_private(key.get()) == 1 &&
        ssh_key_type(key.get()) == SSH_KEYTYPE_ED25519;
}

} // namespace sx::comm::cli
