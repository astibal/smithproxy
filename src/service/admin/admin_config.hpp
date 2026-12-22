#pragma once

#include <utils/input_filter.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sx::admin {

inline constexpr int config_schema_version = 1;
inline constexpr std::string_view config_path = "admin.cfg";

// Shared transport-boundary limits. Empty current passwords must reach Core
// so an unset account can request initialization; persisted candidates cannot.
inline constexpr sx::validate::TextInputRules login_name_input {
    1U, 255U, false,
};
inline constexpr sx::validate::TextInputRules current_password_input {
    0U, 256U, false,
};
inline constexpr sx::validate::TextInputRules new_password_input {
    1U, 256U, false,
};
inline constexpr std::size_t maximum_authorized_keys = 32U;
// Keep one key plus bounded JSON metadata below AuthSocket's 4096-byte packet.
inline constexpr std::size_t maximum_authorized_key_bytes = 3072U;

enum class PasswordTransport { ssh, local, http };

enum class AuthenticationStatus {
    pam_candidate,
    denied,
    password_change_required,
    authenticated,
};

// Administrator identifiers are shared by persistent storage and every
// management transport.
// Returns true only for names that can safely identify one managed account.
bool valid_name(std::string_view value);

// Accepts one OpenSSH public-key value without leading authorized_keys options:
// `<key type> <base64 key blob> [comment]`. Comments are stored as labels but
// do not participate in authentication or duplicate-key detection.
bool valid_authorized_key(std::string_view value);

// Returns the canonical type-and-blob identity after validating the complete
// stored value. The returned view deliberately excludes an optional comment.
std::optional<std::string_view> authorized_key_identity(std::string_view value);

struct Administrator {
    Administrator(std::string name, bool enabled,
        std::optional<std::string> password_verifier,
        std::vector<std::string> authorized_keys = {},
        bool password_authentication = true)
        : name(std::move(name)),
          enabled(enabled),
          password_verifier(std::move(password_verifier)),
          authorized_keys(std::move(authorized_keys)),
          password_authentication(password_authentication) {}

    std::string name;
    bool enabled = true;
    // Missing is an explicit initial credential state. It never authenticates
    // as an empty password and must be replaced before a session is granted.
    std::optional<std::string> password_verifier;
    std::vector<std::string> authorized_keys;
    bool password_authentication = true;

    bool operator==(const Administrator& other) const noexcept;
};

// Owns the typed representation of admin.cfg. Parsing is deliberately strict:
// invalid credentials must never become a partially active configuration.
class Admins {
public:
    // Builds the only valid missing-config replacement: one enabled admin
    // account whose password must be initialized before any session opens.
    static Admins initial();

    // Parses and validates the complete admin.cfg resource. Invalid schemas,
    // duplicate names and unsupported password verifiers are rejected.
    static Admins parse(std::string_view content);

    // Serializes the complete typed model into canonical admin.cfg content.
    [[nodiscard]] std::string serialize() const;
    [[nodiscard]] const std::vector<Administrator>& administrators() const noexcept;
    [[nodiscard]] const Administrator* find(std::string_view name) const noexcept;

    // Authenticates one enabled administrator by password. Returns
    // pam_candidate when this name has no local record and PAM must decide its
    // administrator access.
    [[nodiscard]] AuthenticationStatus authenticate_password(
        std::string_view name, std::string_view password,
        PasswordTransport transport = PasswordTransport::ssh) const;

    // Authorizes a previously authenticated public key for one enabled native
    // administrator. PAM identities have no persistent record to which Core
    // could safely bind a key.
    [[nodiscard]] bool authorize_public_key(
        std::string_view name, std::string_view public_key) const;

    // Inserts or replaces one validated administrator by name.
    void upsert(Administrator administrator);

    // Removes one administrator and reports whether the name existed.
    bool remove(std::string_view name);

private:
    std::vector<Administrator> administrators_;
};

} // namespace sx::admin
