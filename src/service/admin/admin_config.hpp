#pragma once

#include <utils/input_filter.hpp>

#include <optional>
#include <string>
#include <string_view>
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

struct Administrator {
    std::string name;
    bool enabled = true;
    // Missing is an explicit initial credential state. It never authenticates
    // as an empty password and must be replaced before a session is granted.
    std::optional<std::string> password_verifier;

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

    // Authenticates one enabled administrator. Returns pam_candidate when this
    // name has no local record and PAM must decide its administrator access.
    [[nodiscard]] AuthenticationStatus authenticate(
        std::string_view name, std::string_view password) const;

    // Inserts or replaces one validated administrator by name.
    void upsert(Administrator administrator);

    // Removes one administrator and reports whether the name existed.
    bool remove(std::string_view name);

private:
    std::vector<Administrator> administrators_;
};

} // namespace sx::admin
