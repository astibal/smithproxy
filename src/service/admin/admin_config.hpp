#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace sx::admin {

inline constexpr int config_schema_version = 1;

enum class AuthenticationStatus {
    pam_managed,
    denied,
    authenticated,
};

// Administrator identifiers are shared by enrollment, persistent storage,
// and every management transport.
// Returns true only for names that can safely identify one managed account.
bool valid_name(std::string_view value);

struct Administrator {
    std::string name;
    bool enabled = true;
    std::string password_verifier;

    bool operator==(const Administrator& other) const noexcept;
};

// Owns the typed representation of admin.cfg. Parsing is deliberately strict:
// invalid credentials must never become a partially active configuration.
class Admins {
public:
    // Parses and validates the complete admin.cfg resource. Invalid schemas,
    // duplicate names and unsupported password verifiers are rejected.
    static Admins parse(std::string_view content);

    // Serializes the complete typed model into canonical admin.cfg content.
    [[nodiscard]] std::string serialize() const;
    [[nodiscard]] const std::vector<Administrator>& administrators() const noexcept;
    [[nodiscard]] const Administrator* find(std::string_view name) const noexcept;

    // Authenticates one enabled administrator. Returns pam_managed when this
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
