#pragma once

#include <optional>
#include <string_view>

namespace sx::admin {

enum class PasswordPolicyStatus {
    compliant,
    change_required,
};

// Owns administrator password acceptability independently of every login
// transport. Later strength, history and expiry rules extend this component.
class PasswordPolicy {
public:
    [[nodiscard]] PasswordPolicyStatus evaluate_candidate(
        std::optional<std::string_view> password) const noexcept;
};

} // namespace sx::admin
