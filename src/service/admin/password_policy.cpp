#include "password_policy.hpp"

namespace sx::admin {

// Classifies one proposed plaintext credential without hashing or persistence.
// Missing and empty values share the initial non-compliant policy state.
PasswordPolicyStatus PasswordPolicy::evaluate_candidate(
    const std::optional<std::string_view> password) const noexcept {
    const bool missing = !password.has_value();
    const bool empty = password && password->empty();
    if(missing || empty) {
        return PasswordPolicyStatus::change_required;
    }
    return PasswordPolicyStatus::compliant;
}

} // namespace sx::admin
