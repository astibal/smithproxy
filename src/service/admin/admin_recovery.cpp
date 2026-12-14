#include "admin_recovery.hpp"

#include "password_policy.hpp"

#include <utils/crypto.hpp>
#include <utils/input_filter.hpp>

#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace sx::admin {
namespace {

// Creates one valid verifier for a non-admin account during offline recovery.
// Only the verifier escapes this helper; the random plaintext is cleansed and
// is intentionally never shown to the operator or persisted anywhere.
std::string random_password_verifier() {
    auto password = sx::crypto::random_hex(32U);
    if(!password) {
        throw std::runtime_error("cannot generate an admin recovery credential");
    }
    sx::crypto::Cleanse cleanse_password{*password};

    auto verifier = sx::crypto::password_verifier(*password);
    if(!verifier) {
        throw std::runtime_error("cannot create an admin recovery verifier");
    }
    return std::move(*verifier);
}

// Converts the offline command's admin password prompt into persistent state.
// Empty input means the explicit unset state; non-empty input must pass the
// shared Core password policy before its verifier can enter admin.cfg.
std::optional<std::string> recovered_admin_verifier(
    const std::string_view password) {
    if(password.empty()) return std::nullopt;

    const bool valid_password = sx::validate::text_input(
        password, new_password_input);
    if(!valid_password) {
        throw std::invalid_argument("admin recovery password is invalid");
    }

    const PasswordPolicy policy;
    const bool compliant =
        policy.evaluate_candidate(password) == PasswordPolicyStatus::compliant;
    if(!compliant) {
        throw std::invalid_argument("admin recovery password is not compliant");
    }

    auto verifier = sx::crypto::password_verifier(password);
    if(!verifier) {
        throw std::invalid_argument("admin recovery password is invalid");
    }
    return verifier;
}

} // namespace

// The future --admin-recovery command uses this pure transform before its
// separate CFtar transaction publishes the replacement admin.cfg resource.
Admins recover_admins(
    const Admins& current,
    const std::string_view admin_password) {
    auto recovered = current;

    // Every non-admin verifier becomes an unretained random credential. Keys
    // are cleared and password authentication is restored, leaving no previous
    // login usable while keeping the recovered record internally valid.
    for(const auto& account : current.administrators()) {
        if(account.name == "admin") continue;
        recovered.upsert({
            account.name,
            account.enabled,
            random_password_verifier(),
            {},
            true,
        });
    }

    // Recovery always restores the required enabled admin account and clears
    // its keys as well. Upsert preserves its position when present and creates
    // it when absent.
    recovered.upsert({
        "admin",
        true,
        recovered_admin_verifier(admin_password),
        {},
        true,
    });
    return recovered;
}

} // namespace sx::admin
