#include "admin_config_store.hpp"
#include "password_policy.hpp"

#include <utils/input_filter.hpp>

#include <service/cfgapi/cfg_archive.hpp>
#include <service/event_log.hpp>
#include <utils/crypto.hpp>

#include <algorithm>
#include <set>
#include <stdexcept>
#include <utility>

namespace {

std::string detail_for(sx::admin::ChangeStatus status) {
    using Status = sx::admin::ChangeStatus;
    switch(status) {
        case Status::written:
            return {};
        case Status::invalid_name:
            return "administrator name is invalid";
        case Status::invalid_password:
            return "administrator password is invalid";
        case Status::invalid_public_key:
            return "administrator public key is invalid";
        case Status::public_key_required:
            return "administrator requires a public key before password "
                "authentication can be disabled";
        case Status::already_exists:
            return "administrator already exists";
        case Status::not_found:
            return "administrator does not exist";
        case Status::last_enabled_administrator:
            return "the final enabled administrator cannot be disabled or removed";
        case Status::persistence_error:
            return "administrator configuration was not written";
    }
    return "administrator configuration was not written";
}

} // namespace

namespace sx::admin {

ConfigStore::ConfigStore(Context context): context_(context) {}

// Read the active archive under the same mutex used by configuration writers.
Admins ConfigStore::read() const {
    const auto guard = std::scoped_lock(context_.config_mutex);
    if(!context_.archive.available())
        throw std::runtime_error("native configuration archive is unavailable");

    // The active generation is already loaded into memory. read_archive()
    // currently requires source metadata even though this reader uses only
    // the validated contents; keep the placeholder visibly non-filesystem.
    const auto archive = sx::cfg::CfgArchive::read_archive(
        sx::cfg::smithproxy_schema(),
        "<active file path>",
        context_.archive.current());
    if(!archive.archive().contains(config_path)) {
        return {};
    }

    return Admins::parse(archive.archive().at(config_path).data);
}

AuthenticationStatus ConfigStore::authenticate_password(
    std::string_view name, std::string_view password,
    PasswordTransport transport) const {
    return read().authenticate_password(name, password, transport);
}

bool ConfigStore::authorize_public_key(
    const std::string_view name,
    const std::string_view public_key) const {

    return read().authorize_public_key(name, public_key);
}

ChangeResult ConfigStore::create(
    std::string expected_revision,
    std::string expected_archive_hash,
    std::string name,
    std::string_view password) {
    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    const bool valid_password = sx::validate::text_input(
        password, new_password_input);
    if(!valid_password) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    const PasswordPolicy policy;
    const bool compliant_password =
        policy.evaluate_candidate(password) == PasswordPolicyStatus::compliant;
    std::optional<std::string> verifier;
    if(compliant_password) {
        verifier = sx::crypto::password_verifier(password);
    }
    if(!verifier) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::move(name), verifier = std::move(*verifier)](Admins& admins) mutable {
            return add_administrator(
                admins, std::move(name), std::move(verifier));
        });
}

ChangeResult ConfigStore::change_password(
    std::string expected_revision,
    std::string expected_archive_hash,
    std::string_view name,
    std::string_view password) {
    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    const bool valid_password = sx::validate::text_input(
        password, new_password_input);
    if(!valid_password) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    const PasswordPolicy policy;
    const bool compliant_password =
        policy.evaluate_candidate(password) == PasswordPolicyStatus::compliant;
    std::optional<std::string> verifier;
    if(compliant_password) {
        verifier = sx::crypto::password_verifier(password);
    }
    if(!verifier) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name), verifier = std::move(*verifier)](Admins& admins) mutable {
            return replace_password(
                admins, std::move(name), std::move(verifier));
        });
}

// Imports a pre-derived verifier through the same revision-guarded transform
// used by an interactive password change. Plaintext never enters this path.
ChangeResult ConfigStore::change_password_verifier(
    std::string expected_revision,
    std::string expected_archive_hash,
    const std::string_view name,
    std::string verifier) {

    const bool valid_administrator = valid_name(name);
    const bool valid_verifier = sx::crypto::password_verifier_supported(verifier);

    if(!valid_administrator) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    if(!valid_verifier) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name), verifier = std::move(verifier)](Admins& admins) mutable {
            return replace_password(admins, std::move(name), std::move(verifier));
        });
}

// Uses the same guarded archive transform as ordinary admin changes,
// but permits only the one-way unset-to-verifier transition. Competing first
// password attempts therefore serialize at the configuration write gate.
ChangeResult ConfigStore::initialize_password(
    std::string expected_revision,
    std::string expected_archive_hash,
    std::string_view name,
    std::string_view password) {
    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    const bool valid_password = sx::validate::text_input(
        password, new_password_input);
    if(!valid_password) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    const PasswordPolicy policy;
    const bool compliant_password =
        policy.evaluate_candidate(password) == PasswordPolicyStatus::compliant;
    std::optional<std::string> verifier;
    if(compliant_password) {
        verifier = sx::crypto::password_verifier(password);
    }
    if(!verifier) {
        return {
            ChangeStatus::invalid_password,
            {},
            detail_for(ChangeStatus::invalid_password),
        };
    }

    auto result = apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name), verifier = std::move(*verifier)](Admins& admins) mutable {
            return initialize_unset_password(
                admins, std::move(name), std::move(verifier));
        });
    if(result.status == ChangeStatus::already_exists) {
        result.detail = "admin password is already initialized";
    }
    return result;
}

ChangeResult ConfigStore::set_enabled(
    std::string expected_revision,
    std::string expected_archive_hash,
    std::string_view name,
    bool enabled) {
    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name), enabled](Admins& admins) {
            return update_enabled(admins, name, enabled);
        });
}

ChangeResult ConfigStore::set_authorized_keys(
    std::string expected_revision,
    std::string expected_archive_hash,
    const std::string_view name,
    std::vector<std::string> authorized_keys) {

    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }
    const bool valid_keys = authorized_keys.size() <= maximum_authorized_keys &&
        std::all_of(
            authorized_keys.begin(), authorized_keys.end(), valid_authorized_key);
    std::set<std::string> unique_keys;
    for(const auto& key : authorized_keys) {
        const auto identity = authorized_key_identity(key);
        if(identity) unique_keys.emplace(*identity);
    }
    if(!valid_keys || unique_keys.size() != authorized_keys.size()) {
        return {
            ChangeStatus::invalid_public_key,
            {},
            "administrator authorized keys are invalid",
        };
    }

    // Compare identities inside the guarded update. Labels and order have
    // no effect on access, and adding a key cannot invalidate an existing one.
    bool removed = false;
    auto result = apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [&](Admins& admins) {
            const auto* current = admins.find(name);
            if(!current) return ChangeStatus::not_found;
            for(const auto& key : current->authorized_keys) {
                const auto identity = authorized_key_identity(key);
                const bool retained = identity && unique_keys.count(std::string(*identity)) != 0;
                if(!retained) {
                    removed = true;
                    break;
                }
            }
            return replace_authorized_keys(admins, name, std::move(authorized_keys));
        });
    result.key_removed = result.ok() && result.changed && removed;
    return result;
}

ChangeResult ConfigStore::set_password_authentication(
    std::string expected_revision,
    std::string expected_archive_hash,
    const std::string_view name,
    const bool enabled) {

    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name), enabled](Admins& admins) {
            return update_password_authentication(admins, name, enabled);
        });
}

ChangeResult ConfigStore::remove(
    std::string expected_revision,
    std::string expected_archive_hash,
    std::string_view name) {
    if(!valid_name(name)) {
        return {
            ChangeStatus::invalid_name,
            {},
            detail_for(ChangeStatus::invalid_name),
        };
    }

    return apply_change(
        std::move(expected_revision), std::move(expected_archive_hash),
        [name = std::string(name)](Admins& admins) {
            return erase_administrator(admins, name);
        });
}

ChangeResult ConfigStore::apply_change(
    std::string expected_revision,
    std::string expected_archive_hash,
    Change change,
    const sx::cfg::ResourceActivation activation) {
    const auto previous_archive_hash = expected_archive_hash;
    ChangeStatus change_status = ChangeStatus::persistence_error;
    // CfgResourceWriter owns revision checks, the cross-writer gate and atomic
    // archive publication. This layer supplies only the typed transformation.
    sx::cfg::CfgResourceWriter writer({
        context_.board, context_.gate, context_.config_mutex, context_.archive,
    });
    auto persistence = writer.transform(
        std::move(expected_revision), std::move(expected_archive_hash),
        std::string(config_path),
        [&change, &change_status](const std::optional<std::string>& content) {
            return apply_to_content(
                content, change, change_status);
        },
        false,
        activation);

    if(!persistence.ok() && change_status == ChangeStatus::written) {
        change_status = ChangeStatus::persistence_error;
    }

    const bool persistence_failed = !persistence.ok() &&
                                    change_status == ChangeStatus::persistence_error;

    if (persistence_failed)
        sx::event_log::write(socle::log::level::ERR, "administrator configuration change failed",
                             "operation=persist result=" +
                                 std::to_string(static_cast<int>(persistence.status)));

    const auto detail = persistence.detail.empty()
        ? detail_for(change_status)
        : persistence.detail;
    const bool changed = persistence.ok() &&
        persistence.archive_hash != previous_archive_hash;
    return {change_status, std::move(persistence), detail, changed};
}

sx::cfg::ResourceTransformResult ConfigStore::apply_to_content(
    const std::optional<std::string>& content,
    const Change& change,
    ChangeStatus& status) {
    try {
        // No serialized content leaves this function until both the existing
        // resource and requested semantic change have passed validation.
        auto admins = parse(content);
        status = change(admins);

        if(status != ChangeStatus::written) {
            return {
                sx::cfg::ResourceTransformAction::reject,
                {},
                detail_for(status),
            };
        }

        return {
            sx::cfg::ResourceTransformAction::replace,
            admins.serialize(),
            {},
        };
    }
    catch(const std::exception& error) {
        status = ChangeStatus::persistence_error;
        return {
            sx::cfg::ResourceTransformAction::reject,
            {},
            error.what(),
        };
    }
}

ChangeStatus ConfigStore::add_administrator(
    Admins& admins, std::string name, std::string verifier) {
    if(admins.find(name)) {
        return ChangeStatus::already_exists;
    }

    admins.upsert({std::move(name), true, std::move(verifier)});
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::replace_password(
    Admins& admins, std::string name, std::string verifier) {
    const auto* current = admins.find(name);
    if(!current) {
        return ChangeStatus::not_found;
    }

    const bool enabled = current->enabled;
    auto authorized_keys = current->authorized_keys;
    admins.upsert({
        std::move(name), enabled, std::move(verifier),
        std::move(authorized_keys), current->password_authentication,
    });
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::initialize_unset_password(
    Admins& admins, std::string name, std::string verifier) {
    const auto* current = admins.find(name);
    const bool available = current != nullptr && current->enabled;
    if(!available) {
        return ChangeStatus::not_found;
    }
    if(current->password_verifier) {
        return ChangeStatus::already_exists;
    }

    auto authorized_keys = current->authorized_keys;
    admins.upsert({
        std::move(name), true, std::move(verifier),
        std::move(authorized_keys), current->password_authentication,
    });
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::update_enabled(
    Admins& admins, std::string_view name, bool enabled) {
    const auto* current = admins.find(name);
    if(!current) {
        return ChangeStatus::not_found;
    }

    const bool disabling = current->enabled && !enabled;
    const bool final_enabled_administrator = enabled_count(admins) == 1U;
    if(disabling && final_enabled_administrator) {
        return ChangeStatus::last_enabled_administrator;
    }

    const bool unchanged = current->enabled == enabled;
    if(unchanged) {
        return ChangeStatus::written;
    }

    admins.upsert({
        current->name, enabled, current->password_verifier,
        current->authorized_keys, current->password_authentication,
    });
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::replace_authorized_keys(
    Admins& admins,
    const std::string_view name,
    std::vector<std::string> authorized_keys) {

    const auto* current = admins.find(name);
    if(!current) return ChangeStatus::not_found;
    if(authorized_keys.empty() && !current->password_authentication) {
        return ChangeStatus::public_key_required;
    }

    admins.upsert({
        current->name, current->enabled, current->password_verifier,
        std::move(authorized_keys), current->password_authentication,
    });
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::update_password_authentication(
    Admins& admins,
    const std::string_view name,
    const bool enabled) {

    const auto* current = admins.find(name);
    if(!current) return ChangeStatus::not_found;
    if(!enabled && current->authorized_keys.empty()) {
        return ChangeStatus::public_key_required;
    }
    if(current->password_authentication == enabled) {
        return ChangeStatus::written;
    }

    admins.upsert({
        current->name, current->enabled, current->password_verifier,
        current->authorized_keys, enabled,
    });
    return ChangeStatus::written;
}

ChangeStatus ConfigStore::erase_administrator(
    Admins& admins, std::string_view name) {
    const auto* current = admins.find(name);
    if(!current) {
        return ChangeStatus::not_found;
    }

    const bool final_enabled_administrator =
        current->enabled && enabled_count(admins) == 1U;
    if(final_enabled_administrator) {
        return ChangeStatus::last_enabled_administrator;
    }

    admins.remove(name);
    return ChangeStatus::written;
}

Admins ConfigStore::parse(std::optional<std::string> content) {
    return content ? Admins::parse(*content) : Admins{};
}

std::size_t ConfigStore::enabled_count(const Admins& admins) noexcept {
    return static_cast<std::size_t>(std::count_if(
        admins.administrators().begin(), admins.administrators().end(),
        [](const Administrator& administrator) { return administrator.enabled; }));
}

} // namespace sx::admin
