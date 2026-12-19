#include "admin_config.hpp"

#include <service/cfgapi/cfg_serialization.hpp>
#include <utils/crypto.hpp>

#include <libconfig.h++>
#include <openssl/crypto.h>

#ifdef USE_LIBSSH
#include <libssh/libssh.h>
#endif

#include <algorithm>
#include <set>
#include <stdexcept>

namespace {

using libconfig::Setting;

// Extracts `<key type> <base64 blob>` from one stored OpenSSH public-key line
// by dropping its optional human-readable comment.
std::string_view key_identity(const std::string_view value) {
    const auto type_separator = value.find(' ');
    const auto comment_separator = value.find(' ', type_separator + 1U);
    if(comment_separator == std::string_view::npos) return value;
    return value.substr(0U, comment_separator);
}

// Unknown and disabled users perform the same PBKDF2 work as configured users
// so the login boundary does not reveal administrator names through timing.
const std::string& fallback_password_verifier() {
    static const std::string verifier =
        "$pbkdf2-sha256$" +
        std::to_string(sx::crypto::password_pbkdf2_iterations) +
        "$00000000000000000000000000000000$"
        "0000000000000000000000000000000000000000000000000000000000000000";
    return verifier;
}

void require_type(const Setting& setting, Setting::Type type, std::string_view description) {
    if(setting.getType() != type)
        throw std::invalid_argument(std::string(description) + " has an invalid type");
}

void require_members(const Setting& setting, const std::set<std::string>& allowed) {
    for(int index = 0; index < setting.getLength(); ++index) {
        const auto* name = setting[index].getName();
        if(!name || allowed.find(name) == allowed.end())
            throw std::invalid_argument("admin.cfg contains an unsupported setting");
    }
}

sx::admin::Administrator parse_administrator(const Setting& setting) {
    require_type(setting, Setting::TypeGroup, "administrator");
    require_members(setting, {
        "name", "enabled", "password_verifier", "authorized_keys",
        "password_authentication", "ssh_password_authentication", "ssh_authorized_keys",
    });

    // Read legacy archives, but never silently resolve conflicting policy names.
    const auto field = [&setting](const char* current, const char* legacy) {
        if(!setting.exists(current)) return legacy;
        if(setting.exists(legacy)) {
            throw std::invalid_argument("duplicate administrator SSH policy field");
        }
        return current;
    };
    const auto password_field = field("ssh_password_authentication", "password_authentication");
    const auto keys_field = field("ssh_authorized_keys", "authorized_keys");

    std::string name;
    bool enabled = true;
    bool password_authentication = true;
    const bool complete = setting.lookupValue("name", name) &&
        setting.lookupValue("enabled", enabled);
    if(!complete) throw std::invalid_argument("administrator entry is incomplete");
    if(!sx::admin::valid_name(name))
        throw std::invalid_argument("administrator name is invalid");
    if(setting.exists(password_field)) {
        const auto& password_setting = setting[password_field];
        require_type(
            password_setting, Setting::TypeBoolean,
            "administrator password authentication state");
        password_authentication = static_cast<bool>(password_setting);
    }

    std::optional<std::string> verifier;
    if(setting.exists("password_verifier")) {
        const auto& verifier_setting = setting["password_verifier"];
        require_type(
            verifier_setting, Setting::TypeString,
            "administrator password verifier");
        verifier = static_cast<const char*>(verifier_setting);
        if(!sx::crypto::password_verifier_supported(*verifier))
            throw std::invalid_argument("administrator password verifier is invalid");
    }

    std::vector<std::string> authorized_keys;
    if(setting.exists(keys_field)) {
        const auto& keys = setting[keys_field];
        require_type(keys, Setting::TypeArray, "administrator authorized keys");
        if(keys.getLength() > static_cast<int>(sx::admin::maximum_authorized_keys)) {
            throw std::invalid_argument("administrator has too many authorized keys");
        }
        std::set<std::string> unique_keys;
        for(int index = 0; index < keys.getLength(); ++index) {
            require_type(keys[index], Setting::TypeString, "administrator authorized key");
            std::string key = static_cast<const char*>(keys[index]);
            const auto identity = sx::admin::authorized_key_identity(key);
            if(!identity) {
                throw std::invalid_argument("administrator authorized key is invalid");
            }
            if(!unique_keys.emplace(*identity).second) {
                throw std::invalid_argument("administrator contains a duplicate authorized key");
            }
            authorized_keys.push_back(std::move(key));
        }
    }
    if(!password_authentication && authorized_keys.empty()) {
        throw std::invalid_argument(
            "administrator without password authentication requires a public key");
    }

    return {
        std::move(name), enabled, std::move(verifier),
        std::move(authorized_keys), password_authentication,
    };
}

} // namespace

namespace sx::admin {

bool valid_name(std::string_view value) {
    return !value.empty() && value.size() <= 64U &&
        std::all_of(value.begin(), value.end(), [](const unsigned char byte) {
            const bool ascii_digit = byte >= '0' && byte <= '9';
            const bool ascii_lowercase = byte >= 'a' && byte <= 'z';
            const bool ascii_uppercase = byte >= 'A' && byte <= 'Z';
            const bool separator = byte == '-' || byte == '_' ||
                                   byte == '.' || byte == '@';
            return ascii_digit || ascii_lowercase || ascii_uppercase || separator;
        });
}

bool valid_authorized_key(const std::string_view value) {

    if(value.empty() || value.size() > maximum_authorized_key_bytes) return false;
    const auto type_separator = value.find(' ');
    if(type_separator == std::string_view::npos || type_separator == 0U) return false;

    const auto comment_separator = value.find(' ', type_separator + 1U);
    auto blob_end = value.size();
    if(comment_separator != std::string_view::npos) {
        blob_end = comment_separator;
    }
    const bool has_blob = blob_end > type_separator + 1U;
    const bool valid_comment = comment_separator == std::string_view::npos ||
        (comment_separator + 1U < value.size() &&
         std::all_of(
             value.begin() + static_cast<std::ptrdiff_t>(comment_separator + 1U),
             value.end(),
             [](const unsigned char byte) { return byte >= 0x20U && byte <= 0x7eU; }));
    if(!has_blob || !valid_comment) return false;

    const auto type = value.substr(0U, type_separator);
    const auto blob = value.substr(type_separator + 1U, blob_end - type_separator - 1U);
    const bool supported_type =
        type == "ssh-ed25519" || type == "ssh-rsa" ||
        type == "ecdsa-sha2-nistp256" ||
        type == "ecdsa-sha2-nistp384" ||
        type == "ecdsa-sha2-nistp521" ||
        type == "sk-ssh-ed25519@openssh.com" ||
        type == "sk-ecdsa-sha2-nistp256@openssh.com";
    const bool valid_blob_alphabet = !blob.empty() && blob.size() % 4U == 0U &&
        std::all_of(blob.begin(), blob.end(), [](const unsigned char byte) {
            const bool alphabet = (byte >= 'A' && byte <= 'Z') ||
                (byte >= 'a' && byte <= 'z') ||
                (byte >= '0' && byte <= '9');
            return alphabet || byte == '+' || byte == '/' || byte == '=';
        });
    if(!supported_type || !valid_blob_alphabet) return false;

    const auto padding = static_cast<std::size_t>(
        (blob.size() >= 1U && blob.back() == '=') +
        (blob.size() >= 2U && blob[blob.size() - 2U] == '='));
    const auto first_padding = blob.find('=');
    const bool padding_is_trailing = first_padding == std::string_view::npos ||
        first_padding == blob.size() - padding;
    if(!padding_is_trailing) return false;

#ifdef USE_LIBSSH
    // Use the same parser as the SSH frontend. Besides decoding base64, it
    // validates the complete algorithm-specific wire representation so a
    // truncated or otherwise unusable key cannot enter admin.cfg.
    const std::string type_text(type);
    const std::string blob_text(blob);
    const auto key_type = ssh_key_type_from_name(type_text.c_str());
    if(key_type == SSH_KEYTYPE_UNKNOWN) return false;

    ssh_key parsed_key = nullptr;
    const int imported = ssh_pki_import_pubkey_base64(
        blob_text.c_str(), key_type, &parsed_key);
    const bool valid_key = imported == SSH_OK && parsed_key != nullptr &&
        ssh_key_is_public(parsed_key) == 1 && ssh_key_type(parsed_key) == key_type;
    ssh_key_free(parsed_key);
    return valid_key;
#else
    // Public-key administration is unavailable without the SSH frontend.
    return false;
#endif
}

std::optional<std::string_view> authorized_key_identity(
    const std::string_view value) {

    if(!valid_authorized_key(value)) return std::nullopt;
    return key_identity(value);
}

bool Administrator::operator==(const Administrator& other) const noexcept {
    return name == other.name && enabled == other.enabled &&
           password_verifier == other.password_verifier &&
           authorized_keys == other.authorized_keys &&
           password_authentication == other.password_authentication;
}

Admins Admins::initial() {
    Admins result;
    result.upsert({"admin", true, std::nullopt});
    return result;
}

// Parse the complete resource before exposing any administrator. This keeps a
// malformed entry from activating an otherwise partially valid configuration.
Admins Admins::parse(std::string_view content) {
    libconfig::Config parsed;
    try {
        parsed.readString(std::string(content));
    }
    catch(const libconfig::ParseException& error) {
        throw std::invalid_argument(
            "admin.cfg parse error at line " + std::to_string(error.getLine()));
    }

    const auto& root = parsed.getRoot();
    require_members(root, {"admin"});
    if(!root.exists("admin")) throw std::invalid_argument("admin.cfg has no admin section");

    const auto& admin = root["admin"];
    require_type(admin, Setting::TypeGroup, "admin section");
    require_members(admin, {"schema_version", "administrators"});

    int schema_version = 0;
    if(!admin.lookupValue("schema_version", schema_version) ||
       schema_version != config_schema_version)
        throw std::invalid_argument("admin.cfg schema version is unsupported");
    if(!admin.exists("administrators"))
        throw std::invalid_argument("admin.cfg has no administrator list");

    Admins result;
    const auto& entries = admin["administrators"];
    require_type(entries, Setting::TypeList, "administrator list");

    std::set<std::string> names;
    for(int index = 0; index < entries.getLength(); ++index) {
        auto administrator = parse_administrator(entries[index]);
        if(!names.emplace(administrator.name).second)
            throw std::invalid_argument("admin.cfg contains duplicate administrators");
        result.administrators_.push_back(std::move(administrator));
    }
    return result;
}

// Emit one deterministic schema-versioned document for archive persistence.
std::string Admins::serialize() const {
    libconfig::Config output;
    auto& admin = output.getRoot().add("admin", Setting::TypeGroup);
    admin.add("schema_version", Setting::TypeInt) = config_schema_version;
    auto& entries = admin.add("administrators", Setting::TypeList);
    for(const auto& administrator : administrators_) {
        auto& entry = entries.add(Setting::TypeGroup);
        entry.add("name", Setting::TypeString) = administrator.name;
        entry.add("enabled", Setting::TypeBoolean) = administrator.enabled;
        entry.add("ssh_password_authentication", Setting::TypeBoolean) =
            administrator.password_authentication;
        if(administrator.password_verifier) {
            entry.add("password_verifier", Setting::TypeString) =
                *administrator.password_verifier;
        }
        if(!administrator.authorized_keys.empty()) {
            auto& keys = entry.add("ssh_authorized_keys", Setting::TypeArray);
            for(const auto& key : administrator.authorized_keys) {
                keys.add(Setting::TypeString) = key;
            }
        }
    }

    auto serialized = cfgapi_detail::serialize_config(output);
    if(!serialized) throw std::runtime_error("cannot serialize admin.cfg");
    return std::move(*serialized);
}

const std::vector<Administrator>& Admins::administrators() const noexcept {
    return administrators_;
}

const Administrator* Admins::find(std::string_view name) const noexcept {
    const auto found = std::find_if(
        administrators_.begin(), administrators_.end(),
        [name](const Administrator& administrator) { return administrator.name == name; });
    return found == administrators_.end() ? nullptr : &*found;
}

AuthenticationStatus Admins::authenticate_password(
    std::string_view name, std::string_view password,
    PasswordTransport transport) const {
    // Always perform one verifier operation, including unknown and disabled
    // names, so account discovery does not gain a cheap timing distinction.
    const Administrator* administrator = nullptr;
    if(valid_name(name)) {
        administrator = find(name);
    }
    const bool configured = administrator != nullptr;
    const bool enabled = configured && administrator->enabled;
    const bool ssh_login = transport == PasswordTransport::ssh;
    const bool password_allowed = enabled && (!ssh_login || administrator->password_authentication);
    const bool verifier_present = enabled &&
        administrator->password_verifier.has_value();
    std::string_view verifier = fallback_password_verifier();
    if(verifier_present) {
        verifier = *administrator->password_verifier;
    }
    const bool matches = sx::crypto::password_matches(password, verifier);
    if(!configured) return AuthenticationStatus::pam_candidate;
    if(!enabled) return AuthenticationStatus::denied;
    if(!password_allowed) return AuthenticationStatus::denied;
    if(!verifier_present) return AuthenticationStatus::password_change_required;
    if(matches) return AuthenticationStatus::authenticated;
    return AuthenticationStatus::denied;
}

bool Admins::authorize_public_key(
    const std::string_view name,
    const std::string_view public_key) const {

    if(!valid_name(name) || !valid_authorized_key(public_key)) return false;
    const auto* administrator = find(name);
    const bool enabled = administrator != nullptr && administrator->enabled;
    static constexpr std::string_view fallback_key = "no configured public key";
    const auto candidate_digest = sx::crypto::sha256(public_key);
    if(!candidate_digest) return false;

    // Perform the maximum configured comparison count for unknown, disabled,
    // and enabled identities alike. A rejected signed request should not gain
    // a cheap administrator-name or authorized-key-count timing oracle.
    bool matches = false;
    for(std::size_t index = 0U; index < maximum_authorized_keys; ++index) {
        std::string_view configured = fallback_key;
        if(enabled && index < administrator->authorized_keys.size()) {
            configured = key_identity(administrator->authorized_keys[index]);
        }
        const auto configured_digest = sx::crypto::sha256(configured);
        if(configured_digest && configured_digest->size() == candidate_digest->size()) {
            const bool equal = CRYPTO_memcmp(
                configured_digest->data(), candidate_digest->data(),
                candidate_digest->size()) == 0;
            matches = matches || equal;
        }
    }
    return enabled && matches;
}

void Admins::upsert(Administrator administrator) {
    if(!valid_name(administrator.name))
        throw std::invalid_argument("administrator name is invalid");
    const bool invalid_verifier = administrator.password_verifier &&
        !sx::crypto::password_verifier_supported(*administrator.password_verifier);
    if(invalid_verifier)
        throw std::invalid_argument("administrator password verifier is invalid");
    if(administrator.authorized_keys.size() > maximum_authorized_keys ||
       !std::all_of(
           administrator.authorized_keys.begin(),
           administrator.authorized_keys.end(), valid_authorized_key)) {
        throw std::invalid_argument("administrator authorized keys are invalid");
    }
    std::set<std::string> unique_keys;
    for(const auto& key : administrator.authorized_keys) {
        const auto identity = authorized_key_identity(key);
        if(identity) unique_keys.emplace(*identity);
    }
    if(unique_keys.size() != administrator.authorized_keys.size()) {
        throw std::invalid_argument("administrator contains a duplicate authorized key");
    }
    if(!administrator.password_authentication &&
       administrator.authorized_keys.empty()) {
        throw std::invalid_argument(
            "administrator without password authentication requires a public key");
    }

    const auto found = std::find_if(
        administrators_.begin(), administrators_.end(),
        [&administrator](const Administrator& current) {
            return current.name == administrator.name;
        });
    if(found == administrators_.end()) administrators_.push_back(std::move(administrator));
    else *found = std::move(administrator);
}

bool Admins::remove(std::string_view name) {
    const auto found = std::find_if(
        administrators_.begin(), administrators_.end(),
        [name](const Administrator& administrator) { return administrator.name == name; });
    if(found == administrators_.end()) return false;
    administrators_.erase(found);
    return true;
}

} // namespace sx::admin
