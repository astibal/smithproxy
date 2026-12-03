#include "config_cli2_admin.hpp"

#include <service/admin/access_revocation.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cfgapi/cfg_serialization.hpp>
#include <utils/crypto.hpp>

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>

namespace {

struct Generation {
    std::string revision;
    std::string archive_hash;
};

std::optional<Generation> current_generation(std::string& error) {
    try {
        // Administrator mutations use the same optimistic-concurrency pair as
        // the HTTP API: logical revision plus the exact archive generation.
        const auto revision = CfgFactory::board()->revision_state();
        const auto digest = sx::crypto::sha256(CfgFactory::get()->archive_payload());
        if(!digest) {
            error = "configuration archive hash is unavailable";
            return std::nullopt;
        }
        return Generation{revision.current_id, "sha256:" + *digest};
    }
    catch(const std::exception& exception) {
        error = exception.what();
        return std::nullopt;
    }
}

bool parse_boolean(const std::vector<std::string>& values, bool& result) {
    if(values.size() != 1U) return false;
    if(values.front() == "true" || values.front() == "on" || values.front() == "yes") {
        result = true;
        return true;
    }
    if(values.front() == "false" || values.front() == "off" || values.front() == "no") {
        result = false;
        return true;
    }
    return false;
}

class AdminConfigDocument {
public:
    explicit AdminConfigDocument(const bool authenticated_administrator)
        : authenticated_administrator_(authenticated_administrator) {
        refresh();
    }

    ConfigCli2Document mount() {
        // This adapter presents a small safe tree to the generic CLI engine.
        // Its callbacks translate generic set/add/remove operations back into
        // typed administrator API calls below.
        ConfigCli2Access access;
        access.root = [this]() -> libconfig::Setting& { return document_->getRoot(); };
        access.mutex = &mutex_;
        access.enter = [this] { refresh(); };
        access.render = [this](std::string_view) {
            const auto guard = std::scoped_lock(mutex_);
            const auto serialized = cfgapi_detail::serialize_config(*document_);
            return serialized ? *serialized : std::string{};
        };
        access.collection_kind = [](const std::string_view path) {
            return path == "administrators"
                ? ConfigCollectionKind::named_objects
                : ConfigCollectionKind::none;
        };
        access.can_add = [](const std::string_view path) {
            return path == "administrators";
        };
        access.values = [](std::string_view, const std::string_view property) {
            if(property != "enabled") return std::vector<libcli2::CompletionItem>{};
            return std::vector<libcli2::CompletionItem>{{"true", {}}, {"false", {}}};
        };
        access.authorize_mutation = [this](
            std::string_view, std::string_view, ConfigMutation, int privilege) {
            return load_error_.empty() &&
                authenticated_administrator_ && privilege >= 15;
        };
        access.set = [this](
            const std::string_view path, const std::string_view property,
            const std::vector<std::string>& values, std::string& error) {
            return set(path, property, values, error);
        };
        access.secure_set = [this](
            const std::string_view path, const std::string_view property,
            const std::vector<std::string>& values,
            const ConfigCli2Access::SecretReader& read_secret,
            std::string& error) {
            if(property != "password") return set(path, property, values, error);
            return change_password(path, values, read_secret, error);
        };
        access.secure_add = [this](
            const std::string_view path, const std::vector<std::string>& arguments,
            const ConfigCli2Access::SecretReader& read_secret,
            std::string& error) {
            return add(path, arguments, read_secret, error);
        };
        access.remove = [this](
            const std::string_view path, const std::vector<std::string>& entries,
            std::string& error) {
            return remove(path, entries, error);
        };
        return {"admin", "Administrator configuration (admin.cfg)", std::move(access)};
    }

private:
    void refresh() {
        const auto guard = std::scoped_lock(mutex_);
        auto replacement = std::make_unique<libconfig::Config>();
        try {
            // Do not expose the persisted verifier. A synthetic password field
            // makes password rotation discoverable while carrying no secret.
            const auto admins = CfgFactory::administrator_config();
            auto& entries = replacement->getRoot().add(
                "administrators", libconfig::Setting::TypeList);
            for(const auto& administrator : admins.administrators()) {
                auto& entry = entries.add(libconfig::Setting::TypeGroup);
                entry.add("name", libconfig::Setting::TypeString) = administrator.name;
                entry.add("enabled", libconfig::Setting::TypeBoolean) = administrator.enabled;
                entry.add("password", libconfig::Setting::TypeString) = "<hidden>";
            }
            load_error_.clear();
        }
        catch(const std::exception& exception) {
            // Keep the rest of the CLI usable when admin.cfg is malformed.
            // authorize_mutation() observes load_error_ and fails closed.
            load_error_ = exception.what();
            replacement->getRoot().add(
                "unavailable", libconfig::Setting::TypeString) = load_error_;
        }
        document_ = std::move(replacement);
    }

    std::optional<std::string> administrator_name(
        const std::string_view path, std::string& error) const {
        try {
            const auto& entry = document_->lookup(std::string(path));
            std::string name;
            if(!entry.lookupValue("name", name) || name.empty()) {
                error = "administrator entry has no name";
                return std::nullopt;
            }
            return name;
        }
        catch(const libconfig::SettingException&) {
            error = "administrator entry does not exist";
            return std::nullopt;
        }
    }

    bool finish(const sx::admin::ChangeResult& result, std::string& error) {
        if(!result.ok()) {
            error = result.detail.empty()
                ? "administrator configuration was not written" : result.detail;
            return false;
        }
        // Rebuild the view from the published Core state instead of applying
        // an optimistic local edit to the synthetic document.
        refresh();
        return true;
    }

    bool set(const std::string_view path, const std::string_view property,
             const std::vector<std::string>& values, std::string& error) {
        if(property == "password") {
            error = "password must be entered interactively";
            return false;
        }
        if(property != "enabled") {
            error = "only administrator enabled state and password are editable";
            return false;
        }
        bool enabled = false;
        if(!parse_boolean(values, enabled)) {
            error = "enabled accepts true or false";
            return false;
        }
        const auto name = administrator_name(path, error);
        const auto generation = current_generation(error);
        if(!name || !generation) return false;
        const auto result = CfgFactory::set_administrator_enabled(
            generation->revision, generation->archive_hash, *name, enabled);
        const bool disabled = result.ok() && result.changed && !enabled;
        if(disabled) sx::admin::revoke_administrator_access(*name);
        return finish(result, error);
    }

    static bool read_new_password(
        const ConfigCli2Access::SecretReader& read_secret,
        std::string& password, std::string& error) {
        if(!read_secret) {
            error = "secure password input is unavailable";
            return false;
        }
        std::string confirmation;
        // The transport disables echo for both reads. Neither value passes
        // through libcli2's parsed invocation or completion machinery.
        if(!read_secret("New password: ", password) ||
           !read_secret("Confirm new password: ", confirmation)) {
            error = "password input was cancelled";
            return false;
        }
        if(password != confirmation) {
            error = "password confirmation does not match";
            return false;
        }
        return true;
    }

    bool change_password(
        const std::string_view path,
        const std::vector<std::string>& values,
        const ConfigCli2Access::SecretReader& read_secret,
        std::string& error) {
        if(!values.empty()) {
            error = "password is accepted only through the secure prompt";
            return false;
        }
        const auto name = administrator_name(path, error);
        std::string password;
        if(!name || !read_new_password(read_secret, password, error)) return false;
        const auto generation = current_generation(error);
        if(!generation) return false;
        const auto result = CfgFactory::change_administrator_password(
            generation->revision, generation->archive_hash, *name, password);
        const bool password_changed = result.ok() && result.changed;
        if(password_changed) sx::admin::revoke_administrator_access(*name);
        return finish(result, error);
    }

    bool add(
        const std::string_view path,
        const std::vector<std::string>& arguments,
        const ConfigCli2Access::SecretReader& read_secret,
        std::string& error) {
        if(path != "administrators" || arguments.size() != 1U) {
            error = "add requires exactly one administrator name";
            return false;
        }
        std::string password;
        if(!read_new_password(read_secret, password, error)) return false;
        const auto generation = current_generation(error);
        if(!generation) return false;
        return finish(CfgFactory::create_administrator(
            generation->revision, generation->archive_hash,
            arguments.front(), password), error);
    }

    bool remove(
        const std::string_view path,
        const std::vector<std::string>& entries,
        std::string& error) {
        if(path != "administrators" || entries.size() != 1U) {
            error = "remove requires exactly one administrator";
            return false;
        }
        std::string name = entries.front();
        if(!name.empty() && name.front() == '[') {
            const auto selected = administrator_name(
                "administrators." + name, error);
            if(!selected) return false;
            name = *selected;
        }
        const auto generation = current_generation(error);
        if(!generation) return false;
        const auto result = CfgFactory::remove_administrator(
            generation->revision, generation->archive_hash, name);
        const bool removed = result.ok() && result.changed;
        if(removed) sx::admin::revoke_administrator_access(name);
        return finish(result, error);
    }

    bool authenticated_administrator_ = false;
    std::recursive_mutex mutex_;
    std::unique_ptr<libconfig::Config> document_;
    std::string load_error_;
};

} // namespace

ConfigCli2Document make_admin_config_document(const bool authenticated_administrator) {
    auto document = std::make_shared<AdminConfigDocument>(authenticated_administrator);
    auto mount = document->mount();
    // Member callbacks capture a raw `this`; root owns the shared state for as
    // long as the access table exists and therefore anchors every callback.
    const auto root = std::move(mount.access.root);
    mount.access.root = [document, root]() -> libconfig::Setting& { return root(); };
    return mount;
}
