#include "config_cli2_document.hpp"

#include <service/cfgapi/cfg_serialization.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <utils/crypto.hpp>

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

bool parse_boolean(const std::string_view value, bool& result) {
    if(value == "true" || value == "on" || value == "yes") {
        result = true;
        return true;
    }
    if(value == "false" || value == "off" || value == "no") {
        result = false;
        return true;
    }
    return false;
}

class ConfigDocument {
public:
    ConfigDocument(
        std::string name,
        std::string description,
        std::string archive_path,
        std::string default_content,
        std::function<void(std::string_view)> validate,
        const bool authenticated_administrator)
        : name_(std::move(name)),
          description_(std::move(description)),
          archive_path_(std::move(archive_path)),
          default_content_(std::move(default_content)),
          validate_(std::move(validate)),
          authenticated_administrator_(authenticated_administrator) {
        refresh();
    }

    ConfigCli2Document mount() {
        ConfigCli2Access access;
        access.root = [this]() -> libconfig::Setting& { return document_root(); };
        access.mutex = &mutex_;
        access.enter = [this] { refresh(); };
        access.render = [this](std::string_view) {
            const auto guard = std::scoped_lock(mutex_);
            const auto serialized = cfgapi_detail::serialize_config(*document_);
            return serialized ? *serialized : std::string{};
        };
        access.values = [](std::string_view, const std::string_view property) {
            if(property != "credential_enabled")
                return std::vector<libcli2::CompletionItem>{};
            return std::vector<libcli2::CompletionItem>{{"true", {}}, {"false", {}}};
        };
        access.authorize_mutation = [this](
            std::string_view, std::string_view, ConfigMutation, const int privilege) {
            return load_error_.empty() &&
                authenticated_administrator_ && privilege >= 15;
        };
        access.set = [this](
            const std::string_view path, const std::string_view property,
            const std::vector<std::string>& values, std::string& error) {
            return set(path, property, values, error);
        };
        return {name_, description_, std::move(access)};
    }

private:
    libconfig::Setting& document_root() const {
        // A file such as gui.cfg already carries `gui` as its outer group.
        // Expose that group as the mount root instead of producing gui/gui.
        auto& root = document_->getRoot();
        if(!root.exists(name_)) return root;

        auto& named_root = root[name_];
        return named_root.isGroup() ? named_root : root;
    }

    void refresh() {
        const auto guard = std::scoped_lock(mutex_);
        auto replacement = std::make_unique<libconfig::Config>();
        try {
            const auto content = CfgFactory::get()->archive_config(archive_path_)
                .value_or(default_content_);
            replacement->readString(content);
            validate_(content);
            load_error_.clear();
        }
        catch(const std::exception& exception) {
            load_error_ = exception.what();
            replacement = std::make_unique<libconfig::Config>();
            replacement->getRoot().add(
                "unavailable", libconfig::Setting::TypeString) = load_error_;
        }
        document_ = std::move(replacement);
    }

    static bool assign(
        libconfig::Setting& setting,
        const std::string_view value,
        std::string& error) {
        try {
            switch(setting.getType()) {
                case libconfig::Setting::TypeString:
                    setting = std::string(value);
                    return true;
                case libconfig::Setting::TypeBoolean: {
                    bool parsed = false;
                    if(!parse_boolean(value, parsed)) {
                        error = "boolean value accepts true or false";
                        return false;
                    }
                    setting = parsed;
                    return true;
                }
                case libconfig::Setting::TypeInt:
                    setting = std::stoi(std::string(value));
                    return true;
                case libconfig::Setting::TypeInt64:
                    setting = static_cast<long long>(std::stoll(std::string(value)));
                    return true;
                case libconfig::Setting::TypeFloat:
                    setting = std::stod(std::string(value));
                    return true;
                default:
                    error = "only scalar configuration values are editable";
                    return false;
            }
        }
        catch(const std::exception&) {
            error = "value has an invalid type or range";
            return false;
        }
    }

    bool set(
        const std::string_view path,
        const std::string_view property,
        const std::vector<std::string>& values,
        std::string& error) {
        if(values.size() != 1U) {
            error = "set requires exactly one value";
            return false;
        }

        const auto guard = std::scoped_lock(mutex_);
        try {
            auto& parent = path.empty()
                ? document_root()
                : document_root().lookup(std::string(path));
            if(!parent.exists(std::string(property))) {
                error = "configuration property does not exist";
                return false;
            }

            auto& setting = parent[std::string(property)];
            const auto previous = cfgapi_detail::serialize_config(*document_);
            if(!previous || !assign(setting, values.front(), error)) return false;

            const auto replacement = cfgapi_detail::serialize_config(*document_);
            if(!replacement) {
                error = "configuration document could not be serialized";
                document_->readString(*previous);
                return false;
            }
            validate_(*replacement);

            const auto generation = current_generation(error);
            if(!generation) {
                document_->readString(*previous);
                return false;
            }
            const auto result = CfgFactory::write_archive_config(
                generation->revision, generation->archive_hash,
                archive_path_, *replacement);
            if(!result.ok()) {
                error = result.detail.empty()
                    ? "configuration document was not written"
                    : result.detail;
                document_->readString(*previous);
                return false;
            }
            return true;
        }
        catch(const std::exception& exception) {
            error = exception.what();
            refresh();
            return false;
        }
    }

    std::string name_;
    std::string description_;
    std::string archive_path_;
    std::string default_content_;
    std::function<void(std::string_view)> validate_;
    bool authenticated_administrator_ = false;
    std::recursive_mutex mutex_;
    std::unique_ptr<libconfig::Config> document_;
    std::string load_error_;
};

} // namespace

ConfigCli2Document make_config_document(
    std::string name,
    std::string description,
    std::string archive_path,
    std::string default_content,
    std::function<void(std::string_view)> validate,
    const bool authenticated_administrator) {
    auto document = std::make_shared<ConfigDocument>(
        std::move(name), std::move(description), std::move(archive_path),
        std::move(default_content), std::move(validate),
        authenticated_administrator);
    auto mount = document->mount();
    const auto root = std::move(mount.access.root);
    mount.access.root = [document, root]() -> libconfig::Setting& { return root(); };
    return mount;
}
