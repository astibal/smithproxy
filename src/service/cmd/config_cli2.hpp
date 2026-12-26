#pragma once

#include <service/libcli/cli.hpp>

#include <libconfig.h++>

#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

enum class ConfigCollectionKind {
    none,
    named_objects,
    ordered_objects,
};

// Identifies the kind of write requested at a configuration path.  The
// authorization backend may use it together with inherited path policy.
enum class ConfigMutation {
    set,
    toggle,
    add,
    remove,
    move,
};

struct ConfigCli2Access {
    using ValueOperation = std::function<bool(std::string_view path, std::string_view property,
                                              const std::vector<std::string>& values, std::string& error)>;
    // Supplied by the interactive transport. Secrets never become command
    // arguments and therefore cannot leak into history or diagnostics.
    using SecretReader = std::function<bool(std::string_view prompt, std::string& value)>;
    // Secure mutations may publish their result before a required access
    // revocation closes the current administrator session.
    using SuccessReporter = std::function<void(std::string_view message)>;
    using SecureValueOperation = std::function<bool(
        std::string_view path, std::string_view property,
        const std::vector<std::string>& values,
        const SecretReader& read_secret,
        const SuccessReporter& report_success,
        std::string& error)>;
    using SecureCollectionOperation = std::function<bool(
        std::string_view path, const std::vector<std::string>& arguments,
        const SecretReader& read_secret,
        std::string& error)>;

    // The adapter owns the tree and its persistence semantics. ConfigCli2 only
    // navigates the returned libconfig shape and delegates every mutation.
    std::function<libconfig::Setting&()> root;
    // Returns the canonical shape for the object at path. Live values remain
    // authoritative; the prototype only supplies absent editable properties.
    std::function<libconfig::Setting const*(std::string_view path)> prototype;
    // Protects traversal while another Smithproxy thread may replace/reload
    // parts of the live libconfig tree. Optional for standalone users/tests.
    std::recursive_mutex* mutex = nullptr;
    std::function<std::vector<libcli2::CompletionItem>(std::string_view path, std::string_view property)> values;
    // Controls property discovery for `set`; mutation authorization remains a
    // separate final check and must not rely on this presentation callback.
    std::function<bool(std::string_view path, std::string_view property)> can_set_property;
    std::function<std::vector<libcli2::CompletionItem>(std::string_view path)> add_arguments;
    std::function<std::string(std::string_view parent_path, const libconfig::Setting& entry)> describe_entry;
    std::function<ConfigCollectionKind(std::string_view path)> collection_kind;
    std::function<bool(std::string_view path)> can_add;
    std::function<bool(std::string_view path)> can_move;
    // Authorizes the final mutation, not merely entry into configuration
    // mode. An absent callback uses the safe privilege-15 default.
    std::function<bool(std::string_view path, std::string_view member,
                       ConfigMutation mutation, int session_privilege)> authorize_mutation;
    ValueOperation set;
    SecureValueOperation secure_set;
    std::function<std::string(std::string_view path, std::string_view property,
                              const std::vector<std::string>& values)> set_confirmation;
    ValueOperation toggle;
    std::function<bool(std::string_view path, const std::vector<std::string>& arguments, std::string& error)> add;
    SecureCollectionOperation secure_add;
    std::function<bool(std::string_view path, const std::vector<std::string>& entries, std::string& error)> remove;
    std::function<bool(std::string_view path, std::string_view source, std::string_view operation,
                       std::string_view target, std::string& error)> move;
    std::function<void()> enter;
    std::function<void()> leave;
    // Optional document-specific rendering. Mounted documents may expose a
    // sanitized view rather than the bytes persisted in their backing file.
    std::function<std::string(std::string_view path)> render;
};

// Describes one independently persisted configuration document selected by a
// dedicated `configure <name>` command. The document keeps its own parser,
// mutation policy and persistence adapter.
struct ConfigCli2Document {
    std::string name;
    std::string description;
    ConfigCli2Access access;

    // A document backed by the running engine revision starts at its namesake section.
    // Its callbacks keep engine-relative paths for transactions and validation.
    bool engine_section = false;

};

// Presents independently selectable configuration documents through one CLI.
// Navigation is shared; each document keeps its own lifecycle, schema policy
// and persistence callbacks.
class ConfigCli2Session {
public:
    explicit ConfigCli2Session(
        ConfigCli2Access access,
        std::vector<ConfigCli2Document> documents = {});

    void register_commands(libcli2::Cli& cli);
    void set_secret_reader(ConfigCli2Access::SecretReader reader) {
        read_secret_ = std::move(reader);
    }
    void reset() noexcept;
    bool active() const noexcept { return active_; }
    std::string path() const;
    std::optional<std::string> rendered() const;
    bool can_mutate(int session_privilege, ConfigMutation mutation,
                    std::string_view member = {}) const;

private:
    // Selects one configuration document before entering configuration mode.
    // An empty document name selects the primary Smithproxy configuration.
    bool enter_configuration(std::string_view document = {});
    // Select the adapter for the active document. No explicit selection means
    // the primary smithproxy.cfg engine document.
    ConfigCli2Access& access() noexcept;
    const ConfigCli2Access& access() const noexcept;
    // Adapter callbacks receive a document-local path. path() adds the document
    // name only for the user-facing prompt and `where` output.
    std::string operation_path() const;
    void leave_level(libcli2::Context& context);
    libconfig::Setting* current() const;
    // Resolve selectors relative to an arbitrary adapter root.
    static libconfig::Setting* resolve_from(
        libconfig::Setting* setting,
        const std::vector<std::string>& components);
    libconfig::Setting* resolve(const std::vector<std::string>& components) const;
    bool enter_path(const std::vector<std::string>& components);
    std::vector<libcli2::CompletionItem> children_at(const std::vector<std::string>& components) const;
    std::vector<libcli2::CompletionItem> current_children() const;
    std::vector<libcli2::CompletionItem> children(const libconfig::Setting& setting,
                                                   bool navigation_aliases = false) const;
    std::vector<libcli2::CompletionItem> children(
        const libconfig::Setting& setting,
        const ConfigCli2Access& source,
        bool navigation_aliases) const;
    bool navigable(const libconfig::Setting& setting) const;
    static bool navigable(
        const libconfig::Setting& setting,
        const ConfigCli2Access& source);
    std::vector<libcli2::CompletionItem> properties() const;
    std::vector<libcli2::CompletionItem> toggle_properties() const;

    ConfigCli2Access primary_access_;
    std::vector<ConfigCli2Document> documents_;
    std::optional<std::size_t> selected_document_;
    bool active_ = false;
    std::vector<std::string> locations_;
    ConfigCli2Access::SecretReader read_secret_;
};
