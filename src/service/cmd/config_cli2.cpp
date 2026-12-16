#include "config_cli2.hpp"

#include <algorithm>
#include <cstdlib>
#include <set>

namespace {

ConfigCli2Session& session(libcli2::Context& context) {
    return *static_cast<ConfigCli2Session*>(context.user_data);
}

const ConfigCli2Session& session(const libcli2::Context& context) {
    return *static_cast<const ConfigCli2Session*>(context.user_data);
}

bool writable(const libcli2::Context& context, ConfigMutation mutation) {
    return session(context).can_mutate(context.privilege, mutation);
}

bool require_write_access(libcli2::Context& context, ConfigMutation mutation,
                          std::string_view member = {}) {
    if (session(context).can_mutate(context.privilege, mutation, member)) return true;
    context.print(libcli2::Style::error, "privileged mode is required to change configuration");
    return false;
}

bool parse_index(std::string_view text, int& result) {
    if (text.size() < 3 || text.front() != '[' || text.back() != ']') return false;
    const std::string number(text.substr(1, text.size() - 2));
    char* end = nullptr;
    const long value = std::strtol(number.c_str(), &end, 10);
    if (!end || *end != '\0' || value < 0) return false;
    result = static_cast<int>(value);
    return true;
}

bool parse_plain_index(std::string_view text, int& result) {
    if (text.empty()) return false;
    const std::string number(text);
    char* end = nullptr;
    const long value = std::strtol(number.c_str(), &end, 10);
    if (!end || *end != '\0' || value < 0) return false;
    result = static_cast<int>(value);
    return true;
}

std::string entry_name(const libconfig::Setting& setting) {
    if (!setting.isGroup() || !setting.exists("name")) return {};
    try {
        const char* name = setting["name"];
        return name ? name : "";
    } catch (const libconfig::SettingTypeException&) {
        return {};
    }
}

std::string document_path(
    const libconfig::Setting& setting,
    const ConfigCli2Access& access) {
    // Mounted adapters may expose a named group instead of the physical
    // libconfig root. Keep navigation and mutation callbacks mount-local.
    const auto path = setting.getPath();
    if(!access.root) return path;

    const auto root_path = access.root().getPath();
    if(root_path.empty()) return path;
    if(path == root_path) return {};

    const auto descendant_prefix = root_path + ".";
    const bool is_descendant =
        path.compare(0, descendant_prefix.size(), descendant_prefix) == 0;
    return is_descendant ? path.substr(descendant_prefix.size()) : path;
}

}  // namespace

ConfigCli2Session::ConfigCli2Session(
    ConfigCli2Access access,
    std::vector<ConfigCli2Document> documents)
    : primary_access_(std::move(access)),
      documents_(std::move(documents)) {}

void ConfigCli2Session::reset() noexcept {
    try {
        const bool mounted_document = mounted_document_.has_value();
        // Entering a mount nests its lifecycle inside the primary document.
        // A transport disconnect must unwind both adapters, unlike `end`,
        // which deliberately leaves one level at a time.
        if(active_ && mounted_document && access().leave) access().leave();
        if(active_ && primary_access_.leave) primary_access_.leave();
    }
    catch(...) {
        // A disconnected CLI session must not propagate adapter cleanup errors.
    }
    active_ = false;
    mounted_document_.reset();
    locations_.clear();
}

ConfigCli2Access& ConfigCli2Session::access() noexcept {
    return mounted_document_
        ? documents_[*mounted_document_].access : primary_access_;
}

const ConfigCli2Access& ConfigCli2Session::access() const noexcept {
    return mounted_document_
        ? documents_[*mounted_document_].access : primary_access_;
}

bool ConfigCli2Session::at_configuration_root() const noexcept {
    return !mounted_document_ && locations_.size() == 1U &&
        locations_.front().empty();
}

bool ConfigCli2Session::enter_document(const std::string_view name) {
    const auto found = std::find_if(
        documents_.begin(), documents_.end(),
        [name](const ConfigCli2Document& document) { return document.name == name; });
    if(found == documents_.end()) return false;
    mounted_document_ = static_cast<std::size_t>(found - documents_.begin());
    locations_.assign(1U, {});
    try {
        // Refresh adapters only when entered. Long-lived CLI sessions thus see
        // changes made through HTTP or another administrator session.
        if(access().enter) access().enter();
    }
    catch(...) {
        mounted_document_.reset();
        locations_.assign(1U, {});
        return false;
    }
    return true;
}

std::string ConfigCli2Session::operation_path() const {
    const auto* setting = current();
    return setting ? document_path(*setting, access()) : std::string{};
}

bool ConfigCli2Session::can_mutate(int session_privilege, ConfigMutation mutation,
                                   std::string_view member) const {
    if (!active_) return false;
    if (access().authorize_mutation)
        return access().authorize_mutation(operation_path(), member, mutation, session_privilege);
    return session_privilege >= 15;
}

std::string ConfigCli2Session::path() const {
    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    auto local = operation_path();
    if(!mounted_document_) return local;
    const auto& mount = documents_[*mounted_document_].name;
    return local.empty() ? mount : mount + "/" + local;
}

std::optional<std::string> ConfigCli2Session::rendered() const {
    if(!access().render) return std::nullopt;
    return access().render(operation_path());
}

bool ConfigCli2Session::enter_path(const std::vector<std::string>& components) {
    if(at_configuration_root() && !components.empty()) {
        // A mount name behaves like the first path component, but is not part
        // of the libconfig tree supplied to the mounted adapter.
        const bool mounted_document = enter_document(components.front());
        if(mounted_document) {
            if(components.size() == 1U) return true;
            std::unique_lock<std::recursive_mutex> document_lock;
            if(access().mutex)
                document_lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
            const std::vector<std::string> remainder(
                components.begin() + 1, components.end());
            auto* target = resolve(remainder);
            if(target && navigable(*target)) {
                locations_.push_back(document_path(*target, access()));
                return true;
            }
            if(access().leave) access().leave();
            mounted_document_.reset();
            locations_.assign(1U, {});
            return false;
        }
    }
    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    auto* target = resolve(components);
    if (!target || !navigable(*target)) return false;
    locations_.push_back(document_path(*target, access()));
    return true;
}

std::vector<libcli2::CompletionItem>
ConfigCli2Session::children_at(const std::vector<std::string>& components) const {
    if(at_configuration_root() && !components.empty()) {
        // Completion must inspect `edit admin administrators` without changing
        // the live session location, so resolve against the candidate adapter.
        const auto mounted = std::find_if(
            documents_.begin(), documents_.end(),
            [&components](const ConfigCli2Document& document) {
                return document.name == components.front();
            });
        if(mounted != documents_.end() && mounted->access.root) {
            std::unique_lock<std::recursive_mutex> document_lock;
            if(mounted->access.mutex) {
                document_lock = std::unique_lock<std::recursive_mutex>(
                    *mounted->access.mutex);
            }
            const std::vector<std::string> remainder(
                components.begin() + 1, components.end());
            auto* node = resolve_from(&mounted->access.root(), remainder);
            return node
                ? children(*node, mounted->access, true)
                : std::vector<libcli2::CompletionItem>{};
        }
    }

    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    const auto* node = resolve(components);
    auto result = node ? children(*node, true) : std::vector<libcli2::CompletionItem>{};
    if(at_configuration_root() && components.empty()) {
        for(const auto& document : documents_)
            result.push_back({document.name, document.description});
    }
    return result;
}

std::vector<libcli2::CompletionItem> ConfigCli2Session::current_children() const {
    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    const auto* node = current();
    return node ? children(*node) : std::vector<libcli2::CompletionItem>{};
}

libconfig::Setting* ConfigCli2Session::current() const {
    if (!access().root) return nullptr;
    auto* setting = &access().root();
    if (locations_.empty() || locations_.back().empty()) return setting;
    try {
        return &setting->lookup(locations_.back());
    } catch (const libconfig::SettingNotFoundException&) {
        return nullptr;
    }
}

libconfig::Setting* ConfigCli2Session::resolve(const std::vector<std::string>& components) const {
    return resolve_from(current(), components);
}

libconfig::Setting* ConfigCli2Session::resolve_from(
    libconfig::Setting* setting,
    const std::vector<std::string>& components) {
    if (!setting) return nullptr;
    try {
        for (const auto& component : components) {
            int index = -1;
            if (parse_index(component, index)) {
                if (!setting->isAggregate() || index >= setting->getLength()) return nullptr;
                setting = &(*setting)[index];
            } else {
                if (!setting->isAggregate()) return nullptr;
                if (setting->isList()) {
                    if (parse_plain_index(component, index)) {
                        if (index >= setting->getLength()) return nullptr;
                        setting = &(*setting)[index];
                        continue;
                    }
                    libconfig::Setting* match = nullptr;
                    for (int i = 0; i < setting->getLength(); ++i) {
                        auto& candidate = (*setting)[i];
                        if (entry_name(candidate) != component) continue;
                        if (match) return nullptr;
                        match = &candidate;
                    }
                    if (!match) return nullptr;
                    setting = match;
                } else {
                    if (!setting->exists(component.c_str())) return nullptr;
                    setting = &(*setting)[component.c_str()];
                }
            }
        }
    } catch (const libconfig::SettingException&) {
        return nullptr;
    }
    return setting;
}

std::vector<libcli2::CompletionItem> ConfigCli2Session::children(const libconfig::Setting& setting,
                                                                 bool navigation_aliases) const {
    return children(setting, access(), navigation_aliases);
}

std::vector<libcli2::CompletionItem> ConfigCli2Session::children(
    const libconfig::Setting& setting,
    const ConfigCli2Access& source,
    bool navigation_aliases) const {
    std::vector<libcli2::CompletionItem> result;
    if (!setting.isAggregate()) return result;
    for (int i = 0; i < setting.getLength(); ++i) {
        const auto& child = setting[i];
        if (!navigable(child)) continue;
        std::string description = child.getPath();
        const char* child_name = child.getName();
        std::string selector = child_name ? child_name : "[" + std::to_string(i) + "]";
        if (navigation_aliases && setting.isList()) {
            const auto semantic_name = entry_name(child);
            selector = semantic_name.empty() ? std::to_string(i) : semantic_name;
        }
        if (!child_name && child.isGroup() && child.exists("name")) {
            try {
                const char* display_name = child["name"];
                if (display_name && *display_name) description = display_name;
            } catch (const libconfig::SettingTypeException&) {
            }
        }
        if (source.describe_entry) {
            auto custom_description = source.describe_entry(
                document_path(setting, source), child);
            if (!custom_description.empty()) description = std::move(custom_description);
        }
        result.push_back({std::move(selector), std::move(description)});
    }
    return result;
}

bool ConfigCli2Session::navigable(const libconfig::Setting& setting) const {
    return navigable(setting, access());
}

bool ConfigCli2Session::navigable(
    const libconfig::Setting& setting,
    const ConfigCli2Access& source) {
    if (setting.isGroup()) return true;
    if (!setting.isList()) return false;  // Arrays are scalar value collections.
    if (setting.getLength() > 0) return setting[0].isAggregate();
    return source.collection_kind &&
           source.collection_kind(document_path(setting, source)) !=
               ConfigCollectionKind::none;
}

std::vector<libcli2::CompletionItem> ConfigCli2Session::properties() const {

    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    std::vector<libcli2::CompletionItem> result;
    const auto* setting = current();

    if (!setting || !setting->isAggregate()) return result;

    std::set<std::string, std::less<>> names;

    auto append_properties = [&](libconfig::Setting const& source) {

        for (int i = 0; i < source.getLength(); ++i) {
            const auto& child = source[i];

            if (child.isGroup() || child.isList()) continue;

            const std::string name = child.getName()
                ? child.getName() : "[" + std::to_string(i) + "]";

            const bool property_visible = !access().can_set_property ||
                access().can_set_property(operation_path(), name);
            if(property_visible && names.insert(name).second)
                result.push_back({name, {}});
        }
    };

    append_properties(*setting);

    if(access().prototype) {
        const auto* prototype = access().prototype(operation_path());

        if(prototype) append_properties(*prototype);
    }

    return result;
}

std::vector<libcli2::CompletionItem> ConfigCli2Session::toggle_properties() const {

    std::unique_lock<std::recursive_mutex> lock;
    if (access().mutex) lock = std::unique_lock<std::recursive_mutex>(*access().mutex);
    std::vector<libcli2::CompletionItem> result;
    const auto* setting = current();

    if (!setting || !setting->isAggregate()) return result;

    std::set<std::string, std::less<>> names;

    auto append_properties = [&](libconfig::Setting const& source) {

        for (int i = 0; i < source.getLength(); ++i) {
            const auto& child = source[i];

            if(child.isArray() && child.getName() &&
               names.insert(child.getName()).second) {
                result.push_back({child.getName(), {}});
            }
        }
    };

    append_properties(*setting);

    if(access().prototype) {
        const auto* prototype = access().prototype(operation_path());

        if(prototype) append_properties(*prototype);
    }

    return result;
}

void ConfigCli2Session::register_commands(libcli2::Cli& cli) {
    cli.command("configure")
        .help("Enter configuration mode")
        .available_if([](const libcli2::Context& context) {
            return !session(context).active();
        });

    cli.command("configure terminal")
        .help("Enter configuration mode")
        .available_if([](const libcli2::Context& context) { return !session(context).active(); })
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            auto& state = session(context);
            state.active_ = true;
            state.mounted_document_.reset();
            context.mode = "config";
            state.locations_.clear();
            state.locations_.push_back({});
            if (state.access().enter) state.access().enter();
            return 0;
        });

    cli.command("edit")
        .help("Enter a configuration section")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            return state.active() && !state.children_at({}).empty();
        })
        .argument({"path", "Section name or list index", true, true, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       return state.children_at(request.arguments);
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            auto& state = session(context);
            if (!state.enter_path(call.arguments)) {
                context.print(libcli2::Style::error, "unknown configuration section");
                return -1;
            }
            return 0;
        });

    cli.command("set")
        .help("Set a property in the current section")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            const bool operation_supported =
                state.access().set || state.access().secure_set;
            return operation_supported &&
                writable(context, ConfigMutation::set) &&
                !state.properties().empty();
        })
        .argument({"property", "Property name", true, false, {}, {},
                   [](const libcli2::CompletionRequest& request) { return session(request.context).properties(); }})
        .argument({"value", "New value", false, true, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       if (!state.access().values || request.arguments.empty())
                           return std::vector<libcli2::CompletionItem>{};
                       return state.access().values(state.operation_path(), request.arguments.front());
                   }})
        .confirm([](const libcli2::Context& context, const libcli2::Invocation& call) {
            const auto& state = session(context);
            if (!state.access().set_confirmation || call.arguments.size() < 2) return std::string{};
            return state.access().set_confirmation(
                state.operation_path(), call.arguments.front(),
                std::vector<std::string>(call.arguments.begin() + 1, call.arguments.end()));
        }, {"y", "Y"})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            if (call.arguments.empty() ||
                !require_write_access(context, ConfigMutation::set, call.arguments.front())) return -1;
            auto& state = session(context);
            const bool secure = static_cast<bool>(state.access().secure_set);
            if((!state.access().set && !secure) || (!secure && call.arguments.size() < 2))
                return -1;
            std::vector<std::string> values(call.arguments.begin() + 1, call.arguments.end());
            std::string error;
            const auto report_success = [&context](const std::string_view message) {
                context.print(libcli2::Style::success, message);
            };
            const bool written = secure
                ? state.access().secure_set(
                      state.operation_path(), call.arguments.front(), values,
                      state.read_secret_, report_success, error)
                : state.access().set(
                      state.operation_path(), call.arguments.front(), values, error);
            if (!written) {
                context.print(libcli2::Style::error, error.empty() ? "cannot set value" : error);
                return -1;
            }
            return 0;
        });

    cli.command("toggle")
        .help("Toggle values in a list property")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            return state.access().toggle &&
                writable(context, ConfigMutation::toggle) &&
                !state.toggle_properties().empty();
        })
        .argument({"property", "List property name", true, false, {}, {},
                   [](const libcli2::CompletionRequest& request) { return session(request.context).toggle_properties(); }})
        .argument({"value", "Value to add or remove", true, true, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       if (!state.access().values || request.arguments.empty())
                           return std::vector<libcli2::CompletionItem>{};
                       return state.access().values(state.operation_path(), request.arguments.front());
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            if (call.arguments.empty() ||
                !require_write_access(context, ConfigMutation::toggle, call.arguments.front())) return -1;
            auto& state = session(context);
            if (!state.access().toggle || call.arguments.size() < 2) return -1;
            std::vector<std::string> values(call.arguments.begin() + 1, call.arguments.end());
            std::string error;
            if (!state.access().toggle(state.operation_path(), call.arguments.front(), values, error)) {
                context.print(libcli2::Style::error, error.empty() ? "cannot toggle value" : error);
                return -1;
            }
            return 0;
        });

    cli.command("add")
        .help("Create a new entry from the section template")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            const bool supported = state.access().add || state.access().secure_add;
            return writable(context, ConfigMutation::add) && supported && state.access().can_add &&
                   state.access().can_add(state.operation_path());
        })
        .argument({"arguments", "Optional entry name", false, true, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       return state.access().add_arguments ? state.access().add_arguments(state.operation_path())
                                                          : std::vector<libcli2::CompletionItem>{};
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            if (!require_write_access(context, ConfigMutation::add)) return -1;
            auto& state = session(context);
            std::string error;
            const bool added = state.access().secure_add
                ? state.access().secure_add(
                      state.operation_path(), call.arguments, state.read_secret_, error)
                : state.access().add &&
                      state.access().add(state.operation_path(), call.arguments, error);
            if (!added) {
                context.print(libcli2::Style::error, error.empty() ? "cannot add entry" : error);
                return -1;
            }
            return 0;
        });

    cli.command("remove")
        .help("Remove one or more entries")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            return writable(context, ConfigMutation::remove) && static_cast<bool>(state.access().remove) && state.access().collection_kind &&
                   state.access().collection_kind(state.operation_path()) != ConfigCollectionKind::none;
        })
        .argument({"entry", "Entry name or list index", true, true, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       return state.current_children();
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            if (!require_write_access(context, ConfigMutation::remove)) return -1;
            auto& state = session(context);
            std::string error;
            if (!state.access().remove || !state.access().remove(state.operation_path(), call.arguments, error)) {
                context.print(libcli2::Style::error, error.empty() ? "cannot remove entry" : error);
                return -1;
            }
            return 0;
        });

    cli.command("move")
        .help("Move a list entry")
        .available_if([](const libcli2::Context& context) {
            const auto& state = session(context);
            return writable(context, ConfigMutation::move) && static_cast<bool>(state.access().move) && state.access().can_move &&
                   state.access().can_move(state.operation_path());
        })
        .argument({"source", "Entry to move", true, false, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       const auto& state = session(request.context);
                       return state.current_children();
                   }})
        .argument({"operation", "up, down, top, bottom, before or after", true, false, {}, {},
                   [](const libcli2::CompletionRequest&) {
                       return std::vector<libcli2::CompletionItem>{{"up", {}}, {"down", {}}, {"top", {}},
                                                                   {"bottom", {}}, {"before", {}}, {"after", {}}};
                   }})
        .argument({"target", "Target entry for before/after", false, false, {}, {},
                   [](const libcli2::CompletionRequest& request) {
                       if (request.arguments.size() < 2 ||
                           (request.arguments[1] != "before" && request.arguments[1] != "after"))
                           return std::vector<libcli2::CompletionItem>{};
                       const auto& state = session(request.context);
                       return state.current_children();
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& call) {
            if (!require_write_access(context, ConfigMutation::move)) return -1;
            auto& state = session(context);
            if (!state.access().move || call.arguments.size() < 2) return -1;
            const auto& operation = call.arguments[1];
            const bool needs_target = operation == "before" || operation == "after";
            if (needs_target != (call.arguments.size() == 3)) {
                context.print(libcli2::Style::error,
                              needs_target ? "before/after requires a target" : "unexpected move target");
                return -1;
            }
            std::string error;
            const std::string_view target = call.arguments.size() == 3 ? call.arguments[2] : std::string_view{};
            if (!state.access().move(state.operation_path(), call.arguments[0], operation, target, error)) {
                context.print(libcli2::Style::error, error.empty() ? "cannot move entry" : error);
                return -1;
            }
            return 0;
        });

    cli.command("where")
        .help("Show current configuration path")
        .available_if([](const libcli2::Context& context) { return session(context).active(); })
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            const auto value = session(context).path();
            context.print(libcli2::Style::value, value.empty() ? "/" : value);
            return 0;
        });

    cli.command("end")
        .help("Leave the current section or configuration mode")
        .available_if([](const libcli2::Context& context) { return session(context).active(); })
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            auto& state = session(context);
            state.leave_level(context);
            return 0;
        });
}

void ConfigCli2Session::leave_level(libcli2::Context& context) {
    if(locations_.size() > 1) {
        locations_.pop_back();
    }
    else if(mounted_document_) {
        // The mounted root is one logical level below the primary config root.
        if(access().leave) access().leave();
        mounted_document_.reset();
        locations_.assign(1U, {});
    }
    else {
        locations_.clear();
        active_ = false;
        context.mode = "0";
        if(primary_access_.leave) primary_access_.leave();
    }
}
