#include <service/cmd/config_cli2.hpp>
#include <service/cmd/cli_client_tasks.hpp>
#include <service/cmd/cli_socket_io.hpp>
#include <service/cfgapi/cfg_numeric.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {

TEST(ConfigNumeric, RejectsPartialAndOutOfRangeValuesWithoutThrowing) {
    EXPECT_EQ(sx::cfg::parse_number<int>("2147483647"), 2147483647);
    EXPECT_FALSE(sx::cfg::parse_number<int>("2147483648"));
    EXPECT_FALSE(sx::cfg::parse_number<int>("12junk"));
    EXPECT_FALSE(sx::cfg::parse_number<long long>("999999999999999999999"));
    EXPECT_EQ(sx::cfg::parse_number<float>("1.25"), 1.25F);
    EXPECT_FALSE(sx::cfg::parse_number<float>("1.25junk"));
    EXPECT_EQ(sx::cfg::parse_number<int>(""), 0);
    EXPECT_TRUE(sx::cfg::integer_array_path("settings.udp_quick_ports"));
    EXPECT_TRUE(sx::cfg::integer_array_path(
        "tls_profiles.fresh.redirect_warning_ports"));
    EXPECT_FALSE(sx::cfg::integer_array_path(
        "tls_profiles.fresh.sni_filter_bypass"));
    EXPECT_EQ(sx::cfg::parse_transport_port("0"), 0);
    EXPECT_EQ(sx::cfg::parse_transport_port("65535"), 65535);
    EXPECT_FALSE(sx::cfg::parse_transport_port(""));
    EXPECT_FALSE(sx::cfg::parse_transport_port("443junk"));
    EXPECT_FALSE(sx::cfg::parse_transport_port("+443"));
    EXPECT_FALSE(sx::cfg::parse_transport_port("65536"));
    EXPECT_EQ(sx::cfg::parse_transport_port("64535", 1000), 64535);
    EXPECT_FALSE(sx::cfg::parse_transport_port("64536", 1000));
}

TEST(CliClientTasks, ReapsOnlyCompletedSessionThreads) {
    std::atomic_bool release {false};
    auto completed = std::make_shared<std::atomic_bool>(false);
    auto running = std::make_shared<std::atomic_bool>(false);
    std::vector<sx::cli::client_task> tasks;
    tasks.push_back({std::thread([completed] {
                         completed->store(true, std::memory_order_release);
                     }), completed});
    tasks.push_back({std::thread([running, &release] {
                         while(!release.load(std::memory_order_acquire))
                             std::this_thread::yield();
                         running->store(true, std::memory_order_release);
                     }), running});

    while(!completed->load(std::memory_order_acquire))
        std::this_thread::yield();
    EXPECT_EQ(sx::cli::reap_finished_client_tasks(tasks), 1U);
    ASSERT_EQ(tasks.size(), 1U);
    EXPECT_EQ(tasks.front().finished, running);

    release.store(true, std::memory_order_release);
    while(!running->load(std::memory_order_acquire))
        std::this_thread::yield();
    EXPECT_EQ(sx::cli::reap_finished_client_tasks(tasks), 1U);
    EXPECT_TRUE(tasks.empty());
}

TEST(CliSocketIo, StalledNonblockingClientCannotTrapAWriter) {
    int sockets[2] {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           0, sockets), 0);
    libcli2::FdTransport writer(libcli2::FdPair(sockets[0], sockets[0]));
    std::string block(64 * 1024, 'x');

    ssize_t result;
    do {
        result = writer.write_some(block.data(), block.size());
    } while(result > 0);
    const int write_error = errno;
    ASSERT_LT(result, 0);
    ASSERT_TRUE(write_error == EAGAIN || write_error == EWOULDBLOCK)
        << "unexpected write error " << write_error;
    EXPECT_FALSE(sx::cli::write_all(writer, "blocked", 0));

    ::close(sockets[1]);
}

TEST(CliSocketIo, BlockingClientIsMadeNonblockingBeforeServing) {
    int sockets[2] {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets), 0);
    libcli2::FdTransport writer(libcli2::FdPair(sockets[0], sockets[0]));
    ASSERT_EQ(::fcntl(writer.output_fd(), F_GETFL) & O_NONBLOCK, 0);
    ASSERT_TRUE(sx::cli::make_nonblocking(writer));
    EXPECT_NE(::fcntl(writer.output_fd(), F_GETFL) & O_NONBLOCK, 0);

    std::string block(64 * 1024, 'x');
    ssize_t result;
    do {
        result = writer.write_some(block.data(), block.size());
    } while(result > 0);
    ASSERT_LT(result, 0);
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    EXPECT_FALSE(sx::cli::write_all(writer, "must time out", 0));

    ::close(sockets[1]);
}

TEST(CliSocketIo, AsynchronousWriterWaitsForNonblockingSocket) {
    int sockets[2] {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           0, sockets), 0);

    std::string block(64 * 1024, 'x');
    while(::send(sockets[0], block.data(), block.size(), MSG_NOSIGNAL) > 0) {}
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);

    std::atomic_bool release {false};
    std::thread reader([&] {
        while(!release.load(std::memory_order_acquire))
            std::this_thread::yield();
        std::array<char, 64 * 1024> buffer {};
        while(::recv(sockets[1], buffer.data(), buffer.size(), 0) > 0) {}
    });

    release.store(true, std::memory_order_release);
    EXPECT_TRUE(sx::cli::write_all(sockets[0], "asynchronous response", 1000));
    ::shutdown(sockets[0], SHUT_RDWR);
    ::close(sockets[0]);
    reader.join();
    ::close(sockets[1]);
}

class ConfigCli2Test : public testing::Test {
protected:
    void SetUp() override {
        config.readString(R"(
            settings = { cli = { port = 50000; }; };
            objects = {
                alpha = { value = "a"; };
                beta = { value = "b"; };
            };
            policy = (
                { name = "first"; proto = "tcp"; src = [ "any", "any6" ]; features = []; },
                { name = "second"; proto = "udp"; }
            );
            signatures = ();
        )");
        prototype_config.readString(R"(
            policy = (
                { name = ""; proto = "tcp"; src = []; features = []; }
            );
        )");
        access.root = [&]() -> libconfig::Setting& { return config.getRoot(); };
        access.prototype = [&](std::string_view path) -> libconfig::Setting const* {
            return path.substr(0, 7) == "policy."
                ? &prototype_config.lookup("policy.[0]") : nullptr;
        };
        access.collection_kind = [](std::string_view path) {
            if (path == "policy" || path == "signatures") return ConfigCollectionKind::ordered_objects;
            if (path == "objects") return ConfigCollectionKind::named_objects;
            return ConfigCollectionKind::none;
        };
        access.can_add = [](std::string_view path) {
            return path == "policy" || path == "signatures" || path == "objects";
        };
        access.can_move = [](std::string_view path) { return path == "policy"; };
        access.values = [](std::string_view, std::string_view property) {
            if (property == "proto")
                return std::vector<libcli2::CompletionItem>{{"tcp", {}}, {"udp", {}}};
            return std::vector<libcli2::CompletionItem>{};
        };
        access.set = [&](std::string_view path, std::string_view property,
                         const std::vector<std::string>& values, std::string&) {
            last_values = values;
            last_set = std::string(path) + ":" + std::string(property) + "=" +
                       (values.empty() ? std::string{} : values.front());
            return true;
        };
        access.toggle = [&](std::string_view path, std::string_view property,
                            const std::vector<std::string>& values, std::string&) {
            last_set = std::string(path) + ":" + std::string(property);
            for (const auto& value : values) {
                const auto found = std::find(toggled_values.begin(), toggled_values.end(), value);
                if (found == toggled_values.end()) toggled_values.push_back(value);
                else toggled_values.erase(found);
            }
            return true;
        };
        access.add = [&](std::string_view path, const std::vector<std::string>& arguments, std::string& error) {
            auto& list = config.getRoot().lookup(std::string(path));
            if (path == "objects") {
                if (arguments.size() != 1 || list.exists(arguments[0])) { error = "invalid or duplicate name"; return false; }
                list.add(arguments[0], libconfig::Setting::TypeGroup)
                    .add("value", libconfig::Setting::TypeString) = "new";
                return true;
            }
            auto& added = list.add(libconfig::Setting::TypeGroup);
            added.add("name", libconfig::Setting::TypeString) = arguments.empty() ? "new" : arguments.front();
            added.add("proto", libconfig::Setting::TypeString) = "tcp";
            move_order.push_back(arguments.empty() ? "new" : arguments.front());
            return true;
        };
        access.remove = [&](std::string_view path, const std::vector<std::string>& entries, std::string& error) {
            auto& list = config.getRoot().lookup(std::string(path));
            if (path == "objects") {
                for (const auto& entry : entries)
                    if (!list.exists(entry)) { error = "unknown object"; return false; }
                for (const auto& entry : entries) list.remove(entry);
                return true;
            }
            std::vector<int> indexes;
            for (const auto& entry : entries) {
                if (entry.size() < 3 || entry.front() != '[' || entry.back() != ']') {
                    error = "invalid index";
                    return false;
                }
                const int index = std::stoi(entry.substr(1, entry.size() - 2));
                if (index < 0 || index >= list.getLength()) { error = "index out of range"; return false; }
                indexes.push_back(index);
            }
            std::sort(indexes.rbegin(), indexes.rend());
            for (const int index : indexes) list.remove(index);
            return true;
        };
        access.move = [&](std::string_view path, std::string_view source, std::string_view operation,
                          std::string_view target, std::string&) {
            last_move = std::string(path) + ":" + std::string(source) + ":" + std::string(operation) +
                        ":" + std::string(target);
            auto index = [](std::string_view value) { return std::stoi(std::string(value.substr(1, value.size() - 2))); };
            const int from = index(source);
            if (from < 0 || from >= static_cast<int>(move_order.size())) return false;
            int destination = from;
            if (operation == "top") destination = 0;
            else if (operation == "bottom") destination = static_cast<int>(move_order.size()) - 1;
            else if (operation == "up") destination = from - 1;
            else if (operation == "down") destination = from + 1;
            else {
                destination = index(target);
                if (from < destination) --destination;
                if (operation == "after") ++destination;
            }
            if (destination < 0 || destination >= static_cast<int>(move_order.size())) return false;
            auto value = move_order[from];
            move_order.erase(move_order.begin() + from);
            move_order.insert(move_order.begin() + destination, std::move(value));
            return true;
        };
        move_order = {"first", "second"};
        toggled_values = {"one", "keep"};
        state.reset(new ConfigCli2Session(access));
        context.user_data = state.get();
        context.privilege = 15;
        state->register_commands(cli);
    }

    libconfig::Config config;
    libconfig::Config prototype_config;
    ConfigCli2Access access;
    std::unique_ptr<ConfigCli2Session> state;
    libcli2::Cli cli;
    libcli2::Context context;
    std::string last_set;
    std::string last_move;
    std::vector<std::string> last_values;
    std::vector<std::string> toggled_values;
    std::vector<std::string> move_order;
};

class ConfigCommandBeforeMode : public ConfigCli2Test, public testing::WithParamInterface<const char*> {};
TEST_P(ConfigCommandBeforeMode, IsUnavailableBeforeConfigureTerminal) {
    EXPECT_FALSE(cli.execute(GetParam(), context));
}
INSTANTIATE_TEST_SUITE_P(AllConfigOnlyCommands, ConfigCommandBeforeMode,
    testing::Values("edit policy", "set proto tcp", "toggle tags one", "add entry",
                    "remove [0]", "move [0] top", "where", "end"));

TEST_F(ConfigCli2Test, NavigatesLiveConfigurationWithoutNumericModes) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    auto root = cli.complete("edit p", context);
    ASSERT_EQ(root.items.size(), 1U);
    EXPECT_EQ(root.items.front().value, "policy");

    ASSERT_TRUE(cli.execute("edit policy [1]", context));
    EXPECT_EQ(state->path(), "policy.[1]");
    ASSERT_TRUE(cli.execute("set proto tcp", context));
    EXPECT_EQ(last_set, "policy.[1]:proto=tcp");
}

TEST_F(ConfigCli2Test, UnprivilegedSessionCanInspectButCannotMutateConfiguration) {
    context.privilege = 0;
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy first", context));
    EXPECT_EQ(state->path(), "policy.[0]");
    EXPECT_TRUE(cli.execute("where", context));

    EXPECT_FALSE(cli.execute("set proto udp", context));
    EXPECT_FALSE(cli.execute("toggle src any", context));
    ASSERT_TRUE(cli.execute("end", context));
    EXPECT_FALSE(cli.execute("add third", context));
    EXPECT_FALSE(cli.execute("remove [0]", context));
    EXPECT_FALSE(cli.execute("move [0] bottom", context));

    EXPECT_TRUE(last_set.empty());
    EXPECT_TRUE(last_move.empty());
    EXPECT_EQ(config.lookup("policy").getLength(), 2);
}

TEST_F(ConfigCli2Test, MutationAuthorizationReceivesTheCanonicalTargetAndOperation) {
    std::vector<std::string> requests;
    access.authorize_mutation = [&](std::string_view path, std::string_view member,
                                    ConfigMutation mutation, int privilege) {
        requests.push_back(std::string(path) + ":" + std::string(member) + ":" +
                           std::to_string(static_cast<int>(mutation)) + ":" + std::to_string(privilege));
        return path == "policy.[0]" && (member.empty() || member == "proto") &&
               mutation == ConfigMutation::set && privilege == 7;
    };
    state.reset(new ConfigCli2Session(access));
    context.user_data = state.get();
    context.privilege = 7;
    libcli2::Cli authorized_cli;
    state->register_commands(authorized_cli);

    ASSERT_TRUE(authorized_cli.execute("configure terminal", context));
    ASSERT_TRUE(authorized_cli.execute("edit policy first", context));
    ASSERT_TRUE(authorized_cli.execute("set proto udp", context));
    EXPECT_EQ(last_set, "policy.[0]:proto=udp");
    EXPECT_TRUE(std::find(requests.begin(), requests.end(), "policy.[0]:proto:0:7") != requests.end());
}

TEST_F(ConfigCli2Test, PolicyCanBeEditedByNamePlainIndexOrExplicitIndex) {
    ASSERT_TRUE(cli.execute("configure terminal", context));

    ASSERT_TRUE(cli.execute("edit policy first", context));
    EXPECT_EQ(state->path(), "policy.[0]");
    ASSERT_TRUE(cli.execute("end", context));

    ASSERT_TRUE(cli.execute("edit policy 1", context));
    EXPECT_EQ(state->path(), "policy.[1]");
    ASSERT_TRUE(cli.execute("end", context));

    ASSERT_TRUE(cli.execute("edit policy [0]", context));
    EXPECT_EQ(state->path(), "policy.[0]");
}

TEST_F(ConfigCli2Test, UnnamedPolicyCompletesWithItsPlainIndex) {
    config.lookup("policy.[1]").remove("name");
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));

    const auto result = cli.complete("edit 1", context);
    ASSERT_EQ(result.items.size(), 1U);
    EXPECT_EQ(result.items[0].value, "1");
    ASSERT_TRUE(cli.execute("edit 1", context));
    EXPECT_EQ(state->path(), "policy.[1]");
}

TEST_F(ConfigCli2Test, DuplicatePolicyNameIsRejectedAsAmbiguous) {
    config.lookup("policy.[1].name") = "first";
    ASSERT_TRUE(cli.execute("configure terminal", context));
    EXPECT_FALSE(cli.execute("edit policy first", context));
    EXPECT_TRUE(state->path().empty());
}

TEST_F(ConfigCli2Test, CompletionReadsCurrentNodeAndPreviousArgument) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [0]", context));

    auto properties = cli.complete("set pr", context);
    ASSERT_EQ(properties.items.size(), 1U);
    EXPECT_EQ(properties.items.front().value, "proto");

    auto values = cli.complete("set proto u", context);
    ASSERT_EQ(values.items.size(), 1U);
    EXPECT_EQ(values.items.front().value, "udp");
}

TEST_F(ConfigCli2Test, SetCompletionHonorsDocumentPropertyPolicy) {
    access.can_set_property = [](
        std::string_view,
        const std::string_view property) {

        return property != "features";
    };
    ConfigCli2Session filtered_state(access);
    libcli2::Cli filtered_cli;
    filtered_state.register_commands(filtered_cli);
    libcli2::Context filtered_context;
    filtered_context.user_data = &filtered_state;
    filtered_context.privilege = 15;

    ASSERT_TRUE(filtered_cli.execute("configure terminal", filtered_context));
    ASSERT_TRUE(filtered_cli.execute("edit policy [0]", filtered_context));
    EXPECT_TRUE(filtered_cli.complete("set f", filtered_context).items.empty());

    const auto toggle = filtered_cli.complete("toggle f", filtered_context);
    ASSERT_EQ(toggle.items.size(), 1U);
    EXPECT_EQ(toggle.items.front().value, "features");
}

TEST_F(ConfigCli2Test, CommandsAreOfferedOnlyWhereTheyApply) {
    ASSERT_TRUE(cli.execute("configure terminal", context));

    const auto root = cli.complete("", context);
    EXPECT_TRUE(std::any_of(
        root.items.begin(), root.items.end(),
        [](const auto& item) { return item.value == "edit"; }));
    EXPECT_TRUE(std::none_of(
        root.items.begin(), root.items.end(),
        [](const auto& item) {
            return item.value == "set" || item.value == "toggle";
        }));

    ASSERT_TRUE(cli.execute("edit policy [0]", context));
    const auto entry = cli.complete("", context);
    EXPECT_TRUE(std::none_of(
        entry.items.begin(), entry.items.end(),
        [](const auto& item) { return item.value == "edit"; }));
    EXPECT_TRUE(std::any_of(
        entry.items.begin(), entry.items.end(),
        [](const auto& item) { return item.value == "set"; }));
    EXPECT_TRUE(std::any_of(
        entry.items.begin(), entry.items.end(),
        [](const auto& item) { return item.value == "toggle"; }));
}

TEST_F(ConfigCli2Test, CompletionIncludesPropertiesMissingFromTheLiveObject) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [1]", context));

    const auto scalar = cli.complete("set s", context);
    ASSERT_EQ(scalar.items.size(), 1U);
    EXPECT_EQ(scalar.items.front().value, "src");

    const auto collection = cli.complete("toggle f", context);
    ASSERT_EQ(collection.items.size(), 1U);
    EXPECT_EQ(collection.items.front().value, "features");

    EXPECT_TRUE(cli.execute("set src any", context));
    EXPECT_EQ(last_set, "policy.[1]:src=any");
}

TEST_F(ConfigCli2Test, SetForwardsAllValuesIncludingQuotedTokens) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [0]", context));
    ASSERT_TRUE(cli.execute("set proto tcp 'two words' udp", context));
    EXPECT_EQ(last_values, (std::vector<std::string>{"tcp", "two words", "udp"}));
}

TEST_F(ConfigCli2Test, SetConfirmationRunsBeforeMutationAndReceivesCanonicalLocation) {
    std::string request;
    access.set_confirmation = [&](std::string_view path, std::string_view property,
                                  const std::vector<std::string>& values) {
        request = std::string(path) + ":" + std::string(property) + "=" + values.front();
        return std::string("Proceed? ");
    };
    state.reset(new ConfigCli2Session(access));
    context.user_data = state.get();
    libcli2::Cli confirmed_cli;
    state->register_commands(confirmed_cli);

    ASSERT_TRUE(confirmed_cli.execute("configure terminal", context));
    ASSERT_TRUE(confirmed_cli.execute("edit policy 0", context));
    EXPECT_TRUE(confirmed_cli.execute("set proto udp", context));
    EXPECT_EQ(request, "policy.[0]:proto=udp");
    EXPECT_TRUE(last_set.empty());

    context.confirm = [](std::string_view prompt, const std::vector<std::string>& answers) {
        return prompt == "Proceed? " && answers == std::vector<std::string>({"y", "Y"});
    };
    EXPECT_TRUE(confirmed_cli.execute("set proto udp", context));
    EXPECT_EQ(last_set, "policy.[0]:proto=udp");
}

TEST_F(ConfigCli2Test, EmptyConfirmationPromptDoesNotRequireAConfirmer) {
    int confirmation_requests = 0;
    access.set_confirmation = [&](std::string_view, std::string_view,
                                  const std::vector<std::string>&) {
        ++confirmation_requests;
        return std::string{};
    };
    state.reset(new ConfigCli2Session(access));
    context.user_data = state.get();
    libcli2::Cli confirmed_cli;
    state->register_commands(confirmed_cli);

    ASSERT_TRUE(confirmed_cli.execute("configure terminal", context));
    ASSERT_TRUE(confirmed_cli.execute("edit policy 0", context));
    EXPECT_TRUE(confirmed_cli.execute("set proto udp", context));
    EXPECT_EQ(confirmation_requests, 1);
    EXPECT_EQ(last_set, "policy.[0]:proto=udp");
}

TEST_F(ConfigCli2Test, EndWalksBackThenLeavesConfigurationMode) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit settings cli", context));
    ASSERT_TRUE(state->active());

    ASSERT_TRUE(cli.execute("end", context));
    EXPECT_TRUE(state->active());
    EXPECT_TRUE(state->path().empty());
    ASSERT_TRUE(cli.execute("end", context));
    EXPECT_FALSE(state->active());
}

TEST_F(ConfigCli2Test, MountedDocumentsShareNavigationWithoutLeakingPathPrefixes) {
    libconfig::Config admin_config;
    auto& administrators = admin_config.getRoot().add(
        "administrators", libconfig::Setting::TypeList);
    auto& administrator = administrators.add(libconfig::Setting::TypeGroup);
    administrator.add("name", libconfig::Setting::TypeString) = "alice";
    administrator.add("enabled", libconfig::Setting::TypeBoolean) = true;

    std::string changed_path;
    ConfigCli2Access admin_access;
    admin_access.root = [&admin_config]() -> libconfig::Setting& {
        return admin_config.getRoot();
    };
    admin_access.set = [&changed_path](
        std::string_view path, std::string_view property,
        const std::vector<std::string>&, std::string&) {
        changed_path = std::string(path) + ":" + std::string(property);
        return true;
    };

    state.reset(new ConfigCli2Session(
        access,
        {{"admin", "Administrator configuration", std::move(admin_access)}}));
    context.user_data = state.get();
    libcli2::Cli mounted_cli;
    state->register_commands(mounted_cli);

    ASSERT_TRUE(mounted_cli.execute("configure terminal", context));
    const auto root = mounted_cli.complete("edit a", context);
    ASSERT_EQ(root.items.size(), 1U);
    EXPECT_EQ(root.items.front().value, "admin");

    const auto nested = mounted_cli.complete("edit admin adm", context);
    ASSERT_EQ(nested.items.size(), 1U);
    EXPECT_EQ(nested.items.front().value, "administrators");

    ASSERT_TRUE(mounted_cli.execute("edit admin administrators alice", context));
    EXPECT_EQ(state->path(), "admin/administrators.[0]");
    ASSERT_TRUE(mounted_cli.execute("set enabled false", context));
    EXPECT_EQ(changed_path, "administrators.[0]:enabled");

    ASSERT_TRUE(mounted_cli.execute("end", context));
    EXPECT_EQ(state->path(), "admin");
    ASSERT_TRUE(mounted_cli.execute("end", context));
    EXPECT_TRUE(state->active());
    EXPECT_TRUE(state->path().empty());
    ASSERT_TRUE(mounted_cli.execute("end", context));
    EXPECT_FALSE(state->active());
}

TEST_F(ConfigCli2Test, MountedDocumentDoesNotRepeatItsNamedRoot) {
    libconfig::Config gui_config;
    auto& gui = gui_config.getRoot().add("gui", libconfig::Setting::TypeGroup);
    auto& smithproxy = gui.add("smithproxy", libconfig::Setting::TypeGroup);
    smithproxy.add("credential_enabled", libconfig::Setting::TypeBoolean) = true;

    std::string changed_path;
    ConfigCli2Access gui_access;
    gui_access.root = [&gui]() -> libconfig::Setting& { return gui; };
    gui_access.set = [&changed_path](
        std::string_view path, std::string_view property,
        const std::vector<std::string>&, std::string&) {
        changed_path = std::string(path) + ":" + std::string(property);
        return true;
    };

    state.reset(new ConfigCli2Session(
        access,
        {{"gui", "GUI configuration", std::move(gui_access)}}));
    context.user_data = state.get();
    libcli2::Cli mounted_cli;
    state->register_commands(mounted_cli);

    ASSERT_TRUE(mounted_cli.execute("configure terminal", context));
    const auto nested = mounted_cli.complete("edit gui ", context);
    ASSERT_EQ(nested.items.size(), 1U);
    EXPECT_EQ(nested.items.front().value, "smithproxy");

    EXPECT_FALSE(mounted_cli.execute("edit gui gui", context));
    ASSERT_TRUE(mounted_cli.execute("edit gui smithproxy", context));
    EXPECT_EQ(state->path(), "gui/smithproxy");
    ASSERT_TRUE(mounted_cli.execute("set credential_enabled false", context));
    EXPECT_EQ(changed_path, "smithproxy:credential_enabled");
}

TEST_F(ConfigCli2Test, MountedDocumentAcceptsSecretsOnlyThroughTheInteractiveReader) {
    libconfig::Config admin_config;
    auto& administrators = admin_config.getRoot().add(
        "administrators", libconfig::Setting::TypeList);
    auto& administrator = administrators.add(libconfig::Setting::TypeGroup);
    administrator.add("name", libconfig::Setting::TypeString) = "alice";
    administrator.add("password", libconfig::Setting::TypeString) = "<hidden>";

    std::vector<std::string> prompts;
    std::vector<std::string> received_secrets;
    std::vector<std::string> notices;
    ConfigCli2Access admin_access;
    admin_access.root = [&admin_config]() -> libconfig::Setting& {
        return admin_config.getRoot();
    };
    admin_access.can_add = [](std::string_view path) {
        return path == "administrators";
    };
    admin_access.collection_kind = [](std::string_view path) {
        return path == "administrators"
            ? ConfigCollectionKind::named_objects : ConfigCollectionKind::none;
    };
    admin_access.secure_set = [&received_secrets](
        std::string_view, std::string_view property,
        const std::vector<std::string>& values,
        const ConfigCli2Access::SecretReader& read_secret,
        const ConfigCli2Access::SuccessReporter& report_success,
        std::string&) {
        if(property != "password" || !values.empty()) return false;
        std::string secret;
        if(!read_secret("New password: ", secret)) return false;
        received_secrets.push_back(std::move(secret));
        report_success("Password changed.");
        return true;
    };
    admin_access.secure_add = [&received_secrets](
        std::string_view, const std::vector<std::string>&,
        const ConfigCli2Access::SecretReader& read_secret,
        std::string&) {
        std::string secret;
        if(!read_secret("New password: ", secret)) return false;
        received_secrets.push_back(std::move(secret));
        return true;
    };

    state.reset(new ConfigCli2Session(
        access,
        {{"admin", "Administrator configuration", std::move(admin_access)}}));
    state->set_secret_reader([&prompts](std::string_view prompt, std::string& value) {
        prompts.emplace_back(prompt);
        value = "not-on-the-command-line";
        return true;
    });
    context.user_data = state.get();
    context.write = [&notices](const std::string_view message) {
        notices.emplace_back(message);
    };
    libcli2::Cli mounted_cli;
    state->register_commands(mounted_cli);

    ASSERT_TRUE(mounted_cli.execute("configure terminal", context));
    ASSERT_TRUE(mounted_cli.execute("edit admin administrators alice", context));
    EXPECT_FALSE(mounted_cli.execute("set password visible-secret", context));
    ASSERT_TRUE(mounted_cli.execute("set password", context));
    ASSERT_TRUE(mounted_cli.execute("end", context));
    ASSERT_TRUE(mounted_cli.execute("edit administrators", context));
    ASSERT_TRUE(mounted_cli.execute("add bob", context));

    EXPECT_EQ(prompts, (std::vector<std::string>{"New password: ", "New password: "}));
    EXPECT_EQ(received_secrets,
              (std::vector<std::string>{"not-on-the-command-line", "not-on-the-command-line"}));
    ASSERT_FALSE(notices.empty());
    EXPECT_EQ(notices.back(), "Password changed.");
}

TEST_F(ConfigCli2Test, ResetLeavesMountedAndPrimaryDocuments) {
    libconfig::Config mounted_config;
    int primary_leaves = 0;
    int mounted_leaves = 0;
    access.leave = [&primary_leaves] { ++primary_leaves; };

    ConfigCli2Access mounted_access;
    mounted_access.root = [&mounted_config]() -> libconfig::Setting& {
        return mounted_config.getRoot();
    };
    mounted_access.leave = [&mounted_leaves] { ++mounted_leaves; };

    state.reset(new ConfigCli2Session(
        access,
        {{"admin", "Administrator configuration", std::move(mounted_access)}}));
    context.user_data = state.get();
    libcli2::Cli mounted_cli;
    state->register_commands(mounted_cli);

    ASSERT_TRUE(mounted_cli.execute("configure terminal", context));
    ASSERT_TRUE(mounted_cli.execute("edit admin", context));
    state->reset();

    EXPECT_EQ(mounted_leaves, 1);
    EXPECT_EQ(primary_leaves, 1);
    EXPECT_FALSE(state->active());
}

TEST_F(ConfigCli2Test, ConfigureCannotBeEnteredTwiceAndResetReturnsToExecCommands) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    const auto config_commands = cli.complete("", context);
    EXPECT_TRUE(std::none_of(
        config_commands.items.begin(), config_commands.items.end(),
        [](const auto& item) { return item.value == "configure"; }));
    EXPECT_FALSE(cli.execute("configure terminal", context));
    state->reset();
    EXPECT_FALSE(state->active());
    EXPECT_TRUE(cli.execute("configure terminal", context));
}

TEST_F(ConfigCli2Test, InvalidEditIsAtomicAndReportsAnError) {
    std::vector<std::string> output;
    context.write = [&](std::string_view value) { output.emplace_back(value); };
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    EXPECT_FALSE(cli.execute("edit [99]", context));
    EXPECT_EQ(state->path(), "policy");
    ASSERT_FALSE(output.empty());
    EXPECT_EQ(output.back(), "unknown configuration section");
}

TEST_F(ConfigCli2Test, ValueArraysArePropertiesAndCannotBeEnteredAsSections) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [0]", context));

    const auto completion = cli.complete("edit ", context);
    EXPECT_TRUE(std::none_of(completion.items.begin(), completion.items.end(),
                             [](const auto& item) { return item.value == "src" || item.value == "features"; }));
    EXPECT_FALSE(cli.execute("edit src", context));
    EXPECT_FALSE(cli.execute("edit features", context));
    EXPECT_EQ(state->path(), "policy.[0]");
}

TEST_F(ConfigCli2Test, SetToggleAndRemoveEnforceRequiredArguments) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [0]", context));
    EXPECT_FALSE(cli.execute("set", context));
    EXPECT_FALSE(cli.execute("set proto", context));
    EXPECT_FALSE(cli.execute("toggle", context));
    EXPECT_FALSE(cli.execute("toggle tags", context));
    ASSERT_TRUE(cli.execute("end", context));
    EXPECT_FALSE(cli.execute("remove", context));
}

TEST_F(ConfigCli2Test, WherePrintsRootAndNestedCanonicalPaths) {
    std::vector<std::string> output;
    context.write = [&](std::string_view value) { output.emplace_back(value); };
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("where", context));
    EXPECT_EQ(output.back(), "/");
    ASSERT_TRUE(cli.execute("edit policy [1]", context));
    ASSERT_TRUE(cli.execute("where", context));
    EXPECT_EQ(output.back(), "policy.[1]");
}

TEST_F(ConfigCli2Test, AddAndRemoveAreImmediatelyVisibleToCompletion) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    ASSERT_TRUE(cli.execute("add third", context));

    auto after_add = cli.complete("edit ", context);
    ASSERT_EQ(after_add.items.size(), 3U);
    EXPECT_EQ(after_add.items.back().value, "third");

    ASSERT_TRUE(cli.execute("remove [2]", context));
    auto after_remove = cli.complete("edit ", context);
    ASSERT_EQ(after_remove.items.size(), 2U);
}

TEST_F(ConfigCli2Test, ToggleAndMoveUseTypedDynamicArguments) {
    auto& first = config.getRoot().lookup("policy.[0]");
    first.add("tags", libconfig::Setting::TypeArray).add(libconfig::Setting::TypeString) = "one";
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy [0]", context));
    EXPECT_TRUE(cli.execute("toggle tags two", context));
    EXPECT_EQ(last_set, "policy.[0]:tags");
    EXPECT_EQ(toggled_values, (std::vector<std::string>{"one", "keep", "two"}));
    EXPECT_TRUE(cli.execute("toggle tags one two", context));
    EXPECT_EQ(toggled_values, (std::vector<std::string>{"keep"}));
    ASSERT_TRUE(cli.execute("end", context));
    ASSERT_TRUE(cli.execute("edit policy", context));

    ASSERT_TRUE(cli.execute("move [0] after [1]", context));
    EXPECT_EQ(last_move, "policy:[0]:after:[1]");
}

TEST_F(ConfigCli2Test, NamedObjectAddRemoveAndCompletionAreLive) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit objects", context));
    ASSERT_TRUE(cli.execute("add gamma", context));
    EXPECT_TRUE(config.exists("objects.gamma"));
    ASSERT_EQ(cli.complete("edit g", context).items.size(), 1U);
    EXPECT_FALSE(cli.execute("add gamma", context));
    EXPECT_TRUE(config.exists("objects.gamma"));
    ASSERT_TRUE(cli.execute("remove alpha gamma", context));
    EXPECT_FALSE(config.exists("objects.alpha"));
    EXPECT_FALSE(config.exists("objects.gamma"));
    EXPECT_TRUE(config.exists("objects.beta"));
}

TEST_F(ConfigCli2Test, MultipleIndexedRemoveUsesOriginalIndexesAndIsAtomicOnError) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    ASSERT_TRUE(cli.execute("add third", context));
    ASSERT_TRUE(cli.execute("add fourth", context));
    ASSERT_TRUE(cli.execute("remove [1] [3]", context));
    auto& policy = config.lookup("policy");
    ASSERT_EQ(policy.getLength(), 2);
    EXPECT_EQ(static_cast<const char*>(policy[0]["name"]), std::string("first"));
    EXPECT_EQ(static_cast<const char*>(policy[1]["name"]), std::string("third"));

    EXPECT_FALSE(cli.execute("remove [0] [9]", context));
    EXPECT_EQ(policy.getLength(), 2);
    EXPECT_EQ(static_cast<const char*>(policy[0]["name"]), std::string("first"));
}

TEST_F(ConfigCli2Test, MoveSupportsEveryOperationAndActuallyChangesOrder) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    ASSERT_TRUE(cli.execute("add third", context));
    ASSERT_TRUE(cli.execute("add fourth", context));

    ASSERT_TRUE(cli.execute("move [3] top", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"fourth", "first", "second", "third"}));
    ASSERT_TRUE(cli.execute("move [0] bottom", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "second", "third", "fourth"}));
    ASSERT_TRUE(cli.execute("move [2] up", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "third", "second", "fourth"}));
    ASSERT_TRUE(cli.execute("move [1] down", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "second", "third", "fourth"}));
    ASSERT_TRUE(cli.execute("move [3] before [1]", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "fourth", "second", "third"}));
    ASSERT_TRUE(cli.execute("move [1] after [3]", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "second", "third", "fourth"}));
}

TEST_F(ConfigCli2Test, MoveRejectsMissingOrUnexpectedTargetBeforeBackendMutation) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    EXPECT_FALSE(cli.execute("move [0] before", context));
    EXPECT_FALSE(cli.execute("move [0] top [1]", context));
    EXPECT_EQ(move_order, (std::vector<std::string>{"first", "second"}));
}

TEST_F(ConfigCli2Test, RemoveAndMoveAreHiddenOutsideObjectCollections) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit settings cli", context));
    EXPECT_FALSE(cli.execute("remove port", context));
    EXPECT_FALSE(cli.execute("move [0] top", context));
}

TEST_F(ConfigCli2Test, IndexedEntryCompletionShowsItsSemanticName) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit policy", context));
    const auto result = cli.complete("edit fir", context);
    ASSERT_EQ(result.items.size(), 1U);
    EXPECT_EQ(result.items[0].value, "first");
    EXPECT_EQ(result.items[0].description, "first");
}

TEST_F(ConfigCli2Test, EntryDescriptionCanBeEnrichedWithoutChangingItsSelector) {
    access.describe_entry = [](std::string_view parent, const libconfig::Setting& entry) {
        if (parent != "policy") return std::string{};
        return std::string(static_cast<const char*>(entry["name"])) + ": any -> internet:https, nat: auto -> accept";
    };
    state.reset(new ConfigCli2Session(access));
    context.user_data = state.get();
    libcli2::Cli custom_cli;
    state->register_commands(custom_cli);

    ASSERT_TRUE(custom_cli.execute("configure terminal", context));
    ASSERT_TRUE(custom_cli.execute("edit policy", context));
    const auto result = custom_cli.complete("edit fir", context);
    ASSERT_EQ(result.items.size(), 1U);
    EXPECT_EQ(result.items[0].value, "first");
    EXPECT_EQ(result.items[0].description, "first: any -> internet:https, nat: auto -> accept");
}

TEST_F(ConfigCli2Test, AddIsAvailableForAnotherExplicitOrderedCollection) {
    ASSERT_TRUE(cli.execute("configure terminal", context));
    ASSERT_TRUE(cli.execute("edit signatures", context));
    ASSERT_TRUE(cli.execute("add named-signature", context));
    const auto result = cli.complete("edit named", context);
    ASSERT_EQ(result.items.size(), 1U);
    EXPECT_EQ(result.items[0].value, "named-signature");
    EXPECT_EQ(result.items[0].description, "named-signature");
}

}  // namespace
