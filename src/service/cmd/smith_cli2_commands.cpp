#include <service/event_log.hpp>
#include <service/networkd/diagnostics.hpp>
#include "smith_cli2_commands.hpp"

#include "config_cli2_admin.hpp"
#include "config_cli2_gui.hpp"
#include "smith_cli2_debug.hpp"
#include "smith_cli2_test.hpp"
#include "config_cli2.hpp"
#include "diag/diag_cmds.hpp"

#include <service/cfgapi/cfgapi.hpp>
#include <service/cli/ssh_cli.hpp>
#include <service/cli/ssh_identity.hpp>
#include <service/dependency_info.hpp>
#include <status_build_info.hpp>

#include <inspect/kb/kb.hpp>
#include <log/logger.hpp>
#include <proxy/mitmproxy.hpp>
#ifdef USE_LIBSSH
#include <proxy/ssh/sshmitm.hpp>
#endif
#include <service/core/smithproxy.hpp>
#include <traflog/pcaplog.hpp>

#include <display.hpp>
#include <timeops.hpp>
#include <socle.hpp>

#include <main.hpp>

#include <libconfig.h++>
#ifdef USE_UNWIND
#include <libunwind.h>
#endif

#include <charconv>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string_view>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace {

bool privileged(const libcli2::Context& context) { return context.privilege >= 15; }
bool exec_mode(const libcli2::Context& context) { return context.mode == "0"; }
bool privileged_exec(const libcli2::Context& context) { return privileged(context) && exec_mode(context); }

#ifdef USE_LIBSSH
// Replace the persisted server identity through Core's guarded CfgTar writer.
// The running SSH listener deliberately keeps its current key until restart.
bool regenerate_admin_ssh_host_key(std::string& error) {
    auto generated = sx::comm::cli::generate_admin_host_key();
    if(!generated) {
        error = "cannot generate an Ed25519 host key";
        return false;
    }

    try {
        const auto archive = CfgFactory::get()->archive_info();
        const auto revision = CfgFactory::board()->revision_state();
        const auto result = CfgFactory::write_archive_resource(
            revision.current_id,
            archive.content_hash,
            sx::comm::cli::admin_host_key,
            std::move(*generated));
        if(result.ok()) return true;

        error = result.detail.empty()
            ? "cannot publish the administrative SSH host key"
            : result.detail;
    }
    catch(const std::exception& exception) {
        error = exception.what();
    }
    return false;
}

bool valid_ssh_key_type(std::string_view value) {
    return value.rfind("ssh-", 0) == 0 || value.rfind("ecdsa-sha2-", 0) == 0
        || value.rfind("sk-", 0) == 0;
}

bool valid_ssh_key_data(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '+' || ch == '/' || ch == '=';
    });
}

bool parse_port(std::string_view value, unsigned int& port) {
    port = 0;
    auto const result = std::from_chars(value.data(), value.data() + value.size(), port);
    return result.ec == std::errc{} && result.ptr == value.data() + value.size()
        && port > 0 && port <= 65535;
}

std::string known_host_name(std::string_view host, unsigned int port) {
    return port == 22 ? std::string(host)
                      : "[" + std::string(host) + "]:" + std::to_string(port);
}

std::vector<std::string> read_trusted_keys() {
    std::vector<std::string> lines;
    std::ifstream input(sx::ssh::trusted_hostkeys_path);
    for (std::string line; std::getline(input, line);) {
        if (!line.empty()) lines.push_back(std::move(line));
    }
    return lines;
}

bool write_trusted_keys(std::vector<std::string> const& lines, std::string& error) {
    namespace fs = std::filesystem;
    fs::path const target(sx::ssh::trusted_hostkeys_path);
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);
    if (ec) {
        error = "cannot create trusted-key directory: " + ec.message();
        return false;
    }
    auto const temporary = target.string() + ".tmp." + std::to_string(::getpid());
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output) {
            error = "cannot create temporary trusted-key file";
            return false;
        }
        for (auto const& line : lines) output << line << '\n';
        output.flush();
        if (!output) {
            error = "cannot write temporary trusted-key file";
            ::unlink(temporary.c_str());
            return false;
        }
    }
    if (::chmod(temporary.c_str(), S_IRUSR | S_IWUSR) != 0) {
        error = "cannot secure temporary trusted-key file";
        ::unlink(temporary.c_str());
        return false;
    }
    fs::rename(temporary, target, ec);
    if (ec) {
        error = "cannot replace trusted-key file: " + ec.message();
        ::unlink(temporary.c_str());
        return false;
    }
    return true;
}
#endif

std::string status_text(const libcli2::Decorator& decor) {

    std::ostringstream output;
    // Pad plain labels before decoration: ANSI escape sequences have no width.
    const auto field = [&](std::string_view label, const std::string& value, int indent = 2) {

        std::ostringstream padded;
        padded << std::string(indent, ' ') << std::left << std::setw(18 - indent) << label;
        output << decor.key(padded.str()) << value << '\n';
    };
    output << '\n' << decor.heading("Build info") << '\n';
    field("Smithproxy:", decor.value(sx::status_build::smithproxy_version));
    field("Commit:", decor.muted(sx::status_build::smithproxy_commit));
#ifdef BUILD_RELEASE
    field("Build type:", "Release");
#else
    field("Build type:", "Debug");
#endif
    // Keep optional diagnostics visible without a list of library feature macros.
    std::string options;
#ifdef MEMPOOL_ALL
    options += "MEMPOOL_ALL ";
#endif
#ifdef MEMPOOL_DEBUG
    options += "MEMPOOL_DEBUG ";
#endif
#ifdef USE_PYTHON
    options += "PYTHON ";
#endif
#ifdef USE_EXPERIMENT
    options += "EXPERIMENTAL ";
#endif
    if(!options.empty()) field("Options:", options);

    output << '\n' << decor.heading("Libraries") << '\n';
    output << "  " << decor.key("Socle") << '\n';
    field("Commit:", decor.muted(sx::status_build::socle_commit), 6);
    const auto libraries = sx::dependencies::status();
    const auto& openssl = libraries.at("openssl");
    auto openssl_version = openssl.at("version").get<std::string>();

    if(openssl_version.compare(0, 8, "OpenSSL ") == 0) {
        openssl_version.erase(0, 8);
    }
    field("OpenSSL", openssl_version);
    field("Linkage:", openssl.at("linkage").get<std::string>(), 6);
    field("Built with:", openssl.at("build_version").get<std::string>(), 6);
    bool first_path = true;

    for(const auto* name : {"loaded_library", "crypto_loaded_library"}) {
        const auto path = openssl.at(name).get<std::string>();

        if(!path.empty()) {
            field(first_path ? "Loaded:" : "", path, 6);
            first_path = false;
        }
    }
    field("libpcre2-8", libraries.at("pcre2").at("version").get<std::string>());
    field("ls-qpack", libraries.at("lsqpack").at("version").get<std::string>());
    const auto& ngtcp2 = libraries.at("ngtcp2");

    if(ngtcp2.at("enabled").get<bool>()) {
        field("ngtcp2", ngtcp2.at("version").get<std::string>());
        field("Commit:", decor.muted(ngtcp2.at("commit").get<std::string>()), 6);
        field("Linkage:", ngtcp2.at("linkage").get<std::string>(), 6);
    } else {
        field("ngtcp2", decor.muted("disabled"));
    }
#ifdef USE_UNWIND
    const auto unwind_version = std::to_string(UNW_VERSION_MAJOR) + "." +
        std::to_string(UNW_VERSION_MINOR) + "." + std::to_string(UNW_VERSION_EXTRA);
    field("libunwind", unwind_version);
#else
    field("libunwind", decor.muted("disabled"));
#endif
#ifdef USE_LMHPP
    output << "  " << decor.key("LMHPP") << '\n';
    field("Commit:", decor.muted(sx::status_build::lmhpp_commit), 6);
#else
    field("LMHPP", decor.muted("disabled"));
#endif

    const auto workers = [](const auto& proxies) {
        std::size_t count = 0;
        for(auto const& proxy : proxies) if(proxy) count += proxy->task_count();
        return count;
    };
    auto& smith = SmithProxy::instance();

    output << '\n' << decor.heading("Traffic ingress") << '\n'
           << "  Mode           Protocol   Listeners   Workers\n";
    const auto ingress = [&](std::string_view mode, std::string_view protocol,
                             std::size_t listeners, std::size_t worker_count) {

        output << "  " << std::left << std::setw(15) << mode << std::setw(10) << protocol
               << std::right << std::setw(10) << listeners << std::setw(10) << worker_count << '\n';
    };
    const auto disabled = [&](std::string_view mode) {

        output << "  " << std::left << std::setw(15) << mode << decor.muted("disabled") << '\n';
    };
    const auto acceptors = [&](std::string_view mode, std::string_view protocol, const auto& proxies) {

        ingress(mode, protocol, proxies.size(), workers(proxies));
    };

    if(CfgFactory::get()->accept_tproxy) {
        acceptors("TPROXY", "TCP", smith.plain_proxies);
        acceptors("", "UDP", smith.udp_proxies);
        acceptors("", "TLS", smith.ssl_proxies);
        acceptors("", "DTLS", smith.dtls_proxies);
    } else {
        disabled("TPROXY");
    }
    std::size_t quic_listeners = 0;
    std::size_t quic_workers = 0;
    for(auto const& service : smith.quic_services) {
        if(!service) continue;
        // One worker group per listening socket; every service owns one worker.
        if(service->worker_index() == 0) ++quic_listeners;
        ++quic_workers;
    }
    ingress("QUIC", "UDP", quic_listeners, quic_workers);

    if(CfgFactory::get()->accept_socks) {
        acceptors("SOCKS", "TCP", smith.socks_proxies);
    } else {
        disabled("SOCKS");
    }
    if(CfgFactory::get()->accept_redirect) {
        acceptors("Redirect", "TCP", smith.redir_plain_proxies);
        acceptors("", "UDP", smith.redir_udp_proxies);
        acceptors("", "TLS", smith.redir_ssl_proxies);
    } else {
        disabled("Redirect");
    }
    if(CfgFactory::get()->accept_http_connect) {
        acceptors("HTTP CONNECT", "TCP", smith.http_connect_proxies);
    } else {
        disabled("HTTP CONNECT");
    }

    output << '\n' << decor.heading("Runtime") << '\n';
    field("Uptime:", decor.value(uptime_string(time(nullptr) - smith.ts_sys_started)));
    const unsigned long upload = MitmProxy::total_mtr_up().get();
    const unsigned long download = MitmProxy::total_mtr_down().get();
    const unsigned long total = MitmProxy::total_mtr_up().total() + MitmProxy::total_mtr_down().total();
    field("Upload:", decor.success(number_suffixed(upload * 8) + "bps"));
    field("Download:", decor.success(number_suffixed(download * 8) + "bps"));
    field("Rate window:", "last 60 seconds");
    field("Transferred:", number_suffixed(total) + " bytes");
    field("Total sessions:", std::to_string(MitmProxy::total_sessions().load()));
    if (CfgFactory::board()->version_saved() < CfgFactory::board()->version_current())
        output << "\n" << decor.warning("*** Configuration changes NOT saved ***") << "\n";
    return output.str();
}

std::string render(libconfig::Config& config) {
    char* data = nullptr;
    std::size_t size = 0;
    FILE* stream = ::open_memstream(&data, &size);
    if (!stream) return "error: config print failed";
    config.write(stream);
    if (::fclose(stream) != 0) {
        std::free(data);
        return "error: config print failed";
    }
    std::string result(data, size);
    std::free(data);
    return result;
}

std::string render_engine_config() {
    std::scoped_lock<std::recursive_mutex> lock(CfgFactory::lock());
    auto& engine = CfgFactory::cfg_obj();
    if(!engine.exists("network")) return render(engine);

    // Keep the output split on the same document boundaries as the archive.
    libconfig::Config copy;
    CfgFactory::cfg_clone_setting(copy.getRoot(), engine.getRoot(), -1);
    copy.getRoot().remove("network");
    return render(copy);
}

void append_config_document(
    std::ostringstream& output,
    const std::string_view label,
    const std::string_view filename,
    std::string content) {

    output << "// ===== " << label << " (separate " << filename << ") =====\n";
    output << "// This section is shown together for inspection; keep it in "
           << filename << " when importing configuration.\n";
    output << content;
    if(content.empty() || content.back() != '\n') output << '\n';
    output << '\n';
}

std::string render_section(std::string_view name, int index);

std::string render_all_config_documents() {
    std::ostringstream output;
    append_config_document(output, "engine configuration", "smithproxy.cfg",
                           render_engine_config());
    {
        std::scoped_lock<std::recursive_mutex> lock(CfgFactory::lock());
        if(CfgFactory::cfg_obj().exists("network")) {
            append_config_document(output, "network configuration", "network.cfg",
                                   render_section("network", -1));
        }
    }
    append_config_document(output, "administrator configuration", "admin.cfg",
                           render_admin_config_document());
    append_config_document(output, "GUI configuration", "gui.cfg",
                           render_gui_config_document());
    return output.str();
}

std::string render_current_config(std::string_view path) {
    if (path.empty()) return render_engine_config();
    std::scoped_lock<std::recursive_mutex> lock(CfgFactory::lock());
    try {
        auto& source = CfgFactory::cfg_obj().lookup(std::string(path));
        libconfig::Setting* container = &source;
        int index = -1;
        std::string label = source.getName() ? source.getName() : "current";

        const auto marker = path.rfind(".[");
        if (!source.getName() && marker != std::string_view::npos && path.back() == ']') {
            const auto number = path.substr(marker + 2, path.size() - marker - 3);
            const auto parsed = std::from_chars(number.data(), number.data() + number.size(), index);
            if (parsed.ec != std::errc{} || parsed.ptr != number.data() + number.size()) index = -1;
            container = &CfgFactory::cfg_obj().lookup(std::string(path.substr(0, marker)));
            if (container->getName()) label = container->getName();
        }

        libconfig::Config copy;
#if LIBCONFIGXX_VER_MAJOR >= 1 && LIBCONFIGXX_VER_MINOR < 7
        copy.setOptions(libconfig::Setting::OptionOpenBraceOnSeparateLine);
#else
        copy.setOptions(libconfig::Config::OptionOpenBraceOnSeparateLine);
#endif
        auto& target = copy.getRoot().add(label.c_str(), container->getType());
        CfgFactory::cfg_clone_setting(target, *container, index);
        return render(copy);
    } catch (const libconfig::SettingException&) {
        return "current configuration section no longer exists";
    }
}

std::string render_section(std::string_view name, int index = -1) {
    std::scoped_lock<std::recursive_mutex> lock(CfgFactory::lock());
    const std::string section_name(name);
    if (!CfgFactory::cfg_root().exists(section_name.c_str()))
        return "'" + section_name + "' config section doesn't exist";

    auto& source = CfgFactory::cfg_root().lookup(section_name.c_str());
    if (index >= 0 && (!source.isAggregate() || index >= source.getLength())) return "policy index is out of range";

    libconfig::Config copy;
#if LIBCONFIGXX_VER_MAJOR >= 1 && LIBCONFIGXX_VER_MINOR < 7
    copy.setOptions(libconfig::Setting::OptionOpenBraceOnSeparateLine);
#else
    copy.setOptions(libconfig::Config::OptionOpenBraceOnSeparateLine);
#endif
    auto& target = copy.getRoot().add(source.getName(), source.getType());
    CfgFactory::cfg_clone_setting(target, source, index);
    return render(copy);
}

std::string revision_time(std::int64_t timestamp_us) {
    const auto seconds = static_cast<std::time_t>(timestamp_us / 1'000'000);
    const auto micros = timestamp_us % 1'000'000;
    std::tm time {};
    if(!gmtime_r(&seconds, &time)) return "invalid-time";

    std::ostringstream output;
    output << std::put_time(&time, "%Y-%m-%dT%H:%M:%S")
           << '.' << std::setfill('0') << std::setw(6) << micros << 'Z';
    return output.str();
}

bool has_prefix(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() &&
           std::equal(prefix.begin(), prefix.end(), value.begin());
}

std::vector<libcli2::CompletionItem> revision_ids(const libcli2::Context&, std::string_view prefix) {
    std::vector<libcli2::CompletionItem> result;
    for(auto const& revision: CfgFactory::board()->revision_view().entries) {
        if(has_prefix(revision.id, prefix))
            result.push_back({revision.id, revision.description});
    }
    return result;
}

std::optional<sx::cfg::CfgRevision> find_revision(std::string_view id, bool& ambiguous) {
    ambiguous = false;
    std::optional<sx::cfg::CfgRevision> result;
    for(auto const& revision: CfgFactory::board()->revision_view().entries) {
        if(revision.id == id) return revision;
        if(has_prefix(revision.id, id)) {
            if(result) {
                ambiguous = true;
                return std::nullopt;
            }
            result = revision;
        }
    }
    return result;
}

std::string render_revisions(const libcli2::Decorator& decor) {
    auto const view = CfgFactory::board()->revision_view();
    std::ostringstream output;
    if(view.entries.empty()) return "No configuration revisions recorded.";

    for(auto it = view.entries.rbegin(); it != view.entries.rend(); ++it) {
        const bool current = it->id == view.current_id;
        const bool saved = it->id == view.saved_id;
        output << (current ? decor.success("C") : " ")
               << (saved ? decor.key("S") : " ") << "  "
               << revision_time(it->timestamp_us) << "  "
               << it->id << "  " << it->source << "  " << it->description << '\n';
    }
    output << "C = current, S = saved\n";
    return output.str();
}

std::string render_revision(const sx::cfg::CfgRevision& revision) {
    std::ostringstream output;
    output << "ID:          " << revision.id << '\n'
           << "Parent:      " << (revision.parent_id.empty() ? "<none>" : revision.parent_id) << '\n'
           << "Content SHA: " << revision.content_hash << '\n'
           << "Created:     " << revision_time(revision.timestamp_us) << '\n'
           << "Source:      " << revision.source << '\n'
           << "Description: " << revision.description << "\n\n"
           << revision.snapshot;
    return output.str();
}

void section_command(libcli2::Cli& cli, std::string_view name, std::string_view help) {
    cli.command(std::string("show config ") + std::string(name))
        .reset_definition()
        .help(std::string(help))
        .handler([section = std::string(name)](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_section(section));
            return 0;
        });
}

}  // namespace

void register_smithproxy_cli2_commands(libcli2::Cli& cli, std::string subscriber_id,
                                       std::function<void()> refresh_prompt, std::string administrator) {
    register_smithproxy_cli2_debug(cli);
    register_smithproxy_cli2_test(cli);
    register_diags(cli);

    // Keep diagnostics available when no child exists, including CONNECT-only builds.
    const auto network_command = [&](std::string name, const char* help) {
        cli.command("diag network " + name).reset_definition().help(help)
            .available_if(privileged_exec)
            .handler([name, administrator, subscriber_id](libcli2::Context& context, const libcli2::Invocation&) {
                try {
                    const auto& actor = administrator.empty() ? subscriber_id : administrator;
                    auto text = CfgFactory::get()->diagnose_network(name, actor);
                    context.print(text);
                    return 0;
                } catch(const std::exception& error) {
                    context.print(libcli2::Style::error, error.what());
                    return -1;
                }
            });
    };
    for(const auto& query : sx::networkd::queries) network_command(query.name, query.help);
    network_command("interfaces", "Show Core roles and NetworkD selection");
    network_command("events", "Show recent NetworkD events retained by Core");
    network_command("check", "Check firewall, routing and sysctls without applying changes");
    network_command("reload", "Resubmit the latest committed network configuration");
    network_command("rebuild", "Force replacement of the interception rules");
    network_command("pause", "Suspend interception until resumed");
    network_command("resume", "Restore interception after a pause");
    network_command("stop", "Stop the worker and inhibit automatic recovery");
    network_command("start", "Release the manual stop and apply the committed configuration");
    network_command("restart", "Restart the worker without restarting Core");

    const auto show_status = [](libcli2::Context& context, const libcli2::Invocation&) {
        if (context.mode != "0") {
            const auto* config = static_cast<const ConfigCli2Session*>(context.user_data);
            const auto mounted = config ? config->rendered() : std::nullopt;
            context.print(mounted
                ? *mounted
                : render_current_config(config ? config->path() : std::string{}));
        } else {
            context.print(status_text(context.decor()));
        }
        return 0;
    };
    cli.command("show").reset_definition().help("Show basic information").handler(show_status);
    cli.command("show status")
        .reset_definition()
        .help("Show Smithproxy status")
        .available_if(exec_mode)
        .handler(show_status);

    cli.command("show version")
        .reset_definition()
        .help("Show Smithproxy and linked library versions")
        .available_if(exec_mode)
        .handler(show_status);

    cli.command("show config engine")
        .reset_definition()
        .help("Show the main Smithproxy engine configuration")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_engine_config());
            return 0;
        });

    cli.command("show config admin")
        .reset_definition()
        .help("Show administrator configuration without password material")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_admin_config_document());
            return 0;
        });

    cli.command("show config gui")
        .reset_definition()
        .help("Show GUI and runtime credential configuration")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_gui_config_document());
            return 0;
        });

    cli.command("show config full")
        .reset_definition()
        .help("Show engine, network, administrator and GUI configuration documents")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_all_config_documents());
            return 0;
        });

    cli.command("show config revision")
        .reset_definition()
        .help("List configuration revisions or show one complete snapshot")
        .argument({"id", "Optional revision ID or unique prefix", false, false, revision_ids})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            if(invocation.arguments.empty()) {
                context.print(render_revisions(context.decor()));
                return 0;
            }

            bool ambiguous = false;
            auto revision = find_revision(invocation.arguments.front(), ambiguous);
            if(!revision) {
                context.print(libcli2::Style::error,
                              ambiguous ? "revision ID prefix is ambiguous"
                                        : "configuration revision not found");
                return -1;
            }
            context.print(render_revision(*revision));
            return 0;
        });

    cli.command("show config policy")
        .reset_definition()
        .help("Show policy configuration, optionally one numeric index")
        .argument({"index", "Optional policy index", false, false, {},
                   [](std::string_view value) {
                       int index = -1;
                       const auto parsed = std::from_chars(value.data(), value.data() + value.size(), index);
                       return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && index >= 0;
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            int index = -1;
            if (!invocation.arguments.empty()) {
                const auto& value = invocation.arguments.front();
                const auto parsed = std::from_chars(value.data(), value.data() + value.size(), index);
                if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || index < 0) return -1;
            }
            context.print(render_section("policy", index));
            return 0;
        });

    cli.command("show config objects")
        .reset_definition()
        .help("Show all protocol, port and address objects")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_section("proto_objects"));
            context.print(render_section("port_objects"));
            context.print(render_section("address_objects"));
            return 0;
        });

    cli.command("show config network")
        .reset_definition()
        .help("Show network configuration")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(render_section("network"));
            return 0;
        });

    section_command(cli, "settings", "Show settings configuration");
    section_command(cli, "proto_objects", "Show protocol objects");
    section_command(cli, "port_objects", "Show port objects");
    section_command(cli, "address_objects", "Show address objects");
    section_command(cli, "detection_profiles", "Show detection profiles");
    section_command(cli, "content_profiles", "Show content profiles");
    section_command(cli, "tls_ca", "Show TLS certificate authorities");
    section_command(cli, "tls_profiles", "Show TLS profiles");
    section_command(cli, "ssh_profiles", "Show SSH profiles");
    section_command(cli, "alg_dns_profiles", "Show DNS ALG profiles");
    section_command(cli, "auth_profiles", "Show authentication profiles");
    section_command(cli, "starttls_signatures", "Show STARTTLS signatures");
    section_command(cli, "detection_signatures", "Show detection signatures");
    section_command(cli, "routing", "Show routing configuration");
    section_command(cli, "captures", "Show capture configuration");
#ifdef USE_EXPERIMENT
    section_command(cli, "experiment", "Show experimental configuration");
#endif

    cli.command("show event list")
        .reset_definition()
        .help("Show event list")
        .available_if(exec_mode)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            struct EventRow {
                std::uint64_t id;
                std::string text;
                bool has_detail;
            };
            std::vector<EventRow> rows;
            {
                auto& events = Log::get()->events();
                const auto lock = std::scoped_lock(events.events_lock());
                rows.reserve(events.entries().size());

                for (const auto& [id, event] : events.entries())
                    rows.push_back({id, event, events.event_details().count(id) != 0});
            }

            std::ostringstream output;
            const auto d = context.decor();
            const auto failed_reports = sx::event_log::failed_reports.load();

            if (failed_reports)
                output << "Failed diagnostic reports: " << failed_reports << '\n';

            for (const auto& row : rows)
                output << (row.has_detail ? d.warning("* ") : "  ")
                       << d.key(std::to_string(row.id) + ":") << ' ' << row.text << '\n';
            context.print(output.str());
            return 0;
        });

    cli.command("show event detail")
        .reset_definition()
        .help("Show details for one event")
        .available_if(privileged_exec)
        .argument({"id", "Event identifier", true, false, {}, [](std::string_view value) {
                       unsigned long long id = 0;
                       const auto parsed = std::from_chars(value.data(), value.data() + value.size(), id);
                       return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && id > 0;
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            unsigned long long id = 0;
            const auto& value = invocation.arguments.front();
            std::from_chars(value.data(), value.data() + value.size(), id);
            std::optional<std::string> detail;
            {
                auto& events = Log::get()->events();
                const auto lock = std::scoped_lock(events.events_lock());
                const auto found = events.event_details().find(id);

                if (found != events.event_details().end())
                    detail = found->second;
            }

            if (detail)
                context.print(*detail);
            else
                context.print(libcli2::Style::warning, "no details for this event id " + std::to_string(id));
            return 0;
        });

    cli.command("execute events clear")
        .reset_definition()
        .help("Clear event ring buffer")
        .available_if(privileged)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            Log::get()->events().clear();
            Log::get()->events().insert(CRI, "events cleared by admin");
            context.print(context.decor().success("Events cleared"));
            return 0;
        });

#ifdef USE_LIBSSH
    cli.command("execute ssh host-key regenerate")
        .reset_definition()
        .help("Generate a new administrative SSH server identity")
        .available_if(privileged_exec)
        .confirm(
            "Replace the administrative SSH host key? "
            "Existing clients will see a new identity after restart. [y/N] ")
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            std::string error;
            if(!regenerate_admin_ssh_host_key(error)) {
                context.print(libcli2::Style::error, error);
                return -1;
            }

            context.print(
                context.decor().success(
                    "Administrative SSH host key regenerated. Restart Smithproxy to activate it."));
            Log::get()->events().insert(
                WAR, "administrative SSH host key regenerated; restart required");
            return 0;
        });

    cli.command("execute ssh key list")
        .reset_definition()
        .help("List trusted upstream SSH host keys")
        .available_if(privileged_exec)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            auto const lock = std::scoped_lock(sx::ssh::trusted_hostkeys_mutex());
            auto const lines = read_trusted_keys();
            if (lines.empty()) context.print("No trusted SSH host keys.");
            else {
                std::ostringstream output;
                output << "Trusted SSH host keys (" << sx::ssh::trusted_hostkeys_path << "):\n";
                for (auto const& line : lines) output << "  " << line << '\n';
                context.print(output.str());
            }
            return 0;
        });

    cli.command("execute ssh key add")
        .reset_definition()
        .help("Trust an upstream SSH host key")
        .available_if(privileged_exec)
        .argument({"host", "SSH server hostname or address", true, false, {},
                   [](std::string_view value) {
                       return !value.empty() && value.find_first_of(" \t[]") == std::string_view::npos;
                   }})
        .argument({"port", "SSH server port", true, false, {},
                   [](std::string_view value) { unsigned int port; return parse_port(value, port); }})
        .argument({"key-type", "OpenSSH key type, for example ssh-ed25519", true, false, {},
                   valid_ssh_key_type})
        .argument({"base64-key", "OpenSSH base64 public key", true, false, {},
                   valid_ssh_key_data})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            if (invocation.arguments.size() != 4) return -1;
            unsigned int port = 0;
            if (!parse_port(invocation.arguments[1], port)) return -1;
            auto const host = known_host_name(invocation.arguments[0], port);
            auto const line = host + " " + invocation.arguments[2] + " " + invocation.arguments[3];
            auto const lock = std::scoped_lock(sx::ssh::trusted_hostkeys_mutex());
            auto lines = read_trusted_keys();
            if (std::find(lines.begin(), lines.end(), line) != lines.end()) {
                context.print("SSH host key already trusted: " + host);
                return 0;
            }
            lines.push_back(line);
            std::string error;
            if (!write_trusted_keys(lines, error)) {
                context.print(libcli2::Style::error, error);
                return -1;
            }
            context.print("SSH host key trusted: " + host);
            Log::get()->events().insert(INF, "SSH trusted key added for %s", host.c_str());
            return 0;
        });

    cli.command("execute ssh key remove")
        .reset_definition()
        .help("Remove all trusted SSH keys for one host and port")
        .available_if(privileged_exec)
        .argument({"host", "SSH server hostname or address", true, false, {},
                   [](std::string_view value) {
                       return !value.empty() && value.find_first_of(" \t[]") == std::string_view::npos;
                   }})
        .argument({"port", "SSH server port", true, false, {},
                   [](std::string_view value) { unsigned int port; return parse_port(value, port); }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            if (invocation.arguments.size() != 2) return -1;
            unsigned int port = 0;
            if (!parse_port(invocation.arguments[1], port)) return -1;
            auto const host = known_host_name(invocation.arguments[0], port);
            auto const prefix = host + " ";
            auto const lock = std::scoped_lock(sx::ssh::trusted_hostkeys_mutex());
            auto lines = read_trusted_keys();
            auto const old_size = lines.size();
            lines.erase(std::remove_if(lines.begin(), lines.end(), [&](std::string const& line) {
                return line.rfind(prefix, 0) == 0;
            }), lines.end());
            if (lines.size() == old_size) {
                context.print(libcli2::Style::warning, "No trusted SSH key found for " + host);
                return 0;
            }
            std::string error;
            if (!write_trusted_keys(lines, error)) {
                context.print(libcli2::Style::error, error);
                return -1;
            }
            context.print("SSH trusted keys removed: " + host);
            Log::get()->events().insert(INF, "SSH trusted keys removed for %s", host.c_str());
            return 0;
        });
#endif

    cli.command("execute kb print")
        .reset_definition()
        .help("Print all knowledgebase entries")
        .available_if(privileged)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            std::string dump;
            {
                auto kb = sx::KB::get();
                const auto lock = std::scoped_lock(sx::KB::lock());
                dump = kb->to_json().dump(4);
            }
            context.print(libcli2::Style::heading, "Knowledgebase dump:");
            context.print(dump);
            return 0;
        });

    cli.command("execute kb clear")
        .reset_definition()
        .help("Clear all knowledgebase entries")
        .available_if(privileged)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            std::size_t count = 0;
            {
                auto kb = sx::KB::get();
                const auto lock = std::scoped_lock(sx::KB::lock());
                count = kb->elements.size();
                kb->elements.clear();
            }
            const auto d = context.decor();
            context.print(d.success("Knowledgebase cleared") + " " + d.value(std::to_string(count)) + " entries");
            return 0;
        });

    const auto rotate_pcap = [](libcli2::Context& context, const libcli2::Invocation&) {
        auto& capture = socle::traflog::PcapLog::single_instance();
        {
            const auto lock = std::lock_guard(capture.fs_lock_);
            capture.rotate_now = true;
        }
        context.print("PCAP rotation requested; the shared capture will rotate on its next write.");
        return 0;
    };
    for (const auto* command : {"execute pcap rotate", "execute pcap rollover"}) {
        cli.command(command)
            .reset_definition()
            .help("Request shared PCAP rotation on the next capture write")
            .available_if(privileged_exec)
            .handler(rotate_pcap);
    }

    cli.command("save config")
        .reset_definition()
        .help("Save running configuration")
        .available_if(privileged)
        .argument({"force", "Save even when the input configuration contained errors", false, false, {},
                   [](std::string_view value) { return value == "force"; }})
        .handler([subscriber_id, refresh_prompt](libcli2::Context& context, const libcli2::Invocation& invocation) {
            auto guard = CfgFactory::write_gate()->enter(CfgFactory::lock());
            if(!guard) {
                context.print(context.decor().error(
                    "Configuration is locked by an active commit lease"));
                return -1;
            }
            const bool force = !invocation.arguments.empty();
            if (CfgFactory::LOAD_ERRORS && !force) {
                const auto d = context.decor();
                context.print(d.warning("Warning: configuration loaded only partially") +
                              "; fix it and execute reload, or use " + d.command("save config force") +
                              " to discard invalid parts.");
                return 0;
            }
            std::string application_status;
            const bool result = CfgFactory::get()->save_config(&application_status);
            if (!result) {
                context.print(context.decor().error(std::string(force ? "enforced: " : "") +
                                                    "error writing config file!"));
                return -1;
            }
            CfgFactory::board()->save(subscriber_id);
            CfgFactory::board()->ack_saved(subscriber_id);
            if (refresh_prompt) refresh_prompt();
            context.print(context.decor().success(std::string(force ? "enforced: " : "") +
                                                  "config saved successfully."));
            if(!application_status.empty()) context.print(application_status);
            return 0;
        });

    cli.command("show config archive")
        .reset_definition()
        .help("Show persistent configuration archive inventory")
        .available_if(privileged_exec)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            const auto d = context.decor();
            try {
                const auto info = CfgFactory::get()->archive_info();
                context.print(d.key("Format:") + " " +
                              d.value(info.native ? "CFtar" : "legacy config"));
                if (!info.native) return 0;

                context.print(d.key("Version:") + " " +
                              d.value(std::to_string(info.format_version)));
                context.print(d.key("Entries:") + " " +
                              d.value(std::to_string(info.entries.size())));
                context.print(d.key("Payload bytes:") + " " +
                              d.value(std::to_string(info.payload_size)));
                context.print("");
                context.print(d.heading("Archive entries:"));
                for (const auto& entry : info.entries) {
                    context.print("  " + d.value(entry.path) + "  " +
                                  std::to_string(entry.size) + " bytes" +
                                  (entry.executable ? "  executable" : ""));
                }
                return 0;
            }
            catch (const std::exception& error) {
                context.print(d.error(std::string("Cannot inspect configuration archive: ") +
                                      error.what()));
                return -1;
            }
        });

    for(const bool importing : {false, true}) {
        cli.command(importing ? "maintenance template import" : "maintenance template export")
            .reset_definition()
            .help(importing
                ? "Export first, edit the exported files, then import the directory back. No manual CFtar extraction is needed."
                : "Export current English templates to a new directory for editing")
            .available_if(privileged_exec)
            .argument({"directory", importing ? "Export first, edit the exported files, then import the directory back. No manual CFtar extraction is needed."
                                              : "New writable directory (must not exist)", true, false})
            .handler([importing](libcli2::Context& context, const libcli2::Invocation& call) {
                try {
                    if(importing) {
                        const auto changed = CfgFactory::import_templates(call.arguments.at(0));
                        context.print(context.decor().success(changed == 0
                            ? "Templates unchanged; archive unchanged."
                            : "Imported " + std::to_string(changed) +
                              " templates; previous archive backed up. Restart to activate."));
                    }
                    else {
                        CfgFactory::export_templates(call.arguments.at(0));
                        context.print(context.decor().success("Templates exported under en/. Edit, then import this directory."));
                    }
                    return 0;
                }
                catch(const std::exception& error) {
                    context.print(context.decor().error(std::string("Template transfer failed: ") + error.what()));
                    return -1;
                }
            });
    }

    for(const auto mode : {sx::cfg::TemplateMaintenance::rollback,
                           sx::cfg::TemplateMaintenance::fix_missing}) {
        const bool rollback = mode == sx::cfg::TemplateMaintenance::rollback;
        auto& command = cli.command(rollback ? "maintenance template rollback"
                                             : "maintenance template fix-missing");
        command.reset_definition()
            .help(rollback ? "Restore all shipped templates to built-in defaults"
                           : "Install missing shipped templates without replacing existing content")
            .available_if(privileged_exec)
            .handler([mode](libcli2::Context& context, const libcli2::Invocation&) {
                try {
                    const auto changed = CfgFactory::maintain_templates(mode);
                    context.print(context.decor().success(changed == 0
                        ? "Templates already satisfy the request; archive unchanged."
                        : "Updated " + std::to_string(changed) +
                          " templates; previous archive backed up. Restart to activate."));
                    return 0;
                }
                catch(const std::exception& error) {
                    context.print(context.decor().error(
                        std::string("Template maintenance failed: ") + error.what()));
                    return -1;
                }
            });
        if(rollback) {
            command.confirm("Replace all shipped templates, including custom edits, with built-in defaults? [y/N] ");
        }
    }

    cli.command("execute reload")
        .reset_definition()
        .help("Reload configuration file")
        .available_if(privileged)
        .handler([subscriber_id, refresh_prompt](libcli2::Context& context, const libcli2::Invocation&) {
            auto guard = CfgFactory::write_gate()->enter(CfgFactory::lock());
            if(!guard) {
                context.print(context.decor().error(
                    "Configuration is locked by an active commit lease"));
                return -1;
            }
            const bool loaded = SmithProxy::instance().reload_config();
            if (!loaded) {
                context.print(context.decor().error("Configuration file reload FAILED"));
                return -1;
            }
            auto snapshot = CfgFactory::get()->snapshot();
            if(!snapshot) {
                context.print(context.decor().error(
                    "Configuration reloaded, but its revision snapshot could not be created"));
                return -1;
            }
            CfgFactory::board()->reload(
                subscriber_id, std::move(*snapshot), "reload startup configuration");
            CfgFactory::board()->ack_current(subscriber_id);
            CfgFactory::board()->ack_saved(subscriber_id);
            if (refresh_prompt) refresh_prompt();
            const auto d = context.decor();
            context.print(d.success("Configuration file reloaded") +
                          (CfgFactory::LOAD_ERRORS ? " " + d.warning("(with some errors)") : ""));
            return 0;
        });

    cli.command("execute shutdown")
        .reset_definition()
        .help("Terminate this Smithproxy process gracefully")
        .available_if(privileged)
        .handler([](libcli2::Context& context, const libcli2::Invocation&) {
            context.print(context.decor().error("\n!!! terminating smithproxy !!!"));
            SmithProxy::instance().terminate_flag = true;
            return 0;
        });
}
