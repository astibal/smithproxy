#include <ossl_util.hpp>
#include "proxy/quic/error_stats.hpp"
#include <service/core/session_interfaces.hpp>
/*
    Smithproxy- transparent proxy with SSL inspection capabilities.
    Copyright (c) 2014, Ales Stibal <astib@mag0.net>, All rights reserved.

    Smithproxy is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Smithproxy is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Smithproxy.  If not, see <http://www.gnu.org/licenses/>.

    Linking Smithproxy statically or dynamically with other modules is
    making a combined work based on Smithproxy. Thus, the terms and
    conditions of the GNU General Public License cover the whole combination.

    In addition, as a special exception, the copyright holders of Smithproxy
    give you permission to combine Smithproxy with free software programs
    or libraries that are released under the GNU LGPL and with code
    included in the standard release of OpenSSL under the OpenSSL's license
    (or modified versions of such code, with unchanged license).
    You may copy and distribute such a system following the terms
    of the GNU GPL for Smithproxy and the licenses of the other code
    concerned, provided that you include the source code of that other code
    when and as the GNU GPL requires distribution of source code.

    Note that people who make modified versions of Smithproxy are not
    obligated to grant this special exception for their modified versions;
    it is their choice whether to do so. The GNU General Public License
    gives permission to release a modified version without this exception;
    this exception also makes it possible to release a modified version
    which carries forward this exception.
*/


#include <algorithm>
#include <cstdlib>
#include <cstdarg>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <chrono>
#include <iomanip>
#include <memory>
#include <sstream>
#include <pwd.h>
#include <sys/ioctl.h>
#include <linux/sockios.h>
#include <unistd.h>

#include <biostring.hpp>

#include <log/logger.hpp>
#include <traflog/traflog.hpp>

#include <service/core/smithproxy.hpp>
#include <service/core/sessionlist.hpp>
#include <service/core/ja4_groups.hpp>
#include <service/core/fp_reports.hpp>
#include <service/network_context.hpp>
#include <service/cmd/diag/diag_cmds.hpp>
#include <service/cmd/cmdserver.hpp>
#include <service/admin/access_revocation.hpp>
#include <service/admin/cli_session_registry.hpp>
#include <service/httpd/httpd.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/tpool.hpp>
#include <service/gre_broker.hpp>
#include <service/cli/cli_broker.hpp>
#include <service/api/api_broker.hpp>
#include <service/auth/external_authentication.hpp>
#include <service/cli/ssh_identity.hpp>
#include <service/webhook/webhook_broker.hpp>
#include <service/http/async_request.hpp>
#include <service/http/webhooks.hpp>
#include <inspect/engine/http.hpp>


#include <sslcom.hpp>
#include <sslcertstore.hpp>
#include <privileged_socket.hpp>

#include <proxy/mitmproxy.hpp>
#include <proxy/streamhandler.hpp>
#include <proxy/filters/filterproxy.hpp>
#include <proxy/nbrhood.hpp>

#include <policy/inspectors.hpp>

#include <inspect/sigfactory.hpp>
#include <inspect/sxsignature.hpp>

#include <varmem.hpp>

namespace {

constexpr int CLI_OK = 0;
constexpr int CLI_ERROR = -1;
constexpr int PRIVILEGE_UNPRIVILEGED = 0;
constexpr int PRIVILEGE_PRIVILEGED = 15;
constexpr int MODE_EXEC = 0;

struct DiagCli {
    libcli2::Context& context;
};

using DiagCallback = int (*)(DiagCli*, const char*, char*[], int);

struct DiagNode {
    std::string path;
};

struct DiagRegistry {
    libcli2::Cli& cli;
    std::vector<std::unique_ptr<DiagNode>> nodes;
};

bool begins_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

std::string decorate_diag_output(const libcli2::Context& context, std::string_view text) {
    if (!context.colors_enabled() || text.find('\033') != std::string_view::npos) return std::string(text);
    const auto decor = context.decor();
    std::string result;
    std::size_t begin = 0;
    while (begin <= text.size()) {
        const auto end = text.find('\n', begin);
        const auto line = text.substr(begin, end == std::string_view::npos ? text.size() - begin : end - begin);
        const auto first = line.find_first_not_of(" \t\r");
        const auto last = line.find_last_not_of(" \t\r");
        const auto trimmed = first == std::string_view::npos ? std::string_view{} : line.substr(first, last - first + 1);
        std::string lower(trimmed);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char value) { return static_cast<char>(std::tolower(value)); });

        libcli2::Style style = libcli2::Style::plain;
        if (!trimmed.empty() && trimmed.back() == ':') style = libcli2::Style::heading;
        else if (begins_with(lower, "error") || begins_with(lower, "invalid") || begins_with(lower, "cannot") ||
                 lower.find(" failed") != std::string::npos || lower.find(" unavailable") != std::string::npos ||
                 lower.find(" timed out") != std::string::npos || lower.find(" not found") != std::string::npos)
            style = libcli2::Style::error;
        else if (begins_with(lower, "warning") || lower.find("not available") != std::string::npos ||
                 lower.find("not enabled") != std::string::npos)
            style = libcli2::Style::warning;
        else if (begins_with(lower, "done") || begins_with(lower, "cleared") ||
                 lower.find(" successfully") != std::string::npos)
            style = libcli2::Style::success;

        if (style == libcli2::Style::plain || trimmed.empty()) result.append(line);
        else {
            result.append(line.substr(0, first));
            result.append(decor(style, trimmed));
            result.append(line.substr(last + 1));
        }
        if (end == std::string_view::npos) break;
        result.push_back('\n');
        begin = end + 1;
    }
    return result;
}

int cli_print(DiagCli* cli, const char* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    va_list copy;
    va_copy(copy, arguments);
    const int needed = std::vsnprintf(nullptr, 0, format, copy);
    va_end(copy);
    if (needed < 0) { va_end(arguments); return CLI_ERROR; }
    std::vector<char> buffer(static_cast<std::size_t>(needed) + 1);
    std::vsnprintf(buffer.data(), buffer.size(), format, arguments);
    va_end(arguments);
    cli->context.print(decorate_diag_output(
        cli->context, std::string_view(buffer.data(), static_cast<std::size_t>(needed))));
    return CLI_OK;
}

void debug_cli_params(DiagCli*, const char*, char*[], int) {}
void debug_cli_params(DiagCli*, const char*, const std::vector<std::string>&) {}

std::string effective_user_name(uid_t uid) {
    long buffer_size = ::sysconf(_SC_GETPW_R_SIZE_MAX);
    if(buffer_size < 0) buffer_size = 16384;
    std::vector<char> buffer(static_cast<std::size_t>(buffer_size));
    passwd entry{};
    passwd* result = nullptr;
    const int rc = ::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &result);
    if(rc != 0 || result == nullptr) return "unknown";
    return entry.pw_name;
}

DiagNode* diag_register_command(DiagRegistry* registry, DiagNode* parent, const char* name,
                               DiagCallback callback, int privilege, int mode, const char* help) {
    auto node = std::make_unique<DiagNode>();
    node->path = parent ? parent->path + " " + name : name;
    auto* result = node.get();
    registry->nodes.push_back(std::move(node));
    auto& command = registry->cli.command(result->path).reset_definition().help(help ? help : "")
        .available_if([privilege, mode](const libcli2::Context& context) {
            return context.privilege >= privilege && (mode != MODE_EXEC || context.mode == "0");
        });
    if (callback) {
        command.argument({"arguments", "Optional diagnostic arguments", false, true})
            .handler([callback, path = result->path](libcli2::Context& context, const libcli2::Invocation& invocation) {
                std::vector<char*> arguments;
                arguments.reserve(invocation.arguments.size());
                for (const auto& argument : invocation.arguments)
                    arguments.push_back(const_cast<char*>(argument.c_str()));
                DiagCli cli{context};
                return callback(&cli, path.c_str(), arguments.data(), static_cast<int>(arguments.size()));
            });
    }
    return result;
}

}  // namespace

enum session_list_filter_flags {
    SL_NONE = 0x0000,
    SL_IO_OSBUF_NZ = 0x0001,
    SL_IO_EMPTY = 0x0002,
    SL_IO_ALL = 0x0008,
    SL_ACTIVE = 0x0010,
    SL_NO_NAMES = 0x0020,
    SL_IPS = 0x0040,
    SL_TLS_DETAILS = 0x0100,
    SL_SSH_DETAILS = 0x0200,
};

int cli_diag_proxy_session_list_extra(DiagCli* cli, const char* command,
                                      const std::vector<std::string>& args, int sl_flags);

#ifndef USE_OPENSSL11
int cli_diag_ssl_memcheck_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    std::string out;
    BIO* b_out = BIO_new_string(&out);

    CRYPTO_mem_leaks(b_out);
    cli_print(cli,"OpenSSL memory leaks:\n%s",out.c_str());
    BIO_free(b_out);

    return CLI_OK;
}


int cli_diag_ssl_memcheck_enable(DiagCli *cli, const char *command, char *argv[], int argc) {

    CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_ENABLE);

    return CLI_OK;
}

int cli_diag_ssl_memcheck_disable(DiagCli *cli, const char *command, char *argv[], int argc) {

    CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_DISABLE);

    return CLI_OK;
}
#endif

int cli_diag_ssl_cache_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);



    SSLFactory* store = SSLCom::factory();
    if (!store) {
        cli_print(cli, "TLS certificate store unavailable");
        return CLI_OK;
    }

    auto print_cache_stats = [&](auto& cache) {

        size_t n_cache = 0;
        int n_maxsize = 0;
        bool ver_bundle = store->stats.ca_verify_use_file;
        bool sto_bundle = store->stats.ca_store_use_file;

        {
            auto lc_ = std::scoped_lock(store->lock());

            n_cache = cache.cache().size();
            n_maxsize = cache.max_size();
        }


        cli_print(cli, "'%s' certificate store stats: ", cache.info.c_str());
        cli_print(cli, "    cache size: %zu ", n_cache);
        cli_print(cli, "      max size: %d ", n_maxsize);
        cli_print(cli, "    cert verify from bundle: %d", ver_bundle);
        cli_print(cli, "    cert store from bundle: %d", sto_bundle);
    };

    print_cache_stats(store->cache_mitm());
    print_cache_stats(store->cache_custom());

    return CLI_OK;
}


int cli_diag_ssl_cache_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    auto* store = SSLCom::factory();
    if (!store) {
        cli_print(cli, "TLS certificate store unavailable");
        return CLI_OK;
    }
    bool print_refs = false;

    if(argc > 0) {
        int lev = safe_val(argv[0]);
        if(lev >= 7) {
            print_refs = true;
        }
    }

    auto print_cache_list = [&] (auto& cache) {

        std::stringstream out;
        cli_print(cli,"'%s' certificate store entries: ", cache.info.c_str());

        auto lc_ = std::scoped_lock(store->lock());

        for (auto const& [ fqdn, inner_cache ]: cache.cache()) {
            if (!inner_cache || !inner_cache->ptr()) {
                out << string_format("    %s (empty cache entry)\n", fqdn.c_str());
                continue;
            }
            auto chain = inner_cache->ptr()->entry();

            out << string_format("    %s\n", fqdn.c_str());

            if(print_refs) {
                out << string_format("        : keyptr=0x%x certptr=0x%x, ctxptr=0x%x\n",
                        chain.chain.key,
                        chain.chain.cert,
                        chain.ctx);
            }

#ifndef USE_OPENSSL11
            if(print_refs)
                ss << string_format("            refcounts: key=%d cert=%d\n",ptr->first->references, ptr->second->references);
#endif
        }
        cli_print(cli, "%s", out.str().c_str());
    };


    print_cache_list(store->cache_mitm());
    print_cache_list(store->cache_custom());

    return CLI_OK;
}

int cli_diag_ssl_cache_print(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    SSLFactory *store = SSLCom::factory();
    if (!store) {
        cli_print(cli, "TLS certificate store unavailable");
        return CLI_OK;
    }
    bool print_refs = false;

    if (argc > 0) {
        int lev = safe_val(argv[0]);
        if (lev >= 7) {
            print_refs = true;
        }
    }

    auto print_cache_entries = [&](auto& cache) {

        std::stringstream out;
        cli_print(cli, "'%s' certificate store entries: \n", cache.info.c_str());

        auto lc_ = std::scoped_lock(store->lock());

        for (auto const& [ fqdn, inner_cache ]: cache.cache()) {
            if (!inner_cache || !inner_cache->ptr()) {
                out << "\n--------: " << fqdn << " (empty cache entry)\n";
                continue;
            }
            auto chain = inner_cache->ptr()->entry();

            std::regex reg("\\+san:");
            std::string nice_fqdn = std::regex_replace(fqdn, reg, "\n     san: ");

            out << "\n--------: " << nice_fqdn << "\n";

            if(print_refs) {
                out << string_format("        : keyptr=0x%x certptr=0x%x ctxptr=0x%x\n",
                                    chain.chain.key,
                                    chain.chain.cert,
                                    chain.ctx);
                auto counter = inner_cache->count();
                auto age = inner_cache->age();
                out << string_format("        : access_counter=%d, age=%d\n", counter, age);
            }

            if (chain.chain.cert) out << SSLFactory::print_cert(chain.chain.cert);
            else out << "certificate unavailable";
            out << "\n--------";

            out << "\n\n";
        }

        cli_print(cli, "%s", out.str().c_str());
    };

    print_cache_entries(store->cache_mitm());
    print_cache_entries(store->cache_custom());


    return CLI_OK;
}


int cli_diag_ssl_cache_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    auto* store = SSLCom::factory();
    if (!store) {
        cli_print(cli, "TLS certificate store unavailable");
        return CLI_OK;
    }



    auto erase_cache = [&](auto& cache) {
        std::stringstream out;
        auto lc_ = std::scoped_lock(store->lock());

        for (auto const& [ fqdn, inner_cache ]: cache.cache()) {

            out << string_format("removing    %s\n", fqdn.c_str());

            if(argc > 0) {
                std::string arg1 = argv[0];
                if(arg1 == "7") {
#ifndef USE_OPENSSL11
                    ss << string_format("            refcounts: key=%d cert=%d\n",
                                        ptr->first->references,
                                        ptr->second->references);
#endif
                }
            }
        }
        cache.clear();

        cli_print(cli, "%s", out.str().c_str());
    };

    erase_cache(store->cache_mitm());
    erase_cache(store->cache_custom());

    store->load_custom_certificates();

    return CLI_OK;
}

int cli_diag_ssl_wl_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    cli_print(cli,"\nSSL whitelist:");
    std::string out;

    auto lc_ = std::scoped_lock(MitmProxy::whitelist_verify().getlock());

    for(auto const& [label, entry]: MitmProxy::whitelist_verify().cache()) {
        out += "\n\t" + label;
        if (!entry || !entry->ptr()) {
            out += " (empty cache entry)";
            continue;
        }
        long ttl = entry->ptr()->expired_at() - ::time(nullptr);

        out += string_format(" ttl: %d", ttl);
        if(ttl <= 0) {
            out += " *expired*";
        }
    }

    cli_print(cli,"%s",out.c_str());
    return CLI_OK;
}

int cli_diag_ssl_wl_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    auto lc_ = std::scoped_lock(MitmProxy::whitelist_verify().getlock());

    MitmProxy::whitelist_verify().clear();

    return CLI_OK;
}

void whitelist_add_entry(std::string const& key, unsigned int timeout) {
    auto lc_ = std::scoped_lock(MitmProxy::whitelist_verify().getlock());
    whitelist_verify_entry v;
    MitmProxy::whitelist_verify().set(key, new MitmProxy::whitelist_verify_entry_t(v, timeout));
}

int cli_diag_ssl_wl_insert_fingerprint(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::string fingerprint;
    unsigned int timeout = 600;

    auto args = args_to_vec(argv,argc);
    if(not args.empty()) { fingerprint = args[0]; }
    if (fingerprint.empty()) {
        cli_print(cli, "Usage: diag tls whitelist insert_fingerprint <fingerprint> [timeout]");
        return CLI_ERROR;
    }
    if(args.size() > 1) {
        auto const parsed = sx::mitmproxy::override_ttl_seconds(
            safe_val(args[1], -1));
        if(!parsed) {
            cli_print(cli, "Timeout must be a positive number of seconds");
            return CLI_ERROR;
        }
        timeout = *parsed;
    }

    whitelist_add_entry(fingerprint, timeout);

    return CLI_OK;
}

int cli_diag_ssl_wl_insert_l4(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::string l4key;
    unsigned int timeout = 600;

    auto args = args_to_vec(argv,argc);
    if(not args.empty()) { l4key = args[0]; }
    if (l4key.empty()) {
        cli_print(cli, "Usage: diag tls whitelist insert_l4 <sip:dip:dport> [timeout]");
        return CLI_ERROR;
    }
    if(args.size() > 1) {
        auto const parsed = sx::mitmproxy::override_ttl_seconds(
            safe_val(args[1], -1));
        if(!parsed) {
            cli_print(cli, "Timeout must be a positive number of seconds");
            return CLI_ERROR;
        }
        timeout = *parsed;
    }

    whitelist_add_entry(l4key, timeout);

    return CLI_OK;
}


int cli_diag_ssl_wl_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;

    auto lc_ = std::scoped_lock(MitmProxy::whitelist_verify().getlock());
    {
        auto n_sz_cache = MitmProxy::whitelist_verify().cache().size();
        auto n_max_cache = MitmProxy::whitelist_verify().max_size();
        std::string n_name = MitmProxy::whitelist_verify().c_type();

        out << string_format("'%s' cache stats: \n", n_name.c_str());
        out << string_format("    current size: %d\n", n_sz_cache);
        out << string_format("    maximum size: %d\n", n_max_cache);
    }


    cli_print(cli, "%s", out.str().c_str());

    return CLI_OK;
}

int cli_diag_ssl_crl_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;

    out << "Downloaded CRLs:\n\n";

    {
        auto& fac = SSLFactory::factory();
        auto lc_ = std::scoped_lock(fac.crl_cache().getlock());

        for (auto const& [uri, cache] : fac.crl_cache().cache()) {
            auto cached_result = cache->ptr();

            out << "    " + uri;
            if (cached_result) {
                long ttl = cached_result->expired_at() - ::time(nullptr);
                out << string_format(", ttl=%d", ttl);

                if (ttl <= 0) {
                    out << "  *expired*";
                }
            } else {
                out << ", ttl=?";
            }

            out << "\n";
        }
    }

    cli_print(cli, "\n%s", out.str().c_str());

    return CLI_OK;
}

int cli_diag_ssl_crl_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;

    {
        auto& fac = SSLFactory::factory();
        auto lc_ = std::scoped_lock(fac.crl_cache().getlock());

        auto n_sz_cache = fac.crl_cache().cache().size();
        auto n_max_cache = fac.crl_cache().max_size();
        std::string n_name = fac.crl_cache().c_type();


        out << string_format("'%s' cache stats: ", n_name.c_str());
        out << string_format("    current size: %d \n", n_sz_cache);
        out << string_format("    maximum size: %d \n", n_max_cache);
    }

    cli_print(cli, "\n%s", out.str().c_str());

    return CLI_OK;
}
int cli_diag_ssl_verify_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    mp::vector<std::string> to_delete;
    mp::stringstream what;

    for(int i = 0 ; i < argc ; i++) {
        to_delete.push_back(std::string(argv[i]));
        what << std::string(argv[i]);
    }

    if(to_delete.empty()) {
        what << "*";
    }

    cli_print(cli, "request to clear ocsp cache from: %s", what.str().c_str());
    std::stringstream out;

    auto& fac = SSLFactory::factory();
    auto lc_ = std::scoped_lock(fac.verify_cache().getlock());

    if(to_delete.empty()) {

        auto n_size = fac.verify_cache().cache().size();
        fac.verify_cache().clear();

        cli_print(cli, "erased %zu entries", n_size);

        return CLI_OK;
    }

    mp::vector<std::string> to_delete_keys;

    for(auto const& [ key, cache]: SSLFactory::factory().verify_cache().cache()) {
        for(auto const& del_entry: to_delete)
            if(key.find(del_entry, 0) == 0) {
                to_delete_keys.push_back(key);
            }
    }

    for(auto const& del_entry: to_delete_keys) {
        out << "erasing key: " << del_entry << "\n";
        SSLFactory::factory().verify_cache().erase(del_entry);
    }

    cli_print(cli, "%s", out.str().c_str());

    return CLI_OK;
}


int cli_diag_ssl_verify_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;

    out << "Verify status list:\n\n";

    {
        auto lc_ = std::scoped_lock(SSLFactory::factory().verify_cache().getlock());

        for (auto const& [cn, cache]: SSLFactory::factory().verify_cache().cache()) {

            auto cached_result = cache->ptr();

            if (cached_result) {
                auto ttl = cached_result->expired_at() - ::time(nullptr);
                auto revoked_str = string_format("%s(%d)", cached_result->value().revoked > 0 ? "revoked" : "ok", cached_result->value().revoked );
                out << string_format("    %s, ttl=%d, status=%s", cn.c_str(), ttl, revoked_str.c_str());

                if (ttl <= 0) {
                    out << "  *expired*";
                }
                out << "\n";
            } else {
                out << string_format("    %s, ttl=?\n", cn.c_str());
            }

        }
    }

    cli_print(cli,"\n%s",out.str().c_str());

    return CLI_OK;
}

int cli_diag_ssl_verify_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    {
        auto const& verify_cache = SSLFactory::factory().verify_cache();

        auto lc_ = std::scoped_lock(verify_cache.getlock());

        auto n_sz_cache  = verify_cache.cache().size();
        auto n_max_cache = verify_cache.max_size();
        std::string n_name = verify_cache.c_type();


        out << string_format("'%s' cache stats: \n", n_name.c_str());
        out << string_format("    current size: %d \n", n_sz_cache);
        out << string_format("    maximum size: %d \n", n_max_cache);
    }

    cli_print(cli, "\n%s", out.str().c_str());

    return CLI_OK;
}


static std::string ticket_label(const std::string& key, bool verbose) {
    constexpr std::string_view marker = "|align:";
    constexpr std::size_t digest_length = 64;
    const auto align = key.rfind(marker);
    const bool has_digest = align != std::string::npos && key.size() - align == marker.size() + digest_length;

    const bool shorten = has_digest && !verbose;
    auto label = key.substr(0, shorten ? align : std::string::npos);

    // SOCle's "policy" describes TLS options, not a Smithproxy rule number.
    constexpr std::string_view policy_marker = "|policy:";
    const auto options = label.rfind(policy_marker);

    if(options != std::string::npos) {
        label.replace(options, policy_marker.size(), "|tls_opts:");

        // Account for the four-space indent when wrapping the compact listing.
        if(shorten && label.size() > 76) label.replace(options, 1, "\n        ");
    }

    if(!shorten) return label;

    const auto fingerprint = key.substr(align + marker.size());
    return label + "\n        align: " + string_shorten(fingerprint, 15);
}


int cli_diag_ssl_ticket_list(DiagCli *cli, const char *command, char *argv[], int argc) {


    auto print_session_ticket = [](SSL_SESSION const* ses, std::string_view label, std::stringstream& out, int lev) {
        if (SSL_SESSION_has_ticket(ses)) {
            size_t ticket_len = 0;
            const unsigned char *ticket_ptr = nullptr;

            SSL_SESSION_get0_ticket(ses, &ticket_ptr, &ticket_len);
            auto ticket_copy = raw::temp_clone(ticket_ptr, ticket_len);

            if (ticket_ptr && ticket_len) {

                std::string tick = hex_print(ticket_copy.value, (unsigned int)ticket_len);
                out << string_format("    %s,    ticket", label.data());

                if (lev > 6) {
                    out << string_format(": %s", tick.c_str());
                } else {
                    out << string_format(": %s", string_shorten(tick, 9).c_str());
                }
                return true;
            }
        }
        return false;
    };

    auto print_session_id = [](SSL_SESSION const* ses, std::string_view label, std::stringstream& out, int lev) {

        unsigned int session_id_len = 0;
        const unsigned char *session_id = SSL_SESSION_get_id(ses, &session_id_len);
        auto session_id_copy = raw::temp_clone(session_id, session_id_len);

        if (session_id_len > 0) {
            std::string sessionid = hex_print(session_id_copy.value, session_id_len);
            out << string_format("    %s, sessionid", label.data());

            if(lev > 6) {
                out << string_format(": %s", sessionid.c_str());
            } else {
                out << string_format(": %s", string_shorten(sessionid, 9).c_str());
            }

            return true;
        }

        return false;
    };

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    int lev = 6;
    bool show_all = false;


    if (argc > 0) {
        lev = safe_val(argv[0]);
        if (lev >= 7) {
            show_all = true;
        }
    }
    bool ticket = false;

    auto& fac = SSLFactory::factory();
    auto lc_ = std::scoped_lock(fac.session_cache().getlock());

    out << "SSL ticket/sessionid list:\n\n";

    for (auto const& [ key, session_keys ]: fac.session_cache().cache()) {

        #ifdef USE_OPENSSL11

        if (session_keys && session_keys->ptr() && session_keys->ptr()->ptr) {

            const auto label = ticket_label(key, show_all);
            ticket = print_session_ticket(session_keys->ptr()->ptr, label, out, lev);
            bool printed = ticket;

            if (!ticket || show_all) {
                printed = print_session_id(session_keys->ptr()->ptr, label, out, lev);
            }

            if(printed) {
                out << string_format(", usage cnt: %d", session_keys->ptr()->cnt_loaded.load(std::memory_order_relaxed));
                out << "\n";
            }

        }

        #else
        if (session_keys->ptr->tlsext_ticklen > 0) {
            ticket = true;
            std::string tick = hex_print(session_keys->ptr->tlsext_tick, session_keys->ptr->tlsext_ticklen);
            out += string_format("    %s,    ticket: %s\n",key.c_str(),tick.c_str());
        }

        if(! ticket || showall) {
            if(session_keys->ptr->session_id_length > 0) {
                std::string sessionid = hex_print(session_keys->ptr->session_id, session_keys->ptr->session_id_length);
                out += string_format("    %s, sessionid: %s\n",key.c_str(),sessionid.c_str());
            }
            out += string_format("    usage cnt: %d\n",session_keys->cnt_loaded.load(std::memory_order_relaxed));
        }
        #endif

    }


    cli_print(cli,"\n%s",out.str().c_str());

    return CLI_OK;
}

int cli_diag_ssl_ticket_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    std::size_t n_sz_cache = 0;
    int n_max_cache = 0;
    std::string n_name;


    {
        auto& fac = SSLFactory::factory();
        auto lc_ = std::scoped_lock(fac.session_cache().getlock());

        n_sz_cache = fac.session_cache().cache().size();
        n_max_cache = fac.session_cache().max_size();
        n_name = fac.session_cache().c_type();
    }

    out << string_format("'%s' cache stats: \n", n_name.c_str());
    out << string_format("    current size: %zu \n", n_sz_cache);
    out << string_format("    maximum size: %d \n", n_max_cache);


    cli_print(cli, "%s", out.str().c_str());
    return CLI_OK;
}

int cli_diag_ssl_ticket_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    std::size_t n_sz_cache = 0;

    {
        auto& fac = SSLFactory::factory();
        auto lc_ = std::scoped_lock(fac.session_cache().getlock());

        n_sz_cache = fac.session_cache().cache().size();

        fac.session_cache().clear();
    }


    out << string_format("\n    %zu session data cleared\n", n_sz_cache);


    cli_print(cli, "%s", out.str().c_str());
    return CLI_OK;
}


int cli_diag_ssl_ca_reload(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    cli_print(cli,"Not yet implemented");

    return CLI_OK;
}


int cli_diag_dns_cache_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    {
        auto lc_ = std::scoped_lock(DNS::get_dns_lock());


        out << "\nDNS cache for reporting (not routing): \n";

        for (auto const& [ key, resp ]: DNS::get_dns_cache().cache()) {

            auto response = resp->ptr();
            if (response != nullptr && (! response->answers().empty()) ) {

                long ttl = (response->loaded_at + response->answers().at(0).ttl_) - time(nullptr);
                out << string_format("    %s  -> [ttl:%d]%s\n", key.c_str(), ttl, response->answer_str_A().c_str());
            }
        }
    }

    cli_print(cli, "%s", out.str().c_str());

    return CLI_OK;
}

int cli_diag_dns_cache_stats(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::stringstream out;
    std::size_t cache_size = 0;
    std::size_t routing_size = 0;
    int max_size = 0;

    {
        auto lc_ = std::scoped_lock(DNS::get_dns_lock(), DNS::get_routing_cache().getlock());

        out << "\nDNS cache statistics: \n";
        cache_size = DNS::get_dns_cache().cache().size();
        routing_size = DNS::get_routing_cache().cache().size();
        max_size = DNS::get_dns_cache().max_size();
    }

    out << string_format("  Current size: %5d\n", cache_size);
    out << string_format("  Maximum size: %5d\n", max_size);
    out << string_format("  Routing size: %5d (maximum %d)\n", routing_size, max_size);

    cli_print(cli, "%s", out.str().c_str());
    return CLI_OK;
}

int cli_diag_dns_cache_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    {
        auto lc_ = std::scoped_lock(DNS::get_dns_lock());
        DNS::get_dns_cache().clear();
        DNS::get_routing_cache().clear();
    }

    cli_print(cli,"\nDNS cache cleared.");

    return CLI_OK;
}

int cli_diag_dns_domain_cache_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    cli_print(cli, "\n Domain cache list:");
    std::stringstream out;

    {
        auto lc_ = std::scoped_lock(DNS::get_domain_lock());

        for (auto const& [ domain_main, cache_main ]: DNS::get_domain_cache().cache()) {

            std::string str;

            if (!cache_main || !cache_main->ptr()) {
                out << string_format("\n\t%s: \t(empty cache entry)", domain_main.c_str());
                continue;
            }
            for (auto const& [ domain, cache]: cache_main->ptr()->cache()) {
                str += " " + domain;
            }
            out << string_format("\n\t%s: \t%s", domain_main.c_str(), str.c_str());

        }
    }

    cli_print(cli,"%s",out.str().c_str());

    return CLI_OK;
}

int cli_diag_dns_domain_cache_clear(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    cli_print(cli, "\n Clearing domain cache:");

    {
        auto lc_ = std::scoped_lock(DNS::get_domain_lock());
        DNS::get_domain_cache().clear();
    }

    cli_print(cli," done.");

    return CLI_OK;
}




int cli_diag_writer_stats(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    auto wrt = socle::threadedPoolFileWriter::instance();

    std::stringstream out;

    {
        auto lc_ = std::scoped_lock(wrt->queue_lock());

        out << "Pending ops: " << wrt->queue().size() << "\n";
    }
    {
        auto lc_ = std::scoped_lock(wrt->ofstream_lock());

        out << "Recent (opened files):\n";
        for (auto const& [ fnm, x] : wrt->ofstream_cache().cache()) {
            out << "    " << fnm << "\n";
        }
    }

    out << "PCAP stats: \n";
    out << "current file: written " << traflog::PcapLog::single_instance().stat_bytes_written
        << " quota " << traflog::PcapLog::single_instance().stat_bytes_quota << "\n";

    cli_print(cli, "%s", out.str().c_str());

    return CLI_OK;
}

int cli_diag_capture_status(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    auto const config = CfgFactory::get();
    auto const stats = MitmProxy::capture_diagnostics();
    cli_print(cli,
              "Capture enrichment:\n"
              "  metadata (SXME): %s\n"
              "  statistics (SXST): %s\n"
              "  transport (SXTL): %s\n"
              "  protocol events (SXPP): %s\n"
              "  local capture: %s\n"
              "  remote capture: %s (%s)\n"
              "Blocks written:\n"
              "  SXME: %llu\n"
              "  SXST: %llu\n"
              "  SXTL: %llu\n"
              "  SXPP: %llu\n"
              "TLS snapshots:\n"
              "  L ready: %llu\n"
              "  R ready: %llu\n",
              config->capture_options.metadata ? "enabled" : "disabled",
              config->capture_options.statistics ? "enabled" : "disabled",
              config->capture_options.transport ? "enabled" : "disabled",
              config->capture_options.protocol_events ? "enabled" : "disabled",
              config->capture_local.enabled ? "enabled" : "disabled",
              config->capture_remote.enabled ? "enabled" : "disabled",
              config->capture_remote.gre_format.c_str(),
              static_cast<unsigned long long>(stats.sxme_written),
              static_cast<unsigned long long>(stats.sxst_written),
              static_cast<unsigned long long>(stats.sxtl_written),
              static_cast<unsigned long long>(stats.sxpp_written),
              static_cast<unsigned long long>(stats.tls_left_ready),
              static_cast<unsigned long long>(stats.tls_right_ready));
    return CLI_OK;
}

int cli_diag_capture_schemas(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    return cli_print(cli,
                     "Capture metadata schemas:\n"
                     "  PEN: 67005\n"
                     "  block: 0x00000BAD (PCAPNG copyable Custom Block)\n"
                     "  SXME type=1 version=1 schema=smithproxy.metadata.v1\n"
                     "  SXST type=1 version=1 schema=smithproxy.statistics.v1\n"
                     "  SXTL type=1 version=1 schema=smithproxy.tls.v1\n"
                     "  SXPP type=1 version=2 format=smithproxy.protocol-profile.csv.v2\n");
}

int cli_diag_sys_priv_stats(DiagCli* cli, const char* command, char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    const uid_t uid = ::geteuid();
    const gid_t gid = ::getegid();
    socle::privsep::Stats stats{};
    if(socle::privileged_stats(stats) != 0) {
        const int saved_errno = errno;
        cli_print(cli,
                  "Effective identity:\n"
                  "  user: %s\n"
                  "  uid: %u\n"
                  "  gid: %u\n"
                  "Privileged helper stats unavailable: %s",
                  effective_user_name(uid).c_str(), static_cast<unsigned>(uid),
                  static_cast<unsigned>(gid), string_error(saved_errno).c_str());
        return CLI_ERROR;
    }

    cli_print(cli,
              "Effective identity:\n"
              "  user: %s\n"
              "  uid: %u\n"
              "  gid: %u\n"
              "Privileged helper stats:\n"
              "  ping: %llu\n"
              "  socket: %llu\n"
              "  setsockopt: %llu\n"
              "  bind: %llu\n"
              "  listen: %llu\n"
              "  stats: %llu\n"
              "  unknown_opcode: %llu\n"
              "  total_errors: %llu\n"
              "  operation_errors: %llu\n"
              "  protocol_errors: %llu\n"
              "  transport_errors: %llu\n"
              "  drains: %llu\n"
              "  max_ops_per_drain: %llu",
              effective_user_name(uid).c_str(), static_cast<unsigned>(uid),
              static_cast<unsigned>(gid),
              static_cast<unsigned long long>(stats.ping),
              static_cast<unsigned long long>(stats.socket),
              static_cast<unsigned long long>(stats.setsockopt),
              static_cast<unsigned long long>(stats.bind),
              static_cast<unsigned long long>(stats.listen),
              static_cast<unsigned long long>(stats.stats),
              static_cast<unsigned long long>(stats.unknown_opcode),
              static_cast<unsigned long long>(stats.errors),
              static_cast<unsigned long long>(stats.operation_errors),
              static_cast<unsigned long long>(stats.protocol_errors),
              static_cast<unsigned long long>(stats.transport_errors),
              static_cast<unsigned long long>(stats.drains),
              static_cast<unsigned long long>(stats.max_ops_per_drain));
    return CLI_OK;
}

int cli_diag_sys_netlink_info(DiagCli* cli, const char* command,
                              char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    const auto& monitor = sx::net::NetworkCtx::instance();
    const auto stats = monitor.stats();
    const auto snapshot = monitor.snapshot();
    if(!snapshot) {
        cli_print(cli, "Netlink interface monitor snapshot unavailable");
        return CLI_ERROR;
    }

    const auto ipv4_count = std::count_if(
        snapshot->addresses.begin(), snapshot->addresses.end(),
        [](const sx::net::InterfaceAddress& address) { return address.family == AF_INET; });
    const auto ipv6_count = std::count_if(
        snapshot->addresses.begin(), snapshot->addresses.end(),
        [](const sx::net::InterfaceAddress& address) { return address.family == AF_INET6; });

    std::ostringstream output;
    output << "Netlink interface monitor:\n"
           << "  running: " << (stats.running ? "yes" : "no") << '\n'
           << "  snapshot valid: " << (snapshot->valid ? "yes" : "no") << '\n'
           << sx::net::network_generations_text(*snapshot) << '\n'
           << "  generation: " << snapshot->generation << '\n'
           << "  synchronization attempts: " << stats.synchronization_attempts << '\n'
           << "  synchronization successes: " << stats.synchronization_successes << '\n'
           << "  errors: " << stats.errors << '\n'
           << "  event datagrams: " << stats.event_datagrams << '\n'
           << "  changed event datagrams: " << stats.changed_event_datagrams << '\n'
           << "  interfaces: " << snapshot->interfaces.size() << '\n'
           << "  addresses: " << snapshot->addresses.size()
           << " (IPv4 " << ipv4_count << ", IPv6 " << ipv6_count << ")\n";

    const auto last_error = monitor.last_error();
    if(!last_error.empty()) output << "  last error: " << last_error << '\n';

    output << "  roles valid: " << (snapshot->roles_valid ? "yes" : "no") << '\n';

    output << "\nInterfaces:\n"
           << "  " << std::left << std::setw(7) << "index"
           << std::setw(18) << "interface"
           << std::setw(24) << "role"
           << std::setw(9) << "uplink" << "flags\n";
    for(const auto& interface : snapshot->interfaces) {
        output << "  " << std::left << std::setw(7) << interface.index
               << std::setw(18) << interface.name
               << std::setw(24) << interface.role
               << std::setw(9) << (snapshot->uplinks.count(interface.index) ? "yes" : "no")
               << "0x" << std::hex << interface.flags << std::dec << '\n';
    }
    if(snapshot->interfaces.empty()) {
        output << "  (none)\n";
    }

    output << "\nIP addresses:\n"
           << "  " << std::left << std::setw(7) << "index"
           << std::setw(18) << "interface"
           << std::setw(8) << "family"
           << std::setw(44) << "address/prefix"
           << std::setw(7) << "scope" << "flags\n";

    for(const auto& address : snapshot->addresses) {
        const char* family = address.family == AF_INET ? "IPv4" :
                             address.family == AF_INET6 ? "IPv6" : "other";
        std::ostringstream address_with_prefix;
        address_with_prefix << address.text() << '/'
                            << static_cast<unsigned>(address.prefix_length);
        output << "  " << std::left << std::setw(7) << address.interface_index
               << std::setw(18) << address.interface_name
               << std::setw(8) << family
               << std::setw(44) << address_with_prefix.str()
               << std::setw(7) << static_cast<unsigned>(address.scope)
               << "0x" << std::hex << address.flags << std::dec << '\n';
    }
    if(snapshot->addresses.empty()) output << "  (none)\n";

    cli_print(cli, "%s", output.str().c_str());
    return snapshot->valid ? CLI_OK : CLI_ERROR;
}

int cli_diag_sys_gre_stats(DiagCli* cli, const char* command,
                           char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    using sx::comm::gre::Mode;
    const auto mode = sx::comm::gre::mode();
    const auto local = sx::comm::gre::stats();
    const char* mode_name = mode == Mode::internal ? "internal"
        : mode == Mode::external ? "external" : "disabled";
    std::ostringstream output;
    output << "GRE communication worker:\n"
           << "  mode: " << mode_name << "\n";
    if(mode == Mode::internal) output << "  pid: " << sx::comm::gre::owned_broker_pid() << "\n";
    if(mode == Mode::external) output << "  socket: " << sx::comm::gre::external_path() << "\n";
    output << "  connected: " << (local.connected ? "yes" : "no") << "\n"
           << "  submitted: " << local.submitted << "\n"
           << "  dropped: " << local.dropped << "\n"
           << "  reconnects: " << local.reconnects;

    if(mode == Mode::disabled) {
        cli_print(cli, "%s", output.str().c_str());
        return CLI_OK;
    }

    sx::comm::gre::Stats broker;
    if(sx::comm::gre::broker_stats(broker) != 0) {
        const int saved_errno = errno;
        output << "\nGRE broker stats unavailable: " << string_error(saved_errno);
        cli_print(cli, "%s", output.str().c_str());
        return CLI_ERROR;
    }
    output << "\nGRE broker:\n"
           << "  received: " << broker.received << "\n"
           << "  exported: " << broker.exported << "\n"
           << "  errors: " << broker.errors;
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

void append_stream_broker_stats(std::ostringstream& output,
                                const sx::comm::stream::Stats& stats) {
    output << "  accepted: " << stats.accepted << "\n"
           << "  rejected: " << stats.rejected << "\n"
           << "  core connect errors: " << stats.core_connect_errors << "\n"
           << "  active: " << stats.active << "\n"
           << "  peak active: " << stats.peak_active << "\n"
           << "  completed: " << stats.completed << "\n"
           << "  relay errors: " << stats.relay_errors << "\n"
           << "  bytes to core: " << stats.bytes_to_core << "\n"
           << "  bytes from core: " << stats.bytes_from_core << "\n"
           << "  exceptions.session_storage_failed: " << stats.exceptions.session_storage_failed << "\n"
           << "  exceptions.session_worker_failed: " << stats.exceptions.session_worker_failed << "\n"
           << "  exceptions.session_relay_failed: " << stats.exceptions.session_relay_failed << "\n"
           << "  exceptions.ssh_worker_start_failed: " << stats.exceptions.ssh_worker_start_failed << "\n"
           << "  exceptions.ssh_listener_failed: " << stats.exceptions.ssh_listener_failed << "\n"
           << "  exceptions.plain_listener_failed: " << stats.exceptions.plain_listener_failed << "\n"
           << "  exceptions.broker_monitor_failed: " << stats.exceptions.broker_monitor_failed << "\n"
           << "  exceptions.stats_snapshot_failed: " << stats.exceptions.stats_snapshot_failed << "\n"
           << "  exceptions.ssh_authentication_failed: " << stats.exceptions.ssh_authentication_failed << "\n"
           << "  exceptions.ssh_session_failed: " << stats.exceptions.ssh_session_failed;
}

int cli_diag_sys_cli_stats(DiagCli* cli, const char* command,
                           char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const bool external = sx::comm::cli::uses_external_broker();
    std::ostringstream output;
    output << "CLI communication worker:\n"
           << "  mode: " << (external ? "external" : "internal") << "\n";
    if(external) {
        output << "  socket: " << sx::comm::cli::external_path()
               << "\n  broker stats: unavailable (external process)";
    } else {
        output << "  pid: " << sx::comm::cli::internal_broker_pid() << "\n";
        append_stream_broker_stats(output, sx::comm::cli::stats());
    }
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

const char* yes_no(const bool value) {
    return value ? "yes" : "no";
}

// Render one credential worker without exposing either accepted generation.
void append_runtime_credential_diagnostics(
    std::ostringstream& output,
    const char* name,
    const sx::auth::RuntimeCredentialDiagnostics& diagnostics) {
    output << name << ":\n"
           << "  enabled: " << yes_no(diagnostics.enabled) << "\n"
           << "  worker running: " << yes_no(diagnostics.worker_running) << "\n"
           << "  current path: " << diagnostics.current_path.string() << "\n"
           << "  current generation present: "
           << yes_no(diagnostics.current_present) << "\n"
           << "  previous path: " << diagnostics.previous_path.string() << "\n"
           << "  previous generation present: "
           << yes_no(diagnostics.previous_present) << "\n";
}

int cli_diag_sys_admin_auth_status(DiagCli* cli, const char* command,
                                   char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto diagnostics = sx::auth::external_authentication_diagnostics();

    std::ostringstream output;
    output << "Administrator authentication listener:\n"
           << "  provider running: " << yes_no(diagnostics.provider_running) << "\n"
           << "  socket path: " << diagnostics.socket_path.string() << "\n"
           << "  socket listening: " << yes_no(diagnostics.socket_running) << "\n"
           << "  invalid requests: " << diagnostics.invalid_socket_requests;
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_runtime_credentials_status(DiagCli* cli, const char* command,
                                            char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto diagnostics = sx::auth::external_authentication_diagnostics();

    std::ostringstream output;
    output << "Runtime credential workers:\n"
           << "  provider running: " << yes_no(diagnostics.provider_running) << "\n";
    append_runtime_credential_diagnostics(
        output, "Management API credential", diagnostics.management_api);
    append_runtime_credential_diagnostics(
        output, "Gateway credential", diagnostics.gateway);
    auto rendered = output.str();
    if(!rendered.empty() && rendered.back() == '\n') rendered.pop_back();
    cli_print(cli, "%s", rendered.c_str());
    return CLI_OK;
}

int cli_diag_sys_ssh_status(DiagCli* cli, const char* command,
                            char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto config = CfgFactory::get();
    const auto broker_pid = sx::comm::cli::internal_broker_pid();
    const auto broker_stats = sx::comm::cli::stats();
    const auto effective_port = config->cli_ssh.port_base + config->tenant_index;

    bool host_key_present = false;
    bool host_key_valid = false;
    std::string host_key_error;
    try {
        const auto resource = config->resolve_resource(
            sx::comm::cli::admin_host_key, "");
        host_key_present = resource.is_native();
        host_key_valid = host_key_present &&
            sx::comm::cli::valid_admin_host_key(resource.content());
    }
    catch(const std::exception& error) {
        host_key_error = error.what();
    }

    std::ostringstream output;
    output << "Administrative SSH listener:\n"
           << "  configured: " << yes_no(config->cli_ssh_enabled) << "\n"
           << "  broker mode: "
           << (sx::comm::cli::uses_external_broker() ? "external" : "internal") << "\n"
           << "  broker pid: " << broker_pid << "\n"
           << "  listen address: " << config->cli_ssh.listen_address << "\n"
           << "  effective port: " << effective_port << "\n"
           << "  bind interface: "
           << (config->cli_ssh.bind_interface.empty()
               ? "any" : config->cli_ssh.bind_interface) << "\n"
           << "  host key resource: " << sx::comm::cli::admin_host_key << "\n"
           << "  host key present: " << yes_no(host_key_present) << "\n"
           << "  host key valid: " << yes_no(host_key_valid) << "\n"
           << "  maximum sessions: " << config->cli_ssh.max_sessions << "\n"
           << "  maximum sessions per IP: "
           << config->cli_ssh.max_sessions_per_ip << "\n"
           << "  authentication failures: "
           << broker_stats.exceptions.ssh_authentication_failed << "\n"
           << "  session failures: "
           << broker_stats.exceptions.ssh_session_failed << "\n"
           << "  listener failures: "
           << broker_stats.exceptions.ssh_listener_failed << "\n"
           << "  worker start failures: "
           << broker_stats.exceptions.ssh_worker_start_failed;
    if(!host_key_error.empty()) {
        output << "\n  host key detail: " << host_key_error;
    }
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_ssh_admission(DiagCli* cli, const char* command,
                               char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto admission = sx::comm::cli::stats().ssh_admission;

    std::ostringstream output;
    output << "Administrative SSH admission:\n"
           << "  tracked addresses: " << admission.tracked_addresses << "\n"
           << "  active sessions: " << admission.active_sessions << "\n"
           << "  recent authentication failures: " << admission.recent_failures << "\n"
           << "  total authentication failures: " << admission.total_failures << "\n"
           << "  bans started: " << admission.bans_started << "\n"
           << "  connections rejected by ban: " << admission.banned_rejections << "\n"
           << "  terminal input violations: " << admission.terminal_violations << "\n"
           << "  active bans: " << admission.bans.size();
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_ssh_ban_list(DiagCli* cli, const char* command,
                              char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto bans = sx::comm::cli::stats().ssh_admission.bans;

    std::ostringstream output;
    output << "Administrative SSH bans:\n";
    for(const auto& ban : bans) {
        output << "  address=" << ban.address
               << " remaining=" << ban.remaining_seconds << "s\n";
    }
    if(bans.empty()) output << "  none\n";

    auto rendered = output.str();
    if(!rendered.empty() && rendered.back() == '\n') rendered.pop_back();
    cli_print(cli, "%s", rendered.c_str());
    return CLI_OK;
}

int cli_diag_admin_status(DiagCli* cli, const char* command,
                          char* argv[], int argc) {
    // Summarize identities and live access without exposing any credential.
    debug_cli_params(cli, command, argv, argc);
    const auto administrators = CfgFactory::administrator_config().administrators();
    const auto http_sessions = sx::webserver::HttpSessions::administrator_sessions();
    const auto cli_sessions = sx::admin::administrator_cli_sessions();

    const auto config = CfgFactory::get();
    const bool pam_group_configured = !config->admin_group.empty();
    const bool http_pam_enabled = sx::webserver::HttpSessions::pam_login_enabled();

    const auto enabled = std::count_if(
        administrators.begin(), administrators.end(),
        [](const auto& administrator) { return administrator.enabled; });

    std::ostringstream output;
    output << "Administrator subsystem:\n";
    output << "  configured administrators: " << administrators.size() << "\n";
    output << "  enabled administrators: " << enabled << "\n";
    output << "  PAM administrator group configured: "
           << yes_no(pam_group_configured) << "\n";
    output << "  HTTP PAM login enabled: "
           << yes_no(http_pam_enabled) << "\n";
    output << "  HTTP sessions: " << http_sessions.size() << "\n";
    output << "  CLI/SSH sessions: " << cli_sessions.size();

    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_admin_list(DiagCli* cli, const char* command,
                        char* argv[], int argc) {
    // List durable accounts only. PAM membership remains OS-owned and cannot
    // be enumerated reliably by the proxy.
    debug_cli_params(cli, command, argv, argc);
    const auto administrators = CfgFactory::administrator_config().administrators();

    std::ostringstream output;
    output << "Configured administrators:\n";
    for(const auto& administrator : administrators) {
        output << "  name=" << administrator.name
               << " enabled=" << yes_no(administrator.enabled)
               << " ssh_password_authentication=" << yes_no(administrator.password_authentication)
               << " ssh_authorized_keys=" << administrator.authorized_keys.size() << "\n";
    }
    if(administrators.empty()) output << "  none (PAM access may still be available)\n";

    auto rendered = output.str();
    if(!rendered.empty() && rendered.back() == '\n') rendered.pop_back();
    cli_print(cli, "%s", rendered.c_str());
    return CLI_OK;
}

// Render the closed transport enum used by administrator session diagnostics.
const char* administrator_cli_transport_name(
    const sx::comm::cli::Transport transport) {
    if(transport == sx::comm::cli::Transport::ssh) return "ssh";
    if(transport == sx::comm::cli::Transport::gui) return "gui";
    if(transport == sx::comm::cli::Transport::local) return "local";
    return "console";
}

// Return diagnostic fallback text without allocating a replacement string.
std::string_view diagnostic_value_or(
    const std::string& value,
    const std::string_view fallback) {
    if(value.empty()) return fallback;
    return value;
}

int cli_diag_admin_session_list(DiagCli* cli, const char* command,
                                char* argv[], int argc) {
    // Merge HTTP and command-line views into one administrator-oriented list.
    debug_cli_params(cli, command, argv, argc);
    const auto now = std::chrono::system_clock::now();
    const auto now_seconds = std::chrono::duration_cast<std::chrono::seconds>(
        now.time_since_epoch()).count();
    const auto http_sessions = sx::webserver::HttpSessions::administrator_sessions();
    const auto cli_sessions = sx::admin::administrator_cli_sessions();

    std::ostringstream output;
    output << "Administrator sessions:\n";
    for(const auto& session : http_sessions) {
        const auto expires_in = std::max<std::int64_t>(
            0,
            session.expires_at_unix_seconds - now_seconds);

        output << "  HTTP  administrator=" << session.administrator;
        output << " principal=" << session.principal;
        output << " method=" << session.authentication_method;
        output << " managed=" << yes_no(session.managed);
        output << " expires-in=" << expires_in << "s\n";
    }

    for(const auto& session : cli_sessions) {
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(
            now - session.connected_at).count();
        const auto transport = administrator_cli_transport_name(session.transport);
        const auto broker = diagnostic_value_or(session.broker, "unknown");
        const auto source = diagnostic_value_or(session.source, "local");
        const auto nonnegative_age = std::max<std::int64_t>(0, age);

        output << "  CLI   administrator=" << session.administrator;
        output << " transport=" << transport;
        output << " broker=" << broker;
        output << " source=" << source;
        output << " age=" << nonnegative_age << "s\n";
    }

    if(http_sessions.empty() && cli_sessions.empty()) output << "  none\n";

    auto rendered = output.str();
    if(!rendered.empty() && rendered.back() == '\n') rendered.pop_back();
    cli_print(cli, "%s", rendered.c_str());
    return CLI_OK;
}

int cli_diag_sys_api_stats(DiagCli* cli, const char* command,
                           char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const bool external = sx::comm::api::uses_external_broker();
    const auto pid = sx::comm::api::internal_broker_pid();
    std::ostringstream output;
    output << "API communication worker:\n";
    if(external) {
        output << "  mode: external\n"
               << "  socket: " << sx::comm::api::external_path()
               << "\n  broker stats: unavailable (external process)";
    } else if(pid > 0) {
        output << "  mode: internal\n  pid: " << pid << "\n";
        append_stream_broker_stats(output, sx::comm::api::stats());
    } else {
        output << "  mode: disabled";
    }
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_webhook_stats(DiagCli* cli, const char* command,
                               char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto stats = sx::http::webhooks::webhook_diagnostics();
    const auto inflight = stats.accepted >= stats.completed
        ? stats.accepted - stats.completed : 0;
    const auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    const auto age = [now_ms](std::uint64_t timestamp) -> std::string {
        if(timestamp == 0) return "never";
        return std::to_string(now_ms >= timestamp ? now_ms - timestamp : 0) + " ms ago";
    };
    const auto append_timing = [](std::ostringstream& stream, char const* name,
                                  sx::http::webhooks::timing_diagnostics_snapshot const& timing) {
        stream << "  " << name << " ms (" << timing.samples << " samples): last "
               << timing.last_ms << ", avg " << timing.average_ms
               << ", median " << timing.median_ms << ", p95 " << timing.p95_ms
               << ", min " << timing.min_ms << ", max " << timing.max_ms << "\n";
    };
    std::ostringstream output;
    output << "Webhook communication worker:\n";
    if(sx::comm::webhook::enabled()) {
        output << "  mode: external\n"
               << "  socket: " << sx::comm::webhook::transport_path() << "\n"
               << "  broker stats: unavailable (external process)\n";
    } else {
        output << "  mode: direct\n";
    }
    output << "  enabled: " << (stats.enabled ? "yes" : "no") << "\n"
           << "  endpoint: " << (stats.url.empty() ? "<not configured>" : stats.url) << "\n"
           << "  TLS verify: " << (stats.verify_tls ? "yes" : "no") << "\n"
           << "  content protocol: " << (stats.binary_content ? "sxbn-001" : "json-base64") << "\n"
           << "  timeout: " << stats.timeout_seconds << " s\n"
           << "  requests: " << stats.requests
           << " (async " << stats.asynchronous_requests
           << ", waiting " << stats.waiting_requests << ")\n"
           << "  request types: actions " << stats.action_requests
           << ", content " << stats.content_requests << "\n"
           << "  accepted/rejected: " << stats.accepted << "/" << stats.rejected << "\n"
           << "  in flight: " << inflight << "\n"
           << "  completed: " << stats.completed
           << " (ok " << stats.succeeded << ", failed " << stats.failed << ")\n"
           << "  bytes: tx " << stats.request_bytes << ", rx " << stats.response_bytes << "\n"
           << "  worker pool pending/dropped: "
           << sx::http::AsyncRequest::pending_requests.load(std::memory_order_relaxed) << "/"
           << sx::http::AsyncRequest::dropped_requests.load(std::memory_order_relaxed) << "\n"
           << "  last request: " << age(stats.last_request_ms) << "\n"
           << "  last response: " << age(stats.last_response_ms) << "\n"
           << "  last status: " << (stats.last_status ? std::to_string(stats.last_status) : "n/a") << "\n"
           << std::fixed << std::setprecision(3);
    append_timing(output, "total delay", stats.total_delay);
    append_timing(output, "queue delay", stats.queue_delay);
    append_timing(output, "transport delay", stats.transport_delay);
    if(!stats.actions.empty()) {
        output << "  actions:";
        for(auto const& [action, count]: stats.actions) {
            output << " " << action << "=" << count;
        }
        output << "\n";
    }
    if(!stats.last_error.empty()) output << "  last error: " << stats.last_error;
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_sift_stats(DiagCli* cli, const char* command,
                            char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    const auto stats = sx::http::webhooks::sift_diagnostics();
    const auto inflight = stats.accepted >= stats.completed
        ? stats.accepted - stats.completed : 0;
    const auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    const auto age = [now_ms](std::uint64_t timestamp) -> std::string {
        if(timestamp == 0) return "never";
        return std::to_string(now_ms >= timestamp ? now_ms - timestamp : 0) + " ms ago";
    };
    std::ostringstream output;
    output << "Sift communication worker:\n";
    if(sx::comm::sift::enabled()) {
        output << "  mode: external\n"
               << "  socket: " << sx::comm::sift::transport_path() << "\n";
    } else {
        output << "  mode: direct\n";
    }
    output << "  enabled: " << (stats.enabled ? "yes" : "no") << "\n"
           << "  endpoint: " << (stats.url.empty() ? "<not configured>" : stats.url) << "\n"
           << "  timeout: " << stats.timeout_seconds << " s\n"
           << "  requests: " << stats.requests
           << " (content " << stats.content_requests
           << ", lifecycle " << stats.action_requests << ")\n"
           << "  accepted/rejected: " << stats.accepted << "/" << stats.rejected << "\n"
           << "  in flight: " << inflight << "\n"
           << "  completed: " << stats.completed
           << " (ok " << stats.succeeded << ", failed " << stats.failed << ")\n"
           << "  bytes: tx " << stats.request_bytes << ", rx " << stats.response_bytes << "\n"
           << "  last request: " << age(stats.last_request_ms) << "\n"
           << "  last response: " << age(stats.last_response_ms) << "\n"
           << "  last status: " << (stats.last_status ? std::to_string(stats.last_status) : "n/a") << "\n"
           << std::fixed << std::setprecision(3)
           << "  RTT ms: last " << stats.rtt_last_ms
           << ", avg " << stats.rtt_average_ms
           << ", min " << stats.rtt_min_ms
           << ", max " << stats.rtt_max_ms;
    if(!stats.last_error.empty()) output << "\n  last error: " << stats.last_error;
    output << '\n' << sx::http::webhooks::sift_service_diagnostics();
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_sys_sift_lored_stats(DiagCli* cli, const char* command,
                                char* argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    std::ostringstream output;
    {
        auto lock = std::scoped_lock(CfgFactory::lock());
        auto const& settings = CfgFactory::get()->settings_webhook;
        output << "LoreD request policy in Smithproxy:\n"
               << "  Sift enabled: " << (settings.sift ? "yes" : "no") << '\n'
               << "  mode: " << settings.sift_lored_mode << '\n'
               << "  include_url: " << (settings.sift_lored_include_url ? "yes" : "no") << '\n';
    }
    output << sx::http::webhooks::sift_service_diagnostics(true);
    cli_print(cli, "%s", output.str().c_str());
    return CLI_OK;
}

int cli_diag_mem_buffers_stats(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);

    cli_print(cli,"Memory buffers stats: ");
    cli_print(cli,"memory alloc   bytes: %lld",buffer::alloc_bytes);
    cli_print(cli,"memory free    bytes: %lld",buffer::free_bytes);
    cli_print(cli,"memory current bytes: %lld",buffer::alloc_bytes-buffer::free_bytes);
    cli_print(cli,"\nmemory alloc   counter: %lld",buffer::alloc_count);
    cli_print(cli,"memory free    counter: %lld",buffer::free_count);
    cli_print(cli,"memory current counter: %lld",buffer::alloc_count-buffer::free_count);


    if (buffer::use_pool) {

        {
            {
                auto stat_acq = memPool::pool().stats.acq.load();
                auto stat_acq_size = memPool::pool().stats.acq_size.load();
                auto stat_ret = memPool::pool().stats.ret.load();
                auto stat_ret_size = memPool::pool().stats.ret_size.load();

                cli_print(cli, "\nMemory pool API stats:");
                cli_print(cli, "acquires: %lld/%lldB", stat_acq, stat_acq_size);
                cli_print(cli, "releases: %lld/%lldB", stat_ret, stat_ret_size);
                cli_print(cli, "active->: %lld/%s", stat_acq - stat_ret,
                                                    number_suffixed(stat_acq_size - stat_ret_size).c_str());
            }


            cli_print(cli, "\nNon-API allocations:");
            cli_print(cli, "mp_allocs: %lld", mp_stats::get().stat_mempool_alloc.load());
            cli_print(cli, "mp_reallocs: %lld", mp_stats::get().stat_mempool_realloc.load());
            cli_print(cli, "mp_frees: %lld", mp_stats::get().stat_mempool_free.load());
            cli_print(cli, "mp_realloc cache miss: %lld", mp_stats::get().stat_mempool_realloc_miss.load());
            cli_print(cli, "mp_realloc fitting returns: %lld", mp_stats::get().stat_mempool_realloc_fitting.load());
            cli_print(cli, "mp_free cache miss: %lld", mp_stats::get().stat_mempool_free_miss.load());
        }

        cli_print(cli," ");
        cli_print(cli, "API allocations above limits:");
        {
            cli_print(cli, "      allocations: %lld/%lldB", memPool::pool().stats.heap_alloc.load(), memPool::pool().stats.heap_alloc_size.load());
            cli_print(cli, "         releases: %lld/%lldB", memPool::pool().stats.out_free.load(), memPool::pool().stats.out_free_size.load());
            cli_print(cli, "\nrelease pool miss: %lld/%lldB", memPool::pool().stats.out_pool_miss.load(),
                      memPool::pool().stats.out_pool_miss_size.load());

            cli_print(cli, "\nPool capacities (available/limits):");

            for(auto const* buck: memPool::pool().get_buckets()) {
                cli_print(cli, "%5luB pool size: %lu/%lu", static_cast<unsigned long>(buck->chunk_size()),
                                                            static_cast<unsigned long>(buck->size()),
                                                            static_cast<unsigned long>(buck->total_count()));
            }
        }



    }

#ifdef SOCLE_MEM_PROFILE
    if(argc > 0) {

        std::string arg1(argv[0]);
        if(arg1 == "?") {
            cli_print(cli,"buffers        print all still allocated buffers' traces");
            cli_print(cli,"buffers_all    print all buffers' traces, including properly freed");
            cli_print(cli,"clear          remove all buffer tracking entries");
            return CLI_OK;
        }

        bool b = false;
        bool ba = false;
        bool clr = false;

        if(arg1 == "buffers") { b = true; }
        if(arg1 == "buffers_all") { b = true; ba = true; }
        if(arg1 == "clear") { clr = true; }

        if(b) {
            cli_print(cli,"\nExtra memory traces: ");
            buffer::alloc_map_lock();
            for( auto it = buffer::alloc_map.begin(); it != buffer::alloc_map.end(); ++it) {
                std::string bt = it->first;
                int& counter = it->second;

                if(counter > 0 || ba) {
                    cli_print(cli,"\nActive trace: %d references %s",counter,bt.c_str());
                }
            }
            buffer::alloc_map_unlock();
        }
        else if (clr) {
            buffer::alloc_bytes = 0;
            buffer::free_bytes = 0;
            buffer::alloc_count = 0;
            buffer::free_count = 0;
            cli_print(cli,"buffer usage counters reset.");

            int n = buffer::alloc_map.size();
            buffer::counter_clear_bt();
            cli_print(cli,"%d entries from buffer tracker database deleted.",n);
        }
    }

#endif
    return CLI_OK;
}


int cli_diag_mem_udp_stats(DiagCli *cli, const char *command, char **argv, int argc) {

    debug_cli_params(cli, command, argv, argc);

    cli_print(cli,"UDP Statistics:\n");
    {
        {
            auto udpc = UDPCom::datagram_com_static();
            auto lc_ = std::scoped_lock(udpc->lock);
            cli_print(cli, "Embryonic entries:    %zd", udpc->datagrams_received.size());
            cli_print(cli, "Embryonic inset sz:   %zd", udpc->in_virt_set.size());
        }

        {
            auto lc_ = std::scoped_lock(UDPCom::ConnectionsCache::lock);
            cli_print(cli, "Connect cache size:   %zd", UDPCom::ConnectionsCache::cache.size());
        }
    }

    return CLI_OK;


}

int cli_diag_mem_trace_mark (DiagCli *cli, const char *command, char **argv, int argc) {

    debug_cli_params(cli, command, argv, argc);

#ifdef MEMPOOL_DEBUG

    std::scoped_lock<std::mutex> l(mpdata::trace_lock());

    for (auto& it: mpdata::trace_map()) {
        it.second.mark = 1;
    }


#else

    cli_print(cli, "memory tracing not enabled.");
#endif

    return CLI_OK;
}


#ifdef MEMPOOL_ALL

// template specializations for MEMPOOL_ALL + MEMPOOL_DEBUG debugs - it's tricky - we MUST use ::malloc and ::free,
// because strings and maps will alloc and trigger deadlock

template <typename K, typename V>
using unordered_map_malloc = std::unordered_map<K, V, std::hash<K>, std::equal_to<>, mp::malloc::allocator<std::pair<const K, V>>>;

template <typename K, typename V, class H>
using  unordered_map_malloc_h = std::unordered_map<K, V, H, std::equal_to<>, mp::malloc::allocator<std::pair<const K, V>>>;

template <typename K, typename V>
using  map_malloc_h = std::map<K, V, std::less<>, mp::malloc::allocator<std::pair<const K, V>>>;

#endif


int cli_diag_mem_trace_list (DiagCli *cli, const char *command, char **argv, int argc) {

    debug_cli_params(cli, command, argv, argc);

#ifdef MEMPOOL_DEBUG
    int n = 100;
    uint32_t filter = 0;

    try {
        if (argc > 0) {
            n = std::stoi(std::string(argv[0]));
        }

    } catch (const std::exception& e) {
        cli_print(cli, "invalid argument: %s", argv[0]);
        return CLI_OK;
    }


    if(mem_chunk::trace_enabled)
    {
        struct bt_stat {
            bt_stat() = default;
            bt_stat(bt_stat const&) = default;
            bt_stat& operator=(bt_stat const&) = default;

            unsigned long long counter;
            unsigned long long size;

            bool operator<(bt_stat const& b) const {
                return counter < b.counter;
            }
        };

        struct bt_stat_hash {
            std::size_t operator()(const bt_stat &v) {
                return std::hash<unsigned long long>()(v.counter) ^ std::hash<unsigned long long>()(v.size);
            }
        };

#ifdef MEMPOOL_ALL
        using used_string_type = mp::malloc::string;
        using used_hashmap1 = unordered_map_malloc_h<mp::malloc::string, bt_stat, mp::malloc::hash>;
        using used_hashmap2 = map_malloc_h<bt_stat, used_string_type>;
#else
        using used_string_type = std::string;
        using used_hashmap1 = std::unordered_map<std::string, bt_stat>;
        using used_hashmap2 = std::map<bt_stat, used_string_type>;
#endif
        used_hashmap1 occ;
        {
            std::scoped_lock<std::mutex> l(mpdata::trace_lock());

            for (auto const& mem: mpdata::trace_map()) {
                auto mch = mem.second;
                if ( (!mch.in_pool) && mch.mark == filter) {
                    used_string_type k;

                    //k = mch.str_trace();
                    k.resize((size_t)(sizeof(void*))*mch.trace_size);
                    ::memcpy((void*)k.data(), mch.trace, (size_t)(sizeof(void*))*mch.trace_size);


                    auto i = occ.find(k);
                    if (i != occ.end()) {

                        occ[k].counter++;
                        occ[k].size += mch.capacity;
                    } else {
                        occ[k] =  { .counter = 1, .size = mch.capacity } ;
                    }
                }
            }

            cli_print(cli, "Allocation traces: processed %ld used mempool entries", mpdata::trace_map().size());
        }
        cli_print(cli, "Allocation traces: parsed %ld unique entries.", occ.size());

        used_hashmap2 ordered;
        for(auto [ bt, bt_stat ]: occ) {
            ordered[bt_stat] = bt;
        }

        cli_print(cli, "\nAllocation traces (top-%d):", n);

        auto i = ordered.rbegin();
        while(i != ordered.rend() && n > 0) {
            mem_chunk_t m;

            memcpy(&m.trace, i->second.data(), i->second.size());
            m.trace_size = static_cast<int>(i->second.size()/sizeof(void*));

            cli_print(cli, "\nNumber of traces: %lld [%lldB]\n%s", i->first.counter, i->first.size , m.str_trace().c_str());
            ++i;
            --n;
        }
    };


#else
    cli_print(cli, "memory tracing not enabled.");

#endif
    return CLI_OK;
}



int cli_diag_proxy_session_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    int flags = SL_NONE;
    std::vector<std::string> args;

    for (int i = 0; i < argc; ++i) {
        std::string arg = argv[i];

        if(arg == "active") flags = flag_set<int>(flags, SL_ACTIVE);
        else if(arg == "tls") flags = flag_set<int>(flags, SL_TLS_DETAILS);
        else if(arg == "io")  { flags = flag_set<int>(flags, SL_IO_EMPTY); flags = flag_set<int>(flags, SL_IO_OSBUF_NZ); }
        else if(arg == "io-all")  {
            flags = flag_set<int>(flags, SL_IO_EMPTY);
            flags = flag_set<int>(flags, SL_IO_OSBUF_NZ);
            flags = flag_set<int>(flags, SL_IO_ALL);
        }
        else if(arg == "nonames")  flags = flag_set<int>(flags, SL_NO_NAMES);
        else if(arg == "ips")  flags = flag_set<int>(flags, SL_IPS);
        else if(arg == "ssh")  flags = flag_set<int>(flags, SL_SSH_DETAILS);
        else {
            args.emplace_back(arg);
        }
    }

    return cli_diag_proxy_session_list_extra(cli, command, args, flags);
}

template<class Decor>
static std::string session_inspection_suffix(
    Decor const& decor, std::string_view protocol,
    std::vector<std::string> const& filters,
    std::vector<std::string> const& sift,
    std::vector<std::string> const& lored) {
    std::string result;
    if (!protocol.empty()) result += " (" + decor.muted(std::string(protocol)) + ")";
    for (const auto& filter : filters) result += " " + decor.warning("!" + filter);
    auto append = [&](const char* label, auto const& values) {
        if (values.empty()) return;
        result += " " + decor.muted(std::string("[") + label + ":");
        for (std::size_t i = 0; i < values.size(); ++i) {
            if (i != 0) result += decor.muted(",");
            result += decor.muted(values[i]);
        }
        result += decor.muted("]");
    };
    append("sift", sift);
    append("lored", lored);
    return result;
}

static void print_quic_tls(DiagCli* cli, const char* label,
                           sx::quic::tls_snapshot const& tls,
                           std::string const& alpn,
                           int verbosity) {
    if (!tls.available) {
        cli_print(cli, "  %s: TLS over QUIC, handshake %s%s", label,
                  tls.handshake_status(), tls.ended ? " (session ended)" : "");
        return;
    }
    if (tls.established) {
        cli_print(cli, "  %s: version: %s, cipher: %s, resumed/ticket: %d/%d",
                  label, tls.version.c_str(), tls.cipher.c_str(),
                  tls.resumed, tls.has_ticket);
        if (tls.has_ticket)
            cli_print(cli, "    ticket_hint: %lus", tls.ticket_lifetime_hint);
    } else {
        cli_print(cli, "  %s: TLS over QUIC, handshake %s", label, tls.handshake_status());
    }
    if (tls.ended)
        cli_print(cli, "    transport: draining (last TLS snapshot)");
    // SSL_VERIFY_NONE with X509_V_OK is not evidence of peer verification.
    if (!tls.verify_peer)
        cli_print(cli, "    verify: disabled");
    else if (!tls.established && tls.verify_result == X509_V_OK)
        cli_print(cli, "    verify: %s", tls.ended ? "not completed" : "pending");
    else
        cli_print(cli, "    verify: %s", tls.verify_error.c_str());
    cli_print(cli, "    sni: %s", tls.server_name.empty() ? "-" : tls.server_name.c_str());
    cli_print(cli, "    alpn: %s", alpn.empty() ? "-" : alpn.c_str());
    if (verbosity >= iDUM) {
        cli_print(cli, "    TLS state: %s", tls.state.c_str());
        cli_print(cli, "    verify result: %ld", tls.verify_result);
    }
}

static void print_quic_sessions(DiagCli* cli, int flags, bool listener_summary, int verbosity,
                                SessionList::text_renderer renderer = {}) {

    // QUIC snapshots describe the transport, not an SSLCom or TCP OS buffer.
    // Keep protocol-specific filters honest rather than inventing those fields.
    if (flag_check<int>(flags, SL_SSH_DETAILS)) return;
    if ((flags & (SL_IO_EMPTY | SL_IO_OSBUF_NZ)) &&
       !flag_check<int>(flags, SL_IO_ALL)) return;

    const bool transport_details = listener_summary || verbosity >= iDIA ||
                                   flag_check<int>(flags, SL_IO_ALL);
    const bool tls_details = listener_summary || verbosity >= iDEB ||
                             flag_check<int>(flags, SL_TLS_DETAILS);

    const auto decor = cli->context.decor();
    auto const& services = SmithProxy::instance().quic_services;
    std::size_t total = 0;
    for (std::size_t listener = 0; listener < services.size(); ++listener) {
        auto const& service = services[listener];
        auto const sessions = service->session_diagnostics();
        sx::quic::listener_service::session_details stream_details;
        if (verbosity >= iDIA && renderer) {
            auto pending = service->request_session_details(renderer);
            if (pending.wait_for(std::chrono::seconds(5)) == std::future_status::ready) {
                try {
                    stream_details = pending.get();
                }
                catch (const std::exception& error) {
                    ++sx::quic::stats.errors.cli_stream_details_exception;
                    cli->context.print(decor.error(std::string("QUIC stream details: ") + error.what()));
                }
            } else {
                ++sx::quic::stats.errors.cli_stream_details_timeout;
                cli->context.print(decor.error("QUIC stream details timed out"));
            }
        }

        if (listener_summary) {
            auto const counters = service->diagnostics();
            cli_print(cli, "QUIC listener[%zu]: udp/%s:%u, sessions: %zu, accepted: %llu, completed: %llu",
                      listener, service->address_family() == AF_INET6 ? "[::]" : "0.0.0.0",
                      service->bound_port(), sessions.size(),
                      static_cast<unsigned long long>(counters.accepted_sessions),
                      static_cast<unsigned long long>(counters.completed_sessions));
            cli_print(cli, "  worker: %zu/%zu, receiver queue drops: %llu",
                      service->worker_index() + 1, service->worker_count(),
                      static_cast<unsigned long long>(service->dropped_datagrams()));
            cli_print(cli, "  A socket receive buffer: requested=%d, actual=%d bytes (shared by workers)",
                      service->receive_buffer_requested(), service->receive_buffer());
        }

        for (auto const& session : sessions) {
            if (flag_check<int>(flags, SL_ACTIVE) &&
                session.stream_summary.upload_bps + session.stream_summary.download_bps == 0) continue;

            auto target = "quic_" + session.target;
            if (!flag_check<int>(flags, SL_NO_NAMES) && !session.server_name.empty()) {
                const auto port = session.target.rfind(':');
                target = (verbosity > iINF ? "[sni]" : "") + session.server_name;
                if (flag_check<int>(flags, SL_IPS)) {
                    target += "(" + session.target.substr(0, port) + ")";
                }
                if (port != std::string::npos) target += session.target.substr(port);
            }

            const auto alpn = session.downstream_alpn.empty() ? "quic" : session.downstream_alpn;
            std::string policies;
            for (const auto policy : session.stream_summary.policies) {
                if (!policies.empty()) policies += ',';
                policies += std::to_string(policy);
            }
            if (policies.empty()) policies = "-";

            const auto& traffic = session.stream_summary;
            const auto rates = number_suffixed(traffic.upload_bps) + "/" +
                               number_suffixed(traffic.download_bps) + "bps";
            const auto speed = !traffic.traffic_available ? "n/a"
                             : (traffic.upload_bps == 0 && traffic.download_bps == 0) ? "--" : rates;
            auto title_text = string_format("MitM|l:<quic_%s> <+> r:<%s> policy: %s ",
                session.client.c_str(), target.c_str(), policies.c_str());
            if (verbosity > iINF) title_text += "\n    ";
            title_text += "speed up/dw: " + speed;
            if (traffic.traffic_available) {
                title_text += ", transferred up/dw: " + number_suffixed(traffic.upload_bytes) +
                              "/" + number_suffixed(traffic.download_bytes) + "B";
            }
            if (verbosity > iINF) {
                for (const auto policy : traffic.policies) {
                    title_text += MitmProxy::policy_diagnostics(policy);
                }
            }
            auto title = decor.command(title_text) + session_inspection_suffix(
                decor, alpn, traffic.filters, session.sift_classifications,
                traffic.lored_classifications);
            cli->context.print(title);

            if (session.local_replacement) {
                cli_print(cli, "    TLS replacement: local HTTP/3 warning page; origin forwarding blocked (%lluB local I/O)",
                          static_cast<unsigned long long>(session.replacement_bytes));
            }

            if (tls_details) {
                print_quic_tls(cli, "Left ", session.downstream_tls,
                               session.downstream_alpn, verbosity);
                print_quic_tls(cli, "Right", session.upstream_tls,
                               session.upstream_alpn, verbosity);
            }

            if (const auto found = stream_details.find(session.id); found != stream_details.end()) {
                for (const auto& text : found->second) {
                    cli_print(cli, "%s", text.c_str());
                }
            }

            if (transport_details) {
                cli_print(cli, "    session: listener: %zu  id: %llu  state: %s  age: %llums  idle: %llums",
                          listener, static_cast<unsigned long long>(session.id), session.state.c_str(),
                          static_cast<unsigned long long>(session.age_ms),
                          static_cast<unsigned long long>(session.idle_ms));
                cli_print(cli, "    handshake phase: %s%s%s", session.handshake_phase.c_str(),
                          session.end_reason.empty() ? "" : "  ended: ", session.end_reason.c_str());
                cli_print(cli, "    streams: %zu  queued: %zuB  forwarded: %lluB  rejected: %zu",
                          session.streams, session.queued_bytes,
                          static_cast<unsigned long long>(session.forwarded_bytes),
                          session.stream_limit_rejections);
                cli_print(cli, "    ALPN: downstream=%s upstream=%s",
                          session.downstream_alpn.empty() ? "-" : session.downstream_alpn.c_str(),
                          session.upstream_alpn.empty() ? "-" : session.upstream_alpn.c_str());
            }
            if (verbosity >= iDEB) {
                cli_print(cli, "    transport: QUIC/UDP  client: %s  target: %s",
                          session.client.c_str(), session.target.c_str());
            }
        }
        total += sessions.size();
    }
    // Process-wide counters belong after the session listing, not beside a
    // particular connection. Do not print an empty errors heading.
    if (listener_summary || verbosity >= iDIA) {
        bool heading = false;
        sx::quic::stats.errors.visit([&](char const* name, std::uint64_t count) {
            if (!count) return;
            if (!heading) {
                cli_print(cli, "\nQUIC global counters since process start (not session-specific):");
                heading = true;
            }
            cli_print(cli, "  %s: %llu", name, static_cast<unsigned long long>(count));
        });
    }
    if (listener_summary) {
        if (services.empty()) cli_print(cli, "No QUIC listeners configured.");
        cli_print(cli, "QUIC sessions total: %zu", total);
    }
}


int cli_diag_proxy_quic_list(DiagCli* cli, [[maybe_unused]] const char *command,
                             [[maybe_unused]] char *argv[], [[maybe_unused]] int argc) {

    print_quic_sessions(cli, SL_NONE, true, iINF);
    return CLI_OK;
}


int cli_diag_proxy_tls_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    return cli_diag_proxy_session_list_extra(cli, command, args_to_vec(argv, argc), SL_TLS_DETAILS);
}

int cli_diag_proxy_ssh_list(DiagCli *cli, const char *command, char *argv[], int argc) {
    debug_cli_params(cli, command, argv, argc);
    auto args = args_to_vec(argv, argc);
    if (args.empty()) args.emplace_back(std::to_string(iDEB));
    return cli_diag_proxy_session_list_extra(cli, command, args, SL_SSH_DETAILS);
}

int cli_diag_proxy_list_active(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    return cli_diag_proxy_session_list_extra(cli, command, args_to_vec(argv, argc), SL_ACTIVE);
}


int cli_diag_proxy_session_io_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    int f = 0;
    flag_set<int>(&f, SL_IO_OSBUF_NZ);
    flag_set<int>(&f, SL_IO_EMPTY);

    return cli_diag_proxy_session_list_extra(cli, command, args_to_vec(argv, argc), f);
}

int cli_diag_proxy_list_nonames(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    return cli_diag_proxy_session_list_extra(cli, command, args_to_vec(argv, argc), SL_NO_NAMES);
}


void print_queue_stats(std::stringstream &ss, int verbosity, MitmHostCX *cx, const char *sm,
                             const char *bg) {
    int in_pending = 0;
    int out_pending = 0;

    buffer::size_type in_buf;
    buffer::size_type out_buf;

    buffer::size_type in_cap;
    buffer::size_type out_cap;

    if (!cx || !cx->readbuf() || !cx->writebuf()) {
        ss << "     " << sm << "_buffers: unavailable\n";
        return;
    }
    if (cx->real_socket() > 0) {
        ::ioctl(cx->socket(), SIOCINQ, &in_pending);
        ::ioctl(cx->socket(), SIOCOUTQ, &out_pending);
    }
    in_buf = cx->readbuf()->size();
    in_cap  = cx->readbuf()->capacity();

    out_buf = cx->writebuf()->size();
    out_cap  = cx->writebuf()->capacity();

    if (dynamic_cast<sx::multiflow::MFFlowCom*>(cx->com())) {
        ss << "     " << sm << "_os_recv-q: n/a " << sm << "_os_send-q: n/a\n";
    } else {
        ss << "     " << sm << "_os_recv-q: " << in_pending << " " << sm << "_os_send-q: "
           << out_pending << "\n";
    }
    ss << "     " << sm << "_sx_recv-q[" << in_cap << "]: " << in_buf << " " << sm << "_sx_send-q[" << out_cap << "]: " << out_buf
       << "\n";

    // fun stuff
    if(verbosity >= EXT and in_buf) {
        ss << "     " << bg << " current read buffer: \n" << hex_dump(cx->readbuf(), 6) << "\n";
    }
}


auto get_io_info(MitmHostCX* lf, MitmHostCX* rg, int sl_flags) {

    bool do_print = false;
    std::string prefix;
    std::string suffix;

    bool do_all = flag_check<int>(sl_flags, SL_IO_ALL);

    if (flag_check<int>(sl_flags, SL_IO_OSBUF_NZ) or do_all) {

        unsigned int l_in_pending = 0;
        unsigned int l_out_pending = 0;
        unsigned int r_out_pending = 0;
        unsigned int r_in_pending = 0;

        if (lf && lf->real_socket() > 0) {
            ::ioctl(lf->socket(), SIOCINQ, &l_in_pending);
            ::ioctl(lf->socket(), SIOCOUTQ, &l_out_pending);
        }
        if (rg && rg->real_socket() > 0) {
            ::ioctl(rg->socket(), SIOCINQ, &r_in_pending);
            ::ioctl(rg->socket(), SIOCOUTQ, &r_out_pending);
        }

        suffix += " i/o: ";

        if (l_in_pending + l_out_pending + r_in_pending + r_out_pending != 0) {

            suffix += "sio-";

            if (l_in_pending) { suffix += string_format("-Li(%d)", l_in_pending); }
            if (l_out_pending) { suffix += string_format("-Lo(%d)", l_out_pending); }
            if (r_in_pending) { suffix += string_format("-Ri(%d)", r_in_pending); }
            if (r_out_pending) { suffix += string_format("-Ro(%d)", r_out_pending); }


            suffix += " ";

            do_print = true;
        } else {
            suffix += "sio-ok ";
        }

        if (lf && rg) {
            if (lf->meter_read_bytes != rg->meter_write_bytes) {
                suffix += string_format("L(%d)->R ", lf->meter_read_bytes - rg->meter_write_bytes);
                do_print = true;
            }

            if (lf->meter_write_bytes != rg->meter_read_bytes) {
                suffix += string_format("R(%d)->L ", rg->meter_read_bytes - lf->meter_write_bytes);
                do_print = true;
            }
        }

        if (lf && lf->writebuf() && (!lf->writebuf()->empty())) {
            suffix += string_format("LWrBuf(%d) ", lf->writebuf()->size());
            do_print = true;
        }

        if (rg && rg->writebuf() && (!rg->writebuf()->empty())) {
            suffix += string_format("RWrBuf(%d) ", rg->writebuf()->size());
            do_print = true;

        }
    }

    if (flag_check<int>(sl_flags, SL_IO_EMPTY) or do_all) {

        int both = 0;
        std::string loc_pr;

        if (lf && (lf->meter_read_bytes == 0 || lf->meter_write_bytes == 0)) {
            loc_pr += "L-no-transfer ";

            both++;
            do_print = true;
        }

        if (rg && (rg->meter_read_bytes == 0 || rg->meter_write_bytes == 0)) {
            loc_pr += "R-no-transfer ";

            both++;
            do_print = true;
        }

        if (both > 1)
            loc_pr = "no-transfer ";

        if (both > 0)
            suffix += loc_pr;
    }

    if(flag_check<int>(sl_flags, SL_IO_ALL)) {
        if(not do_print)
            suffix += "proxy-ok";
        do_print = true;
    }

    return std::make_tuple(do_print, prefix, suffix);
}



auto get_tls_info(MitmHostCX const* lf, MitmHostCX const* rg, int sl_flags, int verbosity) {

    bool do_print = false;
    std::string prefix;
    std::string suffix;

    if (flag_check<int>(sl_flags, SL_TLS_DETAILS)) {
        std::stringstream tls_ss;

        std::vector<std::pair<std::string, SSLCom *>> tup;
        if (lf)
            tup.emplace_back("Left ", dynamic_cast<SSLCom *>(lf->com()));
        if (rg)
            tup.emplace_back("Right", dynamic_cast<SSLCom *>(rg->com()));

        for (auto const&[label, com]: tup) {

            if (com && not com->opt.bypass) {
                auto ssl = com->get_SSL();

                auto session = socle::ossl::session_details(ssl);

                if (session) {
                    auto const& cipher_str = session->cipher;
                    auto has_ticket = session->has_ticket;
                    auto lifetime_hint = session->ticket_lifetime_hint;
                    auto const& tls_ver = session->transport_version;
                    bool tls_rsm = (com->target_cert() == nullptr);

                    tls_ss << "\n  " << label << ": version: " << tls_ver << ", cipher: ";
                    tls_ss << cipher_str;
#ifdef USE_OPENSSL300
                    auto ktls_r = BIO_get_ktls_recv(SSL_get_rbio(ssl));
                    auto ktls_w = BIO_get_ktls_send(SSL_get_wbio(ssl));
                    tls_ss << " ktls: r:" << ktls_r << "/w:" << ktls_w;
#endif
                    tls_ss << ", resumed/ticket: "
                           << tls_rsm << "/" << has_ticket;
                    if (has_ticket) {
                        tls_ss << " , ticket_hint: " << lifetime_hint << "s";
                    }

                    if (!com->is_server()) {
                        tls_ss << "\n    verify(" << SSLCom::verify_origin_str(com->verify_origin())
                               << "): "
                               << MitmProxy::verify_flag_string(com->verify_get());

                        if (!com->verify_extended_info().empty()) {
                            for (auto const &ei: com->verify_extended_info()) {
                                tls_ss << "\n    verify: "
                                       << MitmProxy::verify_flag_string_extended(ei);
                            }
                        }
                    }

                    auto sni = socle::ossl::server_name(ssl);
                    if (sni) {
                        tls_ss << "\n    sni: " << *sni;

                        if (lf) {
                            auto *app = lf->engine().application_data.get();
                            auto http_app = dynamic_cast<sx::engine::http::app_HttpRequest *>(app);
                            if (http_app) {

                                if (!http_app->http_data.host.empty()) {
                                    if (*sni == http_app->http_data.host) {
                                        tls_ss << " -> http host ok";
                                    } else {
                                        tls_ss << " -> http host DOESN'T MATCH";
                                    }
                                }

                                if (verbosity > iINF) {
                                    tls_ss << "\n  http host: " << http_app->http_data.host;
                                }
                            }
                        }
                    }

                    if (not com->alpn().empty()) {
                        tls_ss << "\n    alpn: " << com->alpn();
                    }

                    auto scts = SSL_get0_peer_scts(ssl);
                    int scts_len = sk_SCT_num(scts);
                    tls_ss << "\n    sct: " << scts_len << " entries";

                    if (scts_len > 0 and verbosity > iDIA) {
                        auto* connection_context = SSL_get_SSL_CTX(ssl);
                        const CTLOG_STORE *log_store = connection_context
                                                           ? SSL_CTX_get0_ctlog_store(connection_context)
                                                           : nullptr;

                        for (int i = 0; i < scts_len; i++) {
                            auto sct = sk_SCT_value(scts, i);

                            unsigned char *sct_logid{};
                            std::size_t sct_logid_len = 0;

                            sct_logid_len = SCT_get0_log_id(sct, &sct_logid);
                            if (sct_logid_len > 0)
                                tls_ss << "\n        sct log." << i << ": "
                                       << hex_print(sct_logid, sct_logid_len);
                            auto val_stat = SCT_get_validation_status(sct);
                            tls_ss << "\n        sct log." << i << ": "
                                   << socle::com::ssl::SCT_validation_status_str(val_stat);

                            BioMemory bm;
                            SCT_print(sct, bm, 4, log_store);
                            auto v_of_s = string_split(bm.str(), '\n');
                            for (auto const &s: v_of_s) {
                                tls_ss << "\n        sct log." << i << ": " << s;
                            }
                        }
                    }
                }
                else {
                    tls_ss << "\n  " << label << ": tls, but no info";
                }
            } else {
                tls_ss << "\n  " << label << ": not a TLS session";
                if (com && com->opt.bypass)
                    tls_ss << " (bypassed)";
            }
        }
        tls_ss << "\n";
        do_print = true;
        suffix += tls_ss.str();

    }
    return std::make_tuple(do_print, prefix, suffix);
}



auto replace_proxy_title_target(std::string const &title, MitmHostCX const* right_cx, int verbosity, int sl_flags) {

    auto scom = dynamic_cast<SSLCom *>(right_cx->com());
    if (scom) {
        std::stringstream replacement;

        std::string tgt = (scom->get_sni().empty() ? scom->shortname() + "_" +
                                                     right_cx->host()
                                                   : scom->get_sni());
        replacement << "$1" << (verbosity > iINF ? "[sni]" : "") << tgt;

        // add IP only if sni was filled in
        if(flag_check<int>(sl_flags, SL_IPS) and not scom->get_sni().empty()) {
            replacement << '(' << right_cx->host() << ')';
        }

        replacement << ":" << right_cx->port();

        auto rmatch = std::regex("(r:[^_]+)ssli_[0-9a-fA-F:.]+");

        return std::regex_replace(title, rmatch, replacement.str());

    } else {
        return title;
    }
}

auto get_proxy_title(MitmProxy* proxy, int sl_flags, int verbosity) {

    if (flag_check<int>(sl_flags, SL_NO_NAMES)) {
        return proxy->to_string(verbosity);
    } else {
        if (auto const* rg = proxy->first_right(); rg) {
            return replace_proxy_title_target(proxy->to_string(verbosity), rg, verbosity, sl_flags);
        } else {
            return proxy->to_string(verbosity);
        }
    }
}


// Unidirectional streams carry control/QPACK data (or extension data), not
// an HTTP request/response pair. The type is already retained by the observer.
void print_http_unidirectional(std::ostream& out, nlohmann::json const& stream) {
    const bool from_server = (stream.at("id").get<std::uint64_t>() & 1U) != 0;
    auto const& detail = stream.at(from_server ? "response" : "request");
    out << "          " << (from_server ? "server -> client" : "client -> server") << ": ";
    if (!detail.contains("stream_type")) {
        out << "type pending";
    } else {
        const auto type = detail.at("stream_type").get<std::uint64_t>();
        switch (type) {
            case 0: out << "control"; break;
            case 1: out << "push"; break;
            case 2: out << "QPACK encoder"; break;
            case 3: out << "QPACK decoder"; break;
            default: out << "extension/unknown type " << type; break;
        }
    }
    out << ", " << (detail.value("ended", false) ? "ended" : "open");
    if (detail.contains("reset_error")) out << ", reset=" << detail.at("reset_error");
    if (detail.contains("metadata_limit")) out << ", limit=" << detail.at("metadata_limit").dump();
    // Real decoder failures remain visible; pending/opaque are normal here.
    auto const& decode = detail.at("decode");
    const auto state = decode.value("state", std::string{});
    if (state == "invalid" || state == "limited" || state == "blocked") {
        out << ", decode=" << state;
        if (!decode.value("reason", std::string{}).empty()) out << " (" << decode.at("reason").dump() << ")";
    }
    out << "\n";
}

void print_http_decode(std::ostream& out, nlohmann::json const& decode) {
    out << " decode=" << decode.at("state").get<std::string>()
        << " encoding=" << (decode.value("encoding_known", false) ? "known" : "unknown");
    if (!decode.value("reason", std::string{}).empty()) out << " reason=" << decode.at("reason").dump();
}

// All values are escaped by JSON serialization, including control bytes in
// peer-supplied headers. This is a presentation of retained state only.
void print_http_diagnostics(std::ostream& out, nlohmann::json const& http, int verbosity) {
    out << "\n    HTTP protocol: " << http.at("protocol").dump()
        << ", views: " << (http.at("split").get<bool>() ? "client/server" : "shared") << "\n";
    if (http.contains("fork_error")) out << "      fork error: " << http.at("fork_error").dump() << "\n";
    for (auto const& [name, view] : http.at("views").items()) {
        out << "      " << name << ":\n";
        if (view.contains("current") && !view.at("current").empty()) {
            auto const& current = view.at("current");
            out << "        current:";
            for (auto const* field : {"method", "url"}) {
                if (current.contains(field)) out << " " << current.at(field).dump();
            }
            out << "\n";
            if (verbosity >= iDEB) {
                for (auto const& [field, value] : current.items()) {
                    if (field != "method" && field != "url") out << "        " << field << ": " << value.dump() << "\n";
                }
            }
        }
        if (view.contains("connection_invalid")) {
            out << "        connection invalid: " << view.at("connection_invalid") << "\n";
        }
        if (!view.contains("streams")) continue;
        for (auto const& stream : view.at("streams")) {
            out << "        stream " << stream.at("id");
            if (stream.contains("kind")) out << " (" << stream.at("kind").get<std::string>() << ")";
            out << "\n";
            if (stream.value("kind", std::string{}) == "unidirectional") {
                print_http_unidirectional(out, stream);
                continue;
            }
            for (auto const* direction : {"request", "response"}) {
                auto const& detail = stream.at(direction);
                out << "          " << direction << ":";
                for (auto const* field : {"ended", "invalid", "body_bytes", "flow_window", "reset_error"}) {
                    if (detail.contains(field)) out << " " << field << "=" << detail.at(field).dump();
                }
                if (detail.contains("decode")) print_http_decode(out, detail.at("decode"));
                out << "\n";
                auto print_fields = [&](nlohmann::json const& fields) {
                    for (auto const& field : fields) {
                        auto const header = field.at(0).is_string() ? field.at(0).get<std::string>() : std::string{};
                        if (verbosity >= iDEB || header == ":method" || header == ":authority" ||
                            header == "host" || header == ":path" || header == ":status") {
                            out << "            " << field.at(0).dump() << ": " << field.at(1).dump() << "\n";
                        }
                    }
                };
                if (detail.contains("headers")) print_fields(detail.at("headers"));
                if (detail.contains("header_sections")) {
                    std::size_t index = 0;
                    for (auto const& section : detail.at("header_sections")) {
                        out << "            header section " << index++ << ":\n";
                        print_fields(section);
                    }
                }
            }
        }
    }
}


auto get_more_info(MitmProxy const* curr_proxy, MitmHostCX* lf, MitmHostCX* rg, int verbosity) {

    std::stringstream info_ss;

    if (verbosity >= DEB && curr_proxy) {
        info_ss << "    session: age: " << curr_proxy->age() << "s";
    }

    if (verbosity > INF) {

        if (curr_proxy && curr_proxy->stream_handler()) {
            auto const details = curr_proxy->stream_handler()->diagnostics();
            if (!details.empty()) info_ss << "\n    stream: " << details << "\n";
        }

        if (lf) {
            if (verbosity > INF) info_ss << "\n    ";

            if( curr_proxy and not curr_proxy->filters_.empty()) {
                info_ss << "\n    Filters:";
                for(auto& [ name, filter_ptr ]: curr_proxy->filters_) {
                    if(filter_ptr) {
                        if(filter_ptr->update_states()) {
                            info_ss << "\n        " << name << ": " << filter_ptr->to_string(verbosity);
                        }
                        else {
                            info_ss << "\n        " << name << ": invalid state";
                        }
                    }
                }
            }
            if (lf->engine().signature) {

                auto mysig = std::dynamic_pointer_cast<MyDuplexFlowMatch>(lf->engine().signature);
                if (mysig) {
                    info_ss << "\n    L7_engine: " << mysig->sig_engine;
                    info_ss << "\n    L7_signature: " << mysig->name() << ", group: "
                            << mysig->sig_group;
                } else {
                    info_ss << "\n    L7_engine: unknown signature type";
                }
            } else {
                info_ss << "\n    L7_signature: none";
            }

            if (curr_proxy) {
                if (auto http = curr_proxy->http_diagnostics(); !http.empty()) {
                    print_http_diagnostics(info_ss, http, verbosity);
                }
                // Preserve the detailed H3 decoder/replay counters at the
                // highest verbosity; normal diagnostics use the common view.
                if (verbosity >= iEXT) {
                    if (auto h3 = curr_proxy->protocol_diagnostics(); !h3.empty()) {
                        info_ss << "\n    H3: " << h3.dump() << "\n";
                    }
                }
            }
            if (lf->engine().application_data) {
                auto const app = lf->engine().application_data;
                std::string desc = app->to_string(verbosity);
                if (verbosity < DEB && desc.size() > 120) {
                    desc = desc.substr(0, 117);
                    desc += "...";
                }
                info_ss << "\n    L7_params: " << desc << "\n";

                if(verbosity > DIA and not app->properties().empty()) {
                    info_ss << "\n    L7_props:\n";
                    for(auto const& prop: app->properties()) {
                        info_ss << "        L7_props: '" << prop.first << "':'" << prop.second << "'\n";
                    }
                }

                // try HTTP(s)
                if(auto http_app = std::dynamic_pointer_cast<sx::engine::http::app_HttpRequest>(app); http_app) {

                    if(not http_app->http_data.method.empty()) {
                        info_ss << "\n    L7 http current: " << http_app->http_data.method;
                        info_ss << " "<< http_app->request() << "\n";
                        if(! http_app->http_data.ja4h.empty()) {
                            info_ss << "        ja4h: "<< http_app->http_data.ja4h << "\n";
                            }
                    }
                    std::string prev_hist_req;
                    std::size_t prev_hist_cnt = 0L;

                    for(auto it = http_app->http_history.begin(); it != http_app->http_history.end(); it++ ) {

                        auto const& he = *it;

                        auto tmp = sx::engine::http::app_HttpRequest();
                        tmp.http_data = he;
                        auto cur_req = tmp.request();

                        std::stringstream ss;
                        ss <<  tmp.http_data.method << " " << cur_req;
                        auto cur_hist_req = ss.str();

                        if(cur_hist_req == prev_hist_req and std::next(it)  != http_app->http_history.end()) {
                            prev_hist_cnt++;
                        }
                        else {
                            info_ss << "        L7 http history: ";


                            if(prev_hist_cnt > 0) {
                                info_ss << prev_hist_req;
                                info_ss << " [" << prev_hist_cnt + 1 << "x]";
                            }
                            else {
                                info_ss << cur_hist_req;
                            }
                            info_ss << "\n";
                            if(! it->ja4h.empty()) {
                                info_ss << "            ja4h: "<< it->ja4h << "\n";
                            }

                            prev_hist_req = cur_hist_req;
                            prev_hist_cnt = 0L;
                        }
                    }
                    info_ss << "\n";
                }
            } else {
                info_ss << "\n    L7_params: none\n";
            }



            if (verbosity > INF) {
                long expiry = -1;
                if (curr_proxy->half_holdtimer > 0) {
                    expiry = curr_proxy->half_holdtimer + MitmProxy::half_timeout() - time(nullptr);
                }
                info_ss << "    half_hold: " << expiry << "\n";
            }
        }

        if (verbosity > INF) {
            if(lf && (lf->socket() > 0 || dynamic_cast<sx::multiflow::MFFlowCom*>(lf->com()))) {
                print_queue_stats(info_ss, verbosity, lf, "lf", "Left");
            }
            if(rg && (rg->socket() > 0 || dynamic_cast<sx::multiflow::MFFlowCom*>(rg->com()))) {
                print_queue_stats(info_ss, verbosity, rg, "rg", "Right");
            }
        }
    }

    return info_ss.str();
}


// Collect on each session's owning worker. The shared state also survives a
// timeout, so late workers cannot access a destroyed CLI command stack.
int cli_diag_proxy_session_ja4_clients(DiagCli* cli, const char*, char*[], int) {
    const auto decor = cli->context.decor();
    std::vector<sx::diagnostics::ja4_client> clients;
    try { clients = sx::diagnostics::collect_ja4_clients(); }
    catch (std::exception const& error) {
        cli->context.print(decor.error(error.what()));
        return CLI_OK;
    }
    auto groups = sx::diagnostics::group_ja4_clients(clients);
    cli->context.print(decor.heading("JA4 client matches") + " (" + std::to_string(clients.size())
        + " fingerprinted sessions; overlapping groups, not proof of client identity)");
    if (groups.empty()) cli->context.print("  No shared fingerprints among active sessions.");
    for (auto const& group : groups) {
        const auto label = group.strength == 3 ? "JA4 no-SNI + JA4H"
                         : group.strength == 2 ? "JA4 no-SNI match" : "JA4H match";
        cli->context.print("+-- " + decor.heading(label) + " (" + std::to_string(group.members.size()) + " sessions)");
        if (!group.no_sni.empty()) cli->context.print("|   JA4 no-SNI: " + decor.success(group.no_sni));
        if (!group.http.empty()) cli->context.print("|   JA4H: " + decor.success(group.http));
        for (auto member : group.members) cli->context.print("|   +-- " + clients[member].connection);
    }
    return CLI_OK;
}

// Presentation only: selection, counting and ordering are shared with the API.
static int cli_session_fp_report(DiagCli* cli, std::string const& view, char* argv[], int argc) {
    const auto decor = cli->context.decor();
    const bool accepts_source = view == "client-profile";
    if (argc > (accepts_source ? 2 : 1)) {
        cli->context.print(decor.error("Usage: diag proxy session fp " + view + (accepts_source ? " [source IP|all] [active|neighbor|both]" : " [active|neighbor|both]")));
        return CLI_OK;
    }
    try {
        const std::string source = accepts_source && argc && std::string(argv[0]) != "all" ? argv[0] : "";
        const std::string scope = accepts_source ? (argc > 1 ? argv[1] : "active") : (argc ? argv[0] : "active");
        const auto report = sx::diagnostics::collect_fingerprint_report(view, source, scope);
        cli->context.print(decor.heading("Fingerprint " + view) + " (" +
            (scope == "neighbor" ? "Neighbor history" : std::to_string(report.at("sessions_considered").get<std::size_t>()) + " active sessions") + ")");
        cli->context.print(decor.muted(report.at("note").get<std::string>()));
        if (report.at("groups").empty() && report.at("neighbor_profiles").empty() && !report.contains("neighbor_report")) cli->context.print("  No matching retained data.");
        for (auto const& group : report.at("groups")) {
            const auto label = group.at("kind").get<std::string>() + ": " + group.at("value").get<std::string>();
            cli->context.print("+-- " + decor.heading(label) + " (" +
                std::to_string(group.at("session_count").get<std::size_t>()) + " sessions)");
            for (auto const& fp : group.at("fingerprints")) {
                cli->context.print("|   " + decor.muted(fp.at("type").get<std::string>() + ": ") +
                    decor.success(fp.at("value").get<std::string>()) + " (" +
                    std::to_string(fp.at("session_count").get<std::size_t>()) + " sessions)");
            }
            for (auto const& session : group.at("sessions")) {
                cli->context.print("|   +-- " + session.at("connection").get<std::string>());
            }
        }
        if (report.contains("neighbor_report")) {
            auto const& history = report.at("neighbor_report");
            cli->context.print(decor.heading("Neighbor history") + " (" +
                std::to_string(history.at("neighbors_scanned").get<std::size_t>()) + " neighbors scanned)");
            for (auto const& group : history.at("groups")) {
                cli->context.print("+-- " + decor.heading(group.at("kind").get<std::string>() + ": " + group.at("value").get<std::string>()) +
                    " (" + std::to_string(group.at("completed_sessions").get<std::uint64_t>()) + " completed sessions; " +
                    std::to_string(group.at("source_count").get<std::size_t>()) + " source IPs)");
                for (auto const& ip : group.at("source_examples")) cli->context.print("|   +-- " + ip.get<std::string>());
                if (group.at("sources_truncated").get<bool>()) cli->context.print("|   ... first 10 source IPs shown");
            }
            cli->context.print(decor.muted("Showing " + std::to_string(history.at("groups").size()) + " of " +
                std::to_string(history.at("groups_total").get<std::size_t>()) + " groups; evicted observations: " +
                std::to_string(history.at("evicted_observations").get<std::uint64_t>())));
        }
        for (auto const& profile : report.at("neighbor_profiles")) {
            cli->context.print("+-- " + decor.heading(profile.at("source").get<std::string>() + " [Neighbor history]"));
            auto const& history = profile.at("fingerprints");
            for (auto const& fp : history.at("entries")) {
                cli->context.print("|   " + decor.muted(fp.at("type").get<std::string>() + ": ") +
                    decor.success(fp.at("value").get<std::string>()) + " (" +
                    std::to_string(fp.at("sessions").get<std::uint64_t>()) + " completed sessions; first=" +
                    std::to_string(fp.at("first_seen").get<std::time_t>()) + "; last=" +
                    std::to_string(fp.at("last_seen").get<std::time_t>()) + ")");
            }
            const auto evicted = history.at("evicted_observations").get<std::uint64_t>();
            if (evicted) cli->context.print("|   " + decor.muted("Evicted fingerprint observations: " + std::to_string(evicted)));
        }
    } catch (std::exception const& error) {
        cli->context.print(decor.error(error.what()));
    }
    return CLI_OK;
}

static int cli_session_fp_profile(DiagCli* cli, const char*, char* argv[], int argc) {
    return cli_session_fp_report(cli, "client-profile", argv, argc);
}
static int cli_session_fp_rare(DiagCli* cli, const char*, char* argv[], int argc) {
    return cli_session_fp_report(cli, "rare", argv, argc);
}
static int cli_session_fp_signatures(DiagCli* cli, const char*, char* argv[], int argc) {
    return cli_session_fp_report(cli, "signature-matches", argv, argc);
}

int cli_diag_proxy_session_list_extra (DiagCli *cli, const char *command, std::vector<std::string> const &args,
                                       int sl_flags) {

    debug_cli_params(cli, command, args);

    std::string arg1;
    std::string arg2;
    int verbosity = iINF;
    if(not args.empty()) {
        arg1 = args.at(0);
        verbosity = safe_val(arg1, iINF);

        if(args.size() > 1) arg2 = args.at(1);
    }

    const auto decor = cli->context.decor();
    auto renderer = [sl_flags, verbosity, decor](MitmProxy* curr_proxy) -> std::optional<std::string> {
        std::string prefix;
        std::string suffix;
        auto* lf = curr_proxy->first_left();
        auto* rg = curr_proxy->first_right();

        bool do_print = false;

        if (flag_check<int>(sl_flags, SL_ACTIVE)) {
            if(curr_proxy->stats().mtr_down.get() + curr_proxy->stats().mtr_up.get() == 0) {
                return std::nullopt;
            }
            do_print = true;
        }

        std::vector<std::string> filters;
        for (const auto& [name, filter] : curr_proxy->filters_) {
            filters.push_back(name);
        }

        const auto protocol = lf && lf->engine().application_data
            ? lf->engine().application_data->protocol() : std::string{};
        suffix += session_inspection_suffix(decor, protocol, filters,
            curr_proxy->sift_classifications(), curr_proxy->lored_classifications());

        auto const& io_info = get_io_info(lf, rg, sl_flags);

        do_print |= std::get<0>(io_info);
        prefix += std::get<1>(io_info);
        suffix += std::get<2>(io_info);

        // Multiplexed streams inherit TLS from their parent connection.
        const bool quic_stream = lf && dynamic_cast<sx::multiflow::MFFlowCom*>(lf->com());
        auto tls_info = get_tls_info(lf, rg,
            quic_stream ? (sl_flags & ~SL_TLS_DETAILS) : sl_flags, verbosity);
        if (quic_stream && flag_check<int>(sl_flags, SL_TLS_DETAILS)) do_print = true;

        do_print |= std::get<0>(tls_info);
        prefix += std::get<1>(tls_info);
        suffix += std::get<2>(tls_info);

        if (flag_check<int>(sl_flags, SL_SSH_DETAILS)) {
            auto const protocol = curr_proxy->session_protocol();
            if (protocol != "ssh") return std::nullopt;
            do_print = true;
        }

        if (sl_flags == SL_NONE) { do_print = true;  }
        if (sl_flags == SL_NO_NAMES) { do_print = true;  }
        if (sl_flags == SL_IPS) { do_print = true;  }

        if (!do_print) {
            return std::nullopt;
        }

        // adjust prefix spacing
        if (!prefix.empty()) {

            if (prefix[prefix.size() - 1] != ' ')
                prefix += " "; // separate IO flags

            prefix += "\r\n";
        }

        std::stringstream cur_obj_ss;
        if (quic_stream && curr_proxy->webhook_stream) {
            cur_obj_ss << "    stream: " << curr_proxy->webhook_stream->stream_id << "\n";
        }
        cur_obj_ss << prefix << decor.command(get_proxy_title(curr_proxy, sl_flags, verbosity)) << suffix;

        if (verbosity >= iDIA) {
            cur_obj_ss << "\r\n    " << sx::net::session_interfaces_text(
                lf && lf->com() ? lf->com()->ingress_ifindex() : 0,
                rg && rg->com() ? rg->com()->egress_ifindex() : 0) << "\r\n";
        }
        if (verbosity >= iDIA) {
            // Use retained application fingerprints for every transport, including
            // HTTP/2 and HTTP/3 streams; never trigger parsing from diagnostics.
            std::vector<std::string> http_fingerprints;
            if (lf && lf->engine().application_data) {
                auto const& app = lf->engine().application_data;
                if (app->custom_list_name() == "ja4h") http_fingerprints = app->custom_list();
            }
            auto const& fingerprints = curr_proxy->ja4;
            const bool has_fingerprints = !fingerprints.ClientHelloStandard.empty()
                || !fingerprints.ClientHelloNoSNI.empty() || !fingerprints.ClientHello.empty()
                || !fingerprints.ServerHello.empty() || !http_fingerprints.empty();
            if (has_fingerprints) {
                cur_obj_ss << "    " << decor.heading("JA4:") << "\n";
                auto print_fingerprint = [&](std::string const& label, std::string const& value) {
                    if (!value.empty()) {
                        cur_obj_ss << "        " << decor.muted(label + ": ")
                                   << decor.success(value) << "\n";
                    }
                };
                print_fingerprint("JA4", fingerprints.ClientHelloStandard);
                print_fingerprint("JA4 no-SNI", fingerprints.ClientHelloNoSNI);
                const bool legacy_client = fingerprints.ClientHelloStandard.empty()
                    && fingerprints.ClientHelloNoSNI.empty();
                if (legacy_client) print_fingerprint("JA4 (legacy)", fingerprints.ClientHello);
                print_fingerprint("JA4S", fingerprints.ServerHello);
                for (auto const& fingerprint : http_fingerprints) {
                    print_fingerprint("JA4H", fingerprint);
                }
            }
        }
        cur_obj_ss << get_more_info(curr_proxy, lf, rg, verbosity);
        return cur_obj_ss.str();
    };

    auto request = SessionList::text(session_list_worker_count(), renderer);
    dispatch_session_list(request);
    if (!request->wait_for(std::chrono::seconds(5))) {
        cli->context.print(decor.error(string_format("Session snapshot %llu timed out; pending: %s",
                           static_cast<unsigned long long>(request->version()),
                           request->pending_origins().c_str())));
        return CLI_OK;
    }

    // Snapshot fragments already end in a newline; cli_print adds its own.
    // Avoid an empty separator before QUIC, including an empty ordinary list.
    auto session_text = request->text_result();
    const auto last_content = session_text.find_last_not_of("\r\n");
    if(last_content != std::string::npos) {
        session_text.resize(last_content + 1);
        cli_print(cli, "%s", session_text.c_str());
    }

    // Basic QUIC summaries are published snapshots. Detailed stream rendering
    // uses the same renderer, dispatched onto the owning QUIC worker.
    print_quic_sessions(cli, sl_flags, false, verbosity, renderer);

    if(const auto network = sx::net::NetworkCtx::instance().snapshot()) {
        cli_print(cli, "\n%s", sx::net::network_generations_text(*network).c_str());
    }

    if( sl_flags == SL_NONE ) {
        unsigned long l = MitmProxy::total_mtr_up().get();
        unsigned long r = MitmProxy::total_mtr_down().get();
        cli->context.print("\n" + decor.heading("Proxy performance:") + " upload " +
                           decor.success(number_suffixed(l * 8) + "bps") + ", download " +
                           decor.success(number_suffixed(r * 8) + "bps") + " in last 60 seconds");
    }
    return CLI_OK;

}

int cli_diag_proxy_session_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    //return cli_diag_mem_objects_clear(cli,command,argv,argc);

    cli_print(cli,"To be implemented, sorry.");
    return CLI_OK;
}

int cli_diag_proxy_policy_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    debug_cli_params(cli, command, argv, argc);

    std::string filter;
    int verbosity = 6;

    if(argc > 0) {
        const std::string_view first = argv[0] ? argv[0] : "";
        if(!first.empty() && first.front() == '?') {

            cli_print(cli,"specify verbosity, default is 6s");
            return CLI_OK;
        }
        else {
            verbosity = safe_val(argv[0],6);
        }
    }
    if(argc > 1) filter = argv[1];

    std::stringstream out;

    {
        std::scoped_lock<std::recursive_mutex> l_(CfgFactory::lock());

        for (auto const& it: CfgFactory::get()->db_policy_list) {
            if (!it) {
                out << "<empty policy entry>\n\n";
                continue;
            }
            out << it->to_string(verbosity);
            out << "\n\n";
        }
    }

    cli_print(cli, "%s", out.str().c_str());
    return CLI_OK;
}


// Format timestamps without relying on process-global localtime storage.
static std::string signature_timestamp(std::time_t value) {

    if(value == 0) return "never";
    std::tm utc {};
    if(!gmtime_r(&value, &utc)) return "unavailable";
    std::ostringstream text;
    text << std::put_time(&utc, "%Y-%m-%d %H:%M:%S UTC");
    return text.str();
}

// Snapshot the current generation under the configuration lock, then format
// outside it. Old connections may still own signatures from earlier loads.
static int signature_report(DiagCli* cli, bool brief) {

    std::vector<std::shared_ptr<duplexFlowMatch>> signatures;
    {
        std::scoped_lock guard(CfgFactory::lock());

        for(auto const& sensor : SigFactory::get().signature_tree().sensors_) {
            if(!sensor) continue;

            for(auto const& entry : *sensor) {
                if(entry.second) signatures.push_back(entry.second);
            }
        }
    }

    std::size_t name_width = 9;

    for(auto const& signature : signatures) {
        name_width = std::max(name_width, signature->name().size());
    }

    std::ostringstream out;
    out << "Signatures: " << signatures.size() << "\n"
        << "Completed detections for current loaded instances; reload resets counters.\n"
        << "Counts are detections, not requests. Older flows may retain older instances.\n"
        << "Errors count failed regex calls; Limits and No memory are subsets.\n\n";

    if(brief) {
        out << std::left << std::setw(name_width + 2) << "Signature"
            << std::right << std::setw(12) << "Matches"
            << std::setw(10) << "Errors"
            << std::setw(10) << "Limits"
            << std::setw(10) << "No memory"
            << std::setw(16) << "Last hit ago"
            << std::setw(16) << "Loaded ago" << "\n";
    }

    for(auto const& signature : signatures) {
        const auto sx = std::dynamic_pointer_cast<MyDuplexFlowMatch>(signature);

        if(!sx) {
            out << signature->name() << "  statistics unavailable\n";
            continue;
        }

        const auto stats = sx->match_stats();
        const auto errors = sx->regex_error_stats();
        std::string last_ago = "never";

        if(stats.matches > 0) {
            last_ago = std::to_string(stats.last_match_seconds_ago) + "s";
        }

        if(brief) {
            out << std::left << std::setw(name_width + 2) << sx->name()
                << std::right << std::setw(12) << stats.matches
                << std::setw(10) << errors.errors
                << std::setw(10) << errors.limit_hits
                << std::setw(10) << errors.allocation_failures
                << std::setw(16) << last_ago
                << std::setw(16) << (std::to_string(stats.age_seconds) + "s") << "\n";
            continue;
        }

        out << "Name: " << sx->name() << "\n"
            << "  category:   " << sx->sig_category << "\n"
            << "  severity:   " << sx->sig_severity << "\n"
            << "  side:       " << sx->sig_side << "\n"
            << "  group:      " << sx->sig_group << "\n"
            << "  enables:    " << sx->sig_enables << "\n"
            << "  engine:     " << sx->sig_engine << "\n"
            << "  components: " << sx->sig_chain().size() << "\n"
            << "  matches:    " << stats.matches << "\n"
            << "  on error:   " << sx->match_error_action_name() << "\n"
            << "  errors:     " << errors.errors << "\n"
            << "  limit hits: " << errors.limit_hits << "\n"
            << "  no memory:  " << errors.allocation_failures << "\n"
            << "  last error: " << sx::inspect::Pcre2Match::error_name(errors.last_code)
            << " (code " << errors.last_code << ", "
            << signature_timestamp(errors.last_at) << ")\n"
            << "  last match: " << signature_timestamp(stats.last_match)
            << " (" << last_ago << ")\n"
            << "  loaded:     " << signature_timestamp(stats.loaded_at)
            << " (" << stats.age_seconds << "s ago)\n\n";
    }

    cli_print(cli, "%s", out.str().c_str());
    return CLI_OK;
}

// Preserve the detailed list and offer the same compact view as stats.
int cli_diag_sig_list(DiagCli* cli, const char*, char* argv[], int argc) {

    const bool brief = argc == 1 && std::string(argv[0]) == "brief";
    const bool invalid_arguments = argc > 0 && !brief;

    if(invalid_arguments) {
        cli_print(cli, "Usage: diag signature list [brief]");
        return CLI_ERROR;
    }

    return signature_report(cli, brief);
}

// Show counters without repeating the signature configuration fields.
static int cli_diag_sig_stats(DiagCli* cli, const char*, char*[], int argc) {

    if(argc != 0) {
        cli_print(cli, "Usage: diag signature stats");
        return CLI_ERROR;
    }

    return signature_report(cli, true);
}


int cli_diag_worker_proxy_list(DiagCli *cli, [[maybe_unused]] const char *command, [[maybe_unused]] char *argv[], [[maybe_unused]] int argc) {

    int verbosity = iINF;
    if(argc > 0) {
        std::string arg1 = argv[0];
        verbosity = safe_val(arg1, iINF);
    }

    auto& sx = SmithProxy::instance();

    auto list_worker = [&cli] (auto const& wrk, std::size_t index, int verbosity) {

        std::stringstream out;

        if (!wrk.first || !wrk.second) {
            cli_print(cli, "        `- worker[%zu]: unavailable", index);
            return false;
        }
        if(verbosity > iINF) {
            out << string_format("        `- worker[%zu]: %s", index, wrk.second->str().c_str());
            out << ", thread " << std::hex << wrk.first->get_id();
        }
        else {
            out << string_format( "        `- worker[%zu]: ", index);
        }

        auto const& proxies = wrk.second->proxies();

        if (proxies.empty()) {
            if(verbosity > iINF)
                out << "\n          `- idle";
            else
                out << " [> idle";

            auto sss = out.str();
            cli_print(cli, "%s", sss.c_str());
            return false;
        }

        unsigned long up = 0;
        unsigned long down = 0;

        {
            // skim proxies for speed stats
            auto lc_ = std::scoped_lock(wrk.second->proxy_lock());
            for (auto const& proxy: proxies) {
                if (!proxy) continue;
                up += proxy->stats().mtr_up.get()*8;
                down += proxy->stats().mtr_down.get()*8;
            }
        }

        std::string sp_str = number_suffixed(up) + "/" + number_suffixed(down) + "bps";

        auto speed_str = (up == 0 && down == 0) ? "speed up/dw: --" : string_format("speed up/dw: %s", sp_str.c_str());

        if(verbosity > iINF) {
            {
                auto lc_ = std::scoped_lock(wrk.second->proxy_lock());


                for (std::size_t p_i = 0; p_i < proxies.size(); ++p_i) {
                    auto const& proxy = proxies.at(p_i);
                    if (!proxy) {
                        out << string_format("\n          `- proxy[%d]: unavailable", p_i);
                        continue;
                    }
                    out << string_format("\n          `- proxy[%d]: %s", p_i, proxy->str().c_str());
                }
                out << "\n          `- " << speed_str;
            }
        } else {
            auto num_proxies = proxies.size();
            out << " [";
            for (std::size_t prin = 0; prin < num_proxies; ++prin) out << "=";
            out << ">";

            out << string_format(" : %d proxies, %s", num_proxies, speed_str.c_str());
        }

        auto sss = out.str();
        cli_print(cli, "%s", sss.c_str());

        return true;
    };


    auto get_thread_id_str = [](auto const& thread_ptr) {
        if (thread_ptr) {
            std::stringstream threadss;
            threadss << std::hex << thread_ptr->get_id();

            return threadss.str();
        }
        return std::string();
    };


    struct {
        int workers_busy = 0;
        int workers_idle = 0;
    } stats;

    auto list_acceptor = [&cli, &list_worker, &get_thread_id_str, &stats](const char* title, auto& listener, auto const& threads, int verbosity) {

        if(listener.empty() and verbosity <= iINF) return;

        cli_print(cli, title);
        bool thread_len_ok = (listener.size() == threads.size());

        for (std::size_t idx = 0; idx < listener.size(); ++idx) {

            auto const& acceptor = listener.at(idx);
            if (!acceptor) {
                cli_print(cli, "    acceptor[%zu]: unavailable", idx);
                continue;
            }
            std::string thread_id;

            if(thread_len_ok) {
                thread_id = get_thread_id_str(threads.at(idx));
            }

            cli_print(cli, "    %s%s%s", acceptor->hr().c_str(),
                                (verbosity > iINF ? string_format(", type %s", acceptor->proxy_type().str().c_str()).c_str() : ""),
                                ( (verbosity > iINF and not thread_id.empty() ) ? string_format(", thread %s", thread_id.c_str()).c_str() : ""));



            for(std::size_t i = 0; i < acceptor->tasks().size(); ++i) {
                if(not list_worker(acceptor->tasks().at(i), i, verbosity)) {
                    stats.workers_idle++;
                }
                else {
                    stats.workers_busy++;
                }
            }

            if(idx == 0) {
                // all acceptors have the same fdqueue create by their parent Listener
                cli_print(cli, "        Socket queue stats: \n%s", acceptor->stats_str(12).c_str());
            }
        }

    };

    list_acceptor("== plain acceptor", sx.plain_proxies, sx.plain_threads, verbosity);
    list_acceptor("== tls acceptor", sx.ssl_proxies, sx.ssl_threads, verbosity);

    list_acceptor("== udp receiver", sx.udp_proxies, sx.udp_threads, verbosity);
    list_acceptor("== dtls receiver", sx.dtls_proxies, sx.dtls_threads, verbosity);

    list_acceptor("== socks acceptor", sx.socks_proxies, sx.socks_threads, verbosity);
    list_acceptor("== socks receiver", sx.socks_udp_proxies, sx.socks_udp_threads, verbosity);
    list_acceptor("== http-connect acceptor", sx.http_connect_proxies,
                  sx.http_connect_threads, verbosity);

    list_acceptor("== plain redirect acceptor", sx.redir_plain_proxies, sx.redir_plain_threads, verbosity);
    list_acceptor("== dns redirect receiver", sx.redir_udp_proxies, sx.redir_udp_threads, verbosity);
    list_acceptor("== tls redirect acceptor", sx.redir_ssl_proxies, sx.redir_ssl_threads, verbosity);

    const auto cpus = std::max(1U, std::thread::hardware_concurrency());
    cli_print(cli, "\nThreading load: %d total busy workers, %.2f per CPU", stats.workers_busy, stats.workers_busy/(float)cpus);

    return CLI_OK;
}


int cli_diag_worker_pool_list(DiagCli *cli, const char *command, char *argv[], int argc) {

    using namespace  sx::tp;
    auto args = args_to_vec(argv, argc);

    int verbosity = ( ! args.empty() ) ? safe_val(args[0], iINF) : iINF;

    std::stringstream ss;

    auto ts = ThreadPool::instance::get().tasks_size();
    auto tr = ThreadPool::instance::get().tasks_running();
    auto wc = ThreadPool::instance::get().worker_count();

    auto uex = ThreadPool::instance::get().stats().unk_except.load();
    auto sex = ThreadPool::instance::get().stats().std_except.load();

    auto te = ThreadPool::instance::get().stats().total_executed.load();
    auto tf = ThreadPool::instance::get().stats().total_finished.load();

    auto active = ThreadPool::instance::get().is_active();

    ss << "Utility thread pool stats: \n";
    ss << "  enqueued tasks: " << ts << ", active workers: " << tr << "/" << wc << "\n";
    ss << "  total tasks executed: " << te << ", total tasks finished: " << tf << "\n";
    ss << "  standard exceptions: " << sex << ", unknown exceptions: " << uex << "\n";
    ss << "  webhook requests pending: " << sx::http::AsyncRequest::pending_requests.load()
       << ", dropped: " << sx::http::AsyncRequest::dropped_requests.load() << "\n";
    ss << "\n";
    ss << "  is active: " << active << "\n";

    if(verbosity > iINF) {

        ss << "\n";

        auto& tp = ThreadPool::instance::get();
        auto lc_ = std::scoped_lock(tp.get_lock());


        {
            auto const& tasks = tp.get_tasks();
            auto tsz = tasks.size();
            if(tsz > 0) {
                ss << "Queued tasks: \n";
                for (std::size_t i = 0; i < tsz; ++i) {
                    auto const &t = tasks[i];
                    ss << (verbosity < iDEB ? t->info_long() : t->info_detailed()) << "\n";
                }
            }
        }
        ss << "Running tasks: \n";
        {
            auto const& workers = tp.get_workers();
            auto const& info = tp.get_worker_tasks();
            size_t pool_running = 0;

            for(size_t i = 0; i < workers.size(); ++i) {
                auto s = (verbosity < iDEB ? info.info_long[i] : info.info_details[i]);
                if(not info.is_finished[i])
                    ++pool_running;

                if(not s.empty()) {
                    if(not info.is_finished[i] or (info.is_finished[i] and verbosity >iDEB))
                    ss << "\n[#" << i << (info.is_finished[i] ? " (finished)" : " (running)") << "]: " << s << "\n";

                    if(info.is_finished[i] and verbosity > iDEB) {
                        auto lb = info.log_buffer[i].str();
                        if(not lb.empty()) {
                            ss << "[#"  << i << " (log)] \n";
                            ss << lb << "\n";
                            ss << "[#"  << i << " (log)] - end\n";
                        }
                        else {
                            ss << "[#"  << i << " (log)] - empty\n";
                        }
                    }
                }
            }
            ss << "\n " << pool_running << " worker(s) are busy\n";
        }
    }

    cli_print(cli, "%s", ss.str().c_str());

    return CLI_OK;
}

int cli_diag_api_info(DiagCli *cli, const char *command, char *argv[], int argc) {

    std::stringstream ss;
    ss << "\r\n";
    {
        using namespace sx::webserver;
        auto lc_ = std::scoped_lock(HttpSessions::lock);

        const auto now = time(nullptr);
        ss << "Local API credentials:\r\n";
        ss << "    configured API keys: " << HttpSessions::api_keys.size() << "\r\n";
        ss << "    GUI runtime keys: " << HttpSessions::gui_runtime_keys.size()
           << "\r\n";
        ss << "    archive keys: " << HttpSessions::archive_keys.size() << "\r\n";
        ss << "Active API sessions: " << HttpSessions::access_keys.size() << "\r\n";
        std::size_t session_index = 0;
        for(const auto& session : HttpSessions::access_keys) {
            const auto& attributes = session.second;
            const auto attribute = [&attributes](std::string_view name) {
                const auto found = attributes.find(std::string(name));
                return found == attributes.end()
                    ? std::optional<std::string>{}
                    : found->second.stored_optional();
            };
            const auto csrf = attributes.find("csrf_token");
            const auto expires_in = csrf == attributes.end()
                ? 0
                : csrf->second.expired_at() - now;
            const auto principal = attribute(HttpSessions::ATT_PRINCIPAL);
            const auto method = attribute(HttpSessions::ATT_AUTHENTICATION_METHOD);
            const bool administrator =
                attribute("administrator_access").value_or("") == "1";
            const bool archive = attribute("archive_access").value_or("") == "1";

            ss << "    #" << ++session_index
               << " principal: " << principal.value_or("<service>")
               << " method: " << method.value_or("unknown")
               << " administrator: " << (administrator ? "yes" : "no")
               << " archive: " << (archive ? "yes" : "no")
               << " expires in: " << expires_in << "s"
               << (expires_in < 0 ? " *expired*" : "") << "\r\n";
        }
        ss << "\r\n";
    }
    {
        auto lc_ = std::scoped_lock(CfgFactory::lock());
        auto fac = CfgFactory::get();

        long expire = fac->settings_webhook.override.timeout.expired_at();
        long now =  time(nullptr);

        ss << "WebHook info (remote API):\r\n";
        ss << "   feature enabled: " << fac->settings_webhook.enabled << "\r\n";
        ss << "   override enabled: " << fac->settings_webhook.allow_api_override << "\r\n";
        ss << "   override expires in: " << expire - now <<"s\r\n";
        ss << "   \r\n";
        ss << "   Current target: " << fac->settings_webhook.active_url() << "\r\n";
        ss << "   Current TLS verify: " << fac->settings_webhook.active_tls_verify() << "\r\n";
        ss << "   \r\n";
        ss << "   Cfg target: " << fac->settings_webhook.cfg_url << "\r\n";
        ss << "   Cfg TLS verify: " << fac->settings_webhook.cfg_tls_verify << "\r\n";
        ss << "\r\n";
    }
    {
        ss << "WebHook statistics:\r\n";
        auto lc_ = std::scoped_lock(sx::http::webhooks::url_stats_lock());
        for (auto const &[url, stats]: sx::http::webhooks::url_stats_map()) {
            ss << "   URL: " << url << "\r\n";
            ss << "      Total requests: " << stats.counter_total() << "\r\n";
            if(stats.errq().newest().has_value()) {
                ss << "      Last error: " << time(nullptr) - stats.errq().newest().value() << "s ago\r\n";
            }
            else {
                ss << "      Last error: \r\n";
            }
        }
    }


    ss << "\r\n";

    cli_print(cli, "%s", ss.str().c_str());
    return CLI_OK;
}


int cli_diag_neighbor_list(DiagCli *cli, const char *command, char *argv[], int argc) {
    std::stringstream ss;
    {
        auto& nb = NbrHood::instance();
        auto _lc = std::scoped_lock(nb.cache().lock());

        ss << "Neighbors seen:\n";

        for(auto const& e: nb.cache().get_map_ul()) {
            if (e.second.first) ss << e.second.first->to_string() << "\n";
            else ss << "<empty neighbor entry>\n";
        }
    }
    cli_print(cli, "%s", ss.str().c_str());
    return CLI_OK;
}

int cli_diag_neighbor_stats(DiagCli *cli, const char *command, char *argv[], int argc) {
    std::stringstream ss;
    {
        auto& nb = NbrHood::instance();
        auto _lc = std::scoped_lock(nb.cache().lock());

        ss << "Neighbors stats:\n";
        ss << "  cache size: " << nb.cache().get_map_ul().size() << "\r\n";
        ss << "  cache max entries: " << NbrHood::instance().cache().capacity_ul() << "\r\n";
    }

    cli_print(cli, "%s", ss.str().c_str());
    return CLI_OK;
}

int cli_diag_neighbor_clear(DiagCli *cli, const char *command, char *argv[], int argc) {

    size_t sz = 0;
    {
        auto& nb = NbrHood::instance();
        auto _lc = std::scoped_lock(nb.cache().lock());
        sz = nb.cache().get_map_ul().size();
        nb.cache().clear_ul();
    }
    cli_print(cli, "cleared %zu entries", sz);
    return CLI_OK;
}

int cli_diag_neighbor_tag(DiagCli *cli, const char *command, char *argv[], int argc)
{
    auto args = args_to_vec(argv, argc);

    if(args.size() == 2) {

        auto const& hostname = args[0];
        auto const& update_string = args[1];

        auto &nbrs = NbrHood::instance().cache();
        auto lc_ = std::scoped_lock(nbrs.lock());

        auto nbr = nbrs.get_ul(hostname);
        if (nbr) {
            nbr.value()->tags_update(update_string);
            cli_print(cli, "Neighbor '%s' updated", hostname.c_str());
        }
        else {
            cli_print(cli, "Neighbor '%s' not found", hostname.c_str());
        }
    }
    else {
        cli_print(cli, "Usage:");
        cli_print(cli, "    diag neighbor tag <hostname> <tag_string>");
        cli_print(cli, "Example:");
        cli_print(cli, "    diag neighbor tag 1.2.3.4 +tag1+tag2-tag0");
        cli_print(cli, "    diag neighbor tag 1.2.3.4 =+tag1+tag2");
        return CLI_ERROR;
    }

    return CLI_OK;
}

int cli_diag_neighbor_webhook_update(DiagCli *cli, const char *command, char *argv[], int argc)
{
    auto args = args_to_vec(argv, argc);

    if(args.size() == 1) {

        auto const& hostname = args[0];

        auto &nbrs = NbrHood::instance().cache();
        auto lc_ = std::scoped_lock(nbrs.lock());

        auto nbr = nbrs.get_ul(hostname);
        if (nbr) {
            sx::http::webhooks::neighbor_state(hostname, "update");
            cli_print(cli, "Neighbor '%s' update sent", hostname.c_str());
        }
        else {
            cli_print(cli, "Neighbor '%s' not found", hostname.c_str());
        }
    }
    else {
        cli_print(cli, "Usage:");
        cli_print(cli, "    diag neighbor webhook-update <hostname>");
        return CLI_ERROR;
    }

    return CLI_OK;
}

int cli_diag_neighbor_webhook_update_all(DiagCli *cli, const char *command, char *argv[], int argc)
{
    std::vector<std::string> hostnames;

    {
        auto& nbrs = NbrHood::instance();
        nbrs.for_each([&hostnames](auto const& n){
           if(not n.hostname.empty()) {
               hostnames.push_back(n.hostname);
           }
        });
    }

    if(not hostnames.empty()) {
            sx::http::webhooks::neighbor_state(hostnames, "update");
    }

    return CLI_OK;
}


int cli_diag_neighbor_webhook_update_ping(DiagCli *cli, const char *command, char *argv[], int argc)
{
    sx::http::webhooks::ping_neighbors();

    return CLI_OK;
}


void register_diags(libcli2::Cli& native) {
    DiagRegistry registry{native, {}};
    auto* cli = &registry;
    auto* diag = diag_register_command(cli, nullptr, "diag", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC,
                                      "diagnose commands helping to troubleshoot");
    auto diag_sys = diag_register_command(cli, diag, "sys", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC,
                                          "system service diagnostics");
        auto diag_sys_priv = diag_register_command(cli, diag_sys, "priv", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "privileged helper diagnostics");
            diag_register_command(cli, diag_sys_priv, "stats", cli_diag_sys_priv_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display effective identity and privileged helper statistics");
        auto diag_sys_netlink = diag_register_command(cli, diag_sys, "netlink", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "netlink interface monitor diagnostics");
            diag_register_command(cli, diag_sys_netlink, "info", cli_diag_sys_netlink_info, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display interface roles, addresses and monitor statistics");
        auto diag_sys_gre = diag_register_command(cli, diag_sys, "gre", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "GRE communication broker diagnostics");
            diag_register_command(cli, diag_sys_gre, "stats", cli_diag_sys_gre_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display GRE transport and broker statistics");
        auto diag_sys_cli = diag_register_command(cli, diag_sys, "cli", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "CLI communication broker diagnostics");
            diag_register_command(cli, diag_sys_cli, "stats", cli_diag_sys_cli_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display CLI broker statistics");
        auto diag_sys_admin_auth = diag_register_command(cli, diag_sys, "admin-auth", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "administrator authentication listener diagnostics");
            diag_register_command(cli, diag_sys_admin_auth, "status", cli_diag_sys_admin_auth_status, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display administrator authentication socket status");
        auto diag_sys_runtime_credentials = diag_register_command(cli, diag_sys, "runtime-credentials", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "runtime credential worker diagnostics");
            diag_register_command(cli, diag_sys_runtime_credentials, "status", cli_diag_sys_runtime_credentials_status, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display runtime credential worker and generation status");
        auto diag_sys_ssh = diag_register_command(cli, diag_sys, "ssh", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "administrative SSH listener diagnostics");
            diag_register_command(cli, diag_sys_ssh, "status", cli_diag_sys_ssh_status, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display administrative SSH configuration and listener failures");
            diag_register_command(cli, diag_sys_ssh, "admission", cli_diag_sys_ssh_admission, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display SSH admission counters and active ban count");
            auto diag_sys_ssh_ban = diag_register_command(cli, diag_sys_ssh, "ban", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "administrative SSH source bans");
                diag_register_command(cli, diag_sys_ssh_ban, "list", cli_diag_sys_ssh_ban_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list currently banned SSH source addresses");
        auto diag_sys_api = diag_register_command(cli, diag_sys, "api", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "API communication broker diagnostics");
            diag_register_command(cli, diag_sys_api, "stats", cli_diag_sys_api_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display API broker statistics");
        auto diag_sys_webhook = diag_register_command(cli, diag_sys, "webhook", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "webhook communication broker diagnostics");
            diag_register_command(cli, diag_sys_webhook, "stats", cli_diag_sys_webhook_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display webhook transport statistics");
        auto diag_sys_sift = diag_register_command(cli, diag_sys, "sift", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "Sift communication broker diagnostics");
            diag_register_command(cli, diag_sys_sift, "stats", cli_diag_sys_sift_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display Sift transport and service statistics");
        auto diag_sys_sift_lored = diag_register_command(cli, diag_sys, "sift-lored", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "LoreD enrichment through Sift");
            diag_register_command(cli, diag_sys_sift_lored, "stats", cli_diag_sys_sift_lored_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "display LoreD policy and service statistics through Sift");
    auto diag_admin = diag_register_command(cli, diag, "admin", nullptr,
                                             PRIVILEGE_PRIVILEGED, MODE_EXEC,
                                             "administrator accounts and active sessions");
        diag_register_command(cli, diag_admin, "status", cli_diag_admin_status,
                              PRIVILEGE_PRIVILEGED, MODE_EXEC,
                              "summarize administrator accounts and sessions");
        diag_register_command(cli, diag_admin, "list", cli_diag_admin_list,
                              PRIVILEGE_PRIVILEGED, MODE_EXEC,
                              "list configured managed administrators");
        auto diag_admin_session = diag_register_command(
            cli, diag_admin, "session", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC,
            "active administrator sessions");
            diag_register_command(cli, diag_admin_session, "list",
                                  cli_diag_admin_session_list,
                                  PRIVILEGE_PRIVILEGED, MODE_EXEC,
                                  "list active HTTP, CLI and SSH administrator sessions");
    native.command("execute admin session logout")
        .reset_definition()
        .help("Logout all active and pending sessions for an administrator")
        .available_if([](const libcli2::Context& context) {
            return context.privilege >= PRIVILEGE_PRIVILEGED && context.mode == "0";
        })
        .argument({"administrator", "Administrator identity", true, false, {},
                   [](const std::string_view value) {
                       return sx::admin::valid_name(value);
                   }})
        .handler([](libcli2::Context& context, const libcli2::Invocation& invocation) {
            const auto& administrator = invocation.arguments.front();
            sx::admin::revoke_administrator_access(administrator);
            context.print("Administrator " + administrator +
                          " logged out from all active and pending sessions");
            return 0;
        });
    auto diag_ssl = diag_register_command(cli, diag, "tls", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "ssl related troubleshooting commands");
    auto diag_ssl_cache = diag_register_command(cli, diag_ssl, "cache", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose ssl certificate cache");
    diag_register_command(cli, diag_ssl_cache, "stats", cli_diag_ssl_cache_stats, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "display ssl cert cache statistics");
    diag_register_command(cli, diag_ssl_cache, "list", cli_diag_ssl_cache_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list all ssl cert cache entries");
    diag_register_command(cli, diag_ssl_cache, "print", cli_diag_ssl_cache_print, PRIVILEGE_PRIVILEGED, MODE_EXEC, "print all ssl cert cache entries");
    diag_register_command(cli, diag_ssl_cache, "clear", cli_diag_ssl_cache_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "remove all ssl cert cache entries and reload custom certificates");

    auto diag_ssl_wl = diag_register_command(cli, diag_ssl, "whitelist", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose ssl temporary verification whitelist");
    diag_register_command(cli, diag_ssl_wl, "list", cli_diag_ssl_wl_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list all verification whitelist entries");
    diag_register_command(cli, diag_ssl_wl, "insert_fingerprint", cli_diag_ssl_wl_insert_fingerprint, PRIVILEGE_PRIVILEGED, MODE_EXEC, "insert end certificate fingerprint to whitelist (lowcase)");
    diag_register_command(cli, diag_ssl_wl, "insert_l4", cli_diag_ssl_wl_insert_l4, PRIVILEGE_PRIVILEGED, MODE_EXEC, "insert L4 key to whitelist (sip:dip:dport)");
    diag_register_command(cli, diag_ssl_wl, "clear", cli_diag_ssl_wl_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "clear all verification whitelist entries");
    diag_register_command(cli, diag_ssl_wl, "stats", cli_diag_ssl_wl_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "verification whitelist cache stats");

    auto diag_ssl_crl = diag_register_command(cli, diag_ssl, "crl", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose dynamically downloaded CRLs");
    diag_register_command(cli, diag_ssl_crl, "list", cli_diag_ssl_crl_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list all CRLs");
    diag_register_command(cli, diag_ssl_crl, "stats", cli_diag_ssl_crl_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "CRLs cache stats");

    auto diag_ssl_verify = diag_register_command(cli, diag_ssl, "verify", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose certificate verification status cache");
    diag_register_command(cli, diag_ssl_verify, "list", cli_diag_ssl_verify_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list certificate verification status cache content");
    diag_register_command(cli, diag_ssl_verify, "stats", cli_diag_ssl_verify_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "certificate verification status cache stats");
    diag_register_command(cli, diag_ssl_verify, "clear", cli_diag_ssl_verify_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "clear certificate verification cache");

    auto diag_ssl_ticket = diag_register_command(cli, diag_ssl, "ticket", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose abbreviated handshake session/ticket cache");
    diag_register_command(cli, diag_ssl_ticket, "list", cli_diag_ssl_ticket_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list abbreviated handshake session/ticket cache");
    diag_register_command(cli, diag_ssl_ticket, "stats", cli_diag_ssl_ticket_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "abbreviated handshake session/ticket cache stats");
    diag_register_command(cli, diag_ssl_ticket, "clear", cli_diag_ssl_ticket_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "clear abbreviated handshake session/ticket cache");

    auto diag_ssl_ca     = diag_register_command(cli, diag_ssl, "ca", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose SSL signing CA");
    diag_register_command(cli, diag_ssl_ca, "reload", cli_diag_ssl_ca_reload, PRIVILEGE_PRIVILEGED, MODE_EXEC, "reload signing CA key and certificate");

    // Keep the existing short spelling alongside the explicit command name.
    for(auto const* name : {"sig", "signature"}) {
        auto diag_sig = diag_register_command(cli, diag, name, nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "signature engine diagnostics");
        auto diag_sig_list = diag_register_command(cli, diag_sig, "list", cli_diag_sig_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list signatures and statistics");
        diag_register_command(cli, diag_sig_list, "brief", cli_diag_sig_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "tabulate completed signature detections");
        diag_register_command(cli, diag_sig, "stats", cli_diag_sig_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "tabulate completed signature detections");
    }

    auto diag_workers = diag_register_command(cli, diag, "workers", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "worker and threads diagnostics");
        auto diag_workers_proxy = diag_register_command(cli, diag_workers, "proxy", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "proxy worker and threads diagnostics");
            diag_register_command(cli, diag_workers_proxy, "list", cli_diag_worker_proxy_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,  "list worker threads");
        auto diag_workers_pool = diag_register_command(cli, diag_workers, "pool", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "misc task worker and threads diagnostics");
            diag_register_command(cli, diag_workers_pool, "list", cli_diag_worker_pool_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,  "list misc pool worker threads");
#ifndef USE_OPENSSL11
        auto diag_ssl_memcheck = diag_register_command(cli, diag_ssl, "memcheck", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "diagnose openssl memcheck");
            diag_register_command(cli, diag_ssl_memcheck, "list", cli_diag_ssl_memcheck_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "print out OpenSSL memcheck status");
            diag_register_command(cli, diag_ssl_memcheck, "enable", cli_diag_ssl_memcheck_enable, PRIVILEGE_PRIVILEGED, MODE_EXEC, "enable OpenSSL debug collection");
            diag_register_command(cli, diag_ssl_memcheck, "disable", cli_diag_ssl_memcheck_disable, PRIVILEGE_PRIVILEGED, MODE_EXEC, "disable OpenSSL debug collection");
#endif

    auto diag_mem = diag_register_command(cli, diag, "mem", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "memory related troubleshooting commands");
        auto diag_mem_buffers = diag_register_command(cli, diag_mem, "buffers", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "memory buffers troubleshooting commands");
            diag_register_command(cli, diag_mem_buffers, "stats", cli_diag_mem_buffers_stats, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "memory buffers statistics");
        auto diag_mem_udp = diag_register_command(cli, diag_mem, "udp", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "udp related structures troubleshooting commands");
            diag_register_command(cli, diag_mem_udp, "stats", cli_diag_mem_udp_stats, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "udp structures statistics");

    auto diag_mem_trace = diag_register_command(cli, diag_mem, "trace", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "memory tracing commands");
    diag_register_command(cli, diag_mem_trace, "list", cli_diag_mem_trace_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "print out memory allocation traces (arg: number of top entries to print)");
    diag_register_command(cli, diag_mem_trace, "mark", cli_diag_mem_trace_mark, PRIVILEGE_PRIVILEGED, MODE_EXEC, "mark all currently existing allocations as seen.");

    auto diag_dns = diag_register_command(cli, diag, "dns", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "DNS traffic related troubleshooting commands");
    auto diag_dns_cache = diag_register_command(cli, diag_dns, "cache", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "DNS traffic cache troubleshooting commands");
    diag_register_command(cli, diag_dns_cache, "list", cli_diag_dns_cache_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "list all DNS traffic cache entries");
    diag_register_command(cli, diag_dns_cache, "stats", cli_diag_dns_cache_stats, PRIVILEGE_PRIVILEGED, MODE_EXEC, "DNS traffic cache statistics");
    diag_register_command(cli, diag_dns_cache, "clear", cli_diag_dns_cache_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "clear DNS traffic cache");

    auto diag_dns_domains = diag_register_command(cli, diag_dns, "domain", nullptr, PRIVILEGE_UNPRIVILEGED, MODE_EXEC, "DNS domain cache troubleshooting commands");
    diag_register_command(cli, diag_dns_domains, "list", cli_diag_dns_domain_cache_list, PRIVILEGE_PRIVILEGED, MODE_EXEC, "DNS sub-domain list");
    diag_register_command(cli, diag_dns_domains, "clear", cli_diag_dns_domain_cache_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC, "clear DNS sub-domain cache");

    auto diag_proxy = diag_register_command(cli, diag, "proxy",nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "proxy related troubleshooting commands");
    auto diag_proxy_policy = diag_register_command(cli,diag_proxy,"policy",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy policy commands");
    diag_register_command(cli, diag_proxy_policy,"list",cli_diag_proxy_policy_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy policy list");

    auto diag_proxy_session = diag_register_command(cli,diag_proxy,"session",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy session commands");
    auto diag_proxy_session_fp = diag_register_command(cli, diag_proxy_session, "fp", nullptr, PRIVILEGE_PRIVILEGED, MODE_EXEC, "session fingerprint analysis");
    diag_register_command(cli, diag_proxy_session_fp, "client-profile", cli_session_fp_profile, PRIVILEGE_PRIVILEGED, MODE_EXEC, "fingerprints by source IP; optional source filter");
    diag_register_command(cli, diag_proxy_session_fp, "rare", cli_session_fp_rare, PRIVILEGE_PRIVILEGED, MODE_EXEC, "least frequent retained fingerprints first");
    diag_register_command(cli, diag_proxy_session_fp, "signature-matches", cli_session_fp_signatures, PRIVILEGE_PRIVILEGED, MODE_EXEC, "sessions sharing an L7 signature");
    diag_register_command(cli, diag_proxy_session_fp,"ja4-clients", cli_diag_proxy_session_ja4_clients, PRIVILEGE_PRIVILEGED, MODE_EXEC,"group active sessions by shared JA4 client fingerprints");
    diag_register_command(cli, diag_proxy_session,"list", cli_diag_proxy_session_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy session list");
    diag_register_command(cli, diag_proxy_session,"list-nonames", cli_diag_proxy_list_nonames, PRIVILEGE_PRIVILEGED, MODE_EXEC,"list sessions without resolved destination names");
    diag_register_command(cli, diag_proxy_session,"clear", cli_diag_proxy_session_clear, PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy session clear");

    diag_register_command(cli, diag_proxy_session,"tls-info", cli_diag_proxy_tls_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,"connection TLS details");
    diag_register_command(cli, diag_proxy_session,"ssh-info", cli_diag_proxy_ssh_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,"connection SSH MITM details");
    diag_register_command(cli, diag_proxy_session,"active", cli_diag_proxy_list_active, PRIVILEGE_PRIVILEGED, MODE_EXEC,"list only sessions active last 5s");

    auto diag_proxy_quic = diag_register_command(cli, diag_proxy, "quic", nullptr,
                                                 PRIVILEGE_PRIVILEGED, MODE_EXEC,
                                                 "QUIC proxy commands");
    diag_register_command(cli, diag_proxy_quic, "list", cli_diag_proxy_quic_list,
                          PRIVILEGE_PRIVILEGED, MODE_EXEC, "list QUIC proxy sessions");


    auto diag_proxy_io = diag_register_command(cli,diag_proxy,"io",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy I/O related commands");
    diag_register_command(cli, diag_proxy_io ,"list",cli_diag_proxy_session_io_list, PRIVILEGE_PRIVILEGED, MODE_EXEC,"active proxy sessions");

    auto diag_writer = diag_register_command(cli,diag,"writer",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"file writer diags");
    diag_register_command(cli,diag_writer,"stats",cli_diag_writer_stats,PRIVILEGE_PRIVILEGED, MODE_EXEC,"file writer statistics");

    auto diag_capture = diag_register_command(cli, diag, "capture", nullptr,
                                              PRIVILEGE_PRIVILEGED, MODE_EXEC,
                                              "capture metadata diagnostics");
    diag_register_command(cli, diag_capture, "status", cli_diag_capture_status,
                          PRIVILEGE_PRIVILEGED, MODE_EXEC,
                          "display capture enrichment configuration and counters");
    diag_register_command(cli, diag_capture, "schemas", cli_diag_capture_schemas,
                          PRIVILEGE_PRIVILEGED, MODE_EXEC,
                          "display registered capture metadata schemas");

    auto diag_api = diag_register_command(cli,diag,"api",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"http api info");
    diag_register_command(cli, diag_api, "info", cli_diag_api_info, PRIVILEGE_PRIVILEGED, MODE_EXEC,
                         "display API information");

    auto diag_neighbor = diag_register_command(cli,diag,"neighbor",nullptr,PRIVILEGE_PRIVILEGED, MODE_EXEC,"proxy neighbors diag");
            diag_register_command(cli,diag_neighbor,"list",cli_diag_neighbor_list,PRIVILEGE_PRIVILEGED, MODE_EXEC,"list active neighbors");
            diag_register_command(cli,diag_neighbor,"stats",cli_diag_neighbor_stats,PRIVILEGE_PRIVILEGED, MODE_EXEC,"neighbors database stats");
            diag_register_command(cli,diag_neighbor,"clear",cli_diag_neighbor_clear,PRIVILEGE_PRIVILEGED, MODE_EXEC,"clear neighbors database");
            diag_register_command(cli,diag_neighbor,"tag",cli_diag_neighbor_tag,PRIVILEGE_PRIVILEGED, MODE_EXEC,"update a neighbor entry with a tag-string");
            diag_register_command(cli,diag_neighbor,"webhook-update",cli_diag_neighbor_webhook_update,PRIVILEGE_PRIVILEGED, MODE_EXEC,"send single neighbor entry webhook update");
            diag_register_command(cli,diag_neighbor,"webhook-update-all",cli_diag_neighbor_webhook_update_all,PRIVILEGE_PRIVILEGED, MODE_EXEC,"send all neighbor entries webhook update (one msg per entry)");
            diag_register_command(cli,diag_neighbor,"webhook-update-ping",cli_diag_neighbor_webhook_update_ping,PRIVILEGE_PRIVILEGED, MODE_EXEC,"send all neighbor entries in ping/bulk message");

}
