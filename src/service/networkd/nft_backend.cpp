#include "worker_log.hpp"
#include "nft_backend.hpp"
#include "interfaces.hpp"
#include <nftables/libnftables.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <stdexcept>
#include <chrono>
#include <sstream>
#include <regex>

namespace sx::networkd {

// Keep buffers private: library diagnostics must not leak into the wire protocol.
using nft_context = std::unique_ptr<nft_ctx, decltype(&nft_ctx_free)>;

static nft_context make_context(unsigned flags) {
    nft_context ctx(nft_ctx_new(NFT_CTX_DEFAULT), &nft_ctx_free);

    if(!ctx || nft_ctx_buffer_output(ctx.get()) != 0 || nft_ctx_buffer_error(ctx.get()) != 0) {
        throw std::runtime_error("cannot initialize nftables context");
    }
    nft_ctx_input_set_flags(ctx.get(), NFT_CTX_INPUT_NO_DNS);
    nft_ctx_output_set_flags(ctx.get(), flags | NFT_CTX_OUTPUT_NUMERIC_ALL);
    return ctx;
}

nft_backend::nft_backend() : context_(make_context(NFT_CTX_OUTPUT_HANDLE).release()) {}

// Closing the netlink socket releases ephemeral tables; timed leases persist.
nft_backend::~nft_backend() {
    // A timed lease may outlive Core. Drop the empty table we configured.
    // An unreadable snapshot must preserve the leases.
    if(active_) {
        try {
            const auto table = active_->table + "_blackhole";
            bool empty = true;
            for(const auto* name : {"blocked4", "blocked6"}) {
                const auto snapshot = nlohmann::json::parse(
                    read_snapshot("list set inet " + table + " " + name + "\n"));
                const auto& entries = snapshot.at("nftables");
                const auto found = std::find_if(entries.begin(), entries.end(),
                    [](const auto& item) { return item.contains("set"); });

                if(found == entries.end() || !found->at("set").value("elem", nlohmann::json::array()).empty()) {
                    empty = false;
                    break;
                }
            }

            if(empty) execute("delete table inet " + table + "\n");
        } catch(const std::exception&) {
            // Keep persistent state if the kernel cannot confirm it is empty.
        }
    }
    nft_ctx_free(context_);
}

// libnftables processes the batch and its kernel acknowledgements synchronously.
static std::string run_command(nft_ctx* ctx, const std::string& commands) {
    if(nft_run_cmd_from_buffer(ctx, commands.c_str()) != 0) {
        const char* diagnostic = nft_ctx_get_error_buffer(ctx);
        throw std::runtime_error(diagnostic ? diagnostic : "nftables transaction failed");
    }
    const char* output = nft_ctx_get_output_buffer(ctx);
    return output ? output : "";
}

std::string nft_backend::execute(const std::string& commands) {
    return run_command(context_, commands);
}

// Read-only contexts cannot acquire or release our owner tables.
// Retrying a missing snapshot is safe here, unlike replaying a transaction.
std::string nft_backend::read_snapshot(const std::string& command) {
    for(int attempt = 0; attempt < 2; ++attempt) {
        auto reader = make_context(NFT_CTX_OUTPUT_JSON);
        auto snapshot = run_command(reader.get(), command);

        if(snapshot.find_first_not_of(" \t\r\n") != std::string::npos) {
            return snapshot;
        }
    }
    throw std::runtime_error("empty nftables snapshot for " + command);
}

// Table flags in JSON trigger a use-after-free in libnftables 1.0.9.
// Use native output for tables, including the owner-protected interception table.
std::string nft_backend::read_native(const std::string& command, unsigned output_flags) {
    // Suppress volatile kernel handles while reading through the owning socket.
    struct restore_output {
        nft_ctx* ctx;
        unsigned flags;
        ~restore_output() { nft_ctx_output_set_flags(ctx, flags); }
    } restore{context_, nft_ctx_output_get_flags(context_)};
    nft_ctx_output_set_flags(context_, NFT_CTX_OUTPUT_NUMERIC_ALL | output_flags);
    const bool empty_ruleset_allowed = command == "list ruleset\n";

    for(int attempt = 0; attempt < 2; ++attempt) {
        auto snapshot = run_command(context_, command);
        const bool has_output = snapshot.find_first_not_of(" \t\r\n") != std::string::npos;

        if(has_output || empty_ruleset_allowed) {
            return snapshot;
        }
    }
    throw std::runtime_error("empty nftables snapshot for " + command);
}

// Placement needs table ownership and base chain priorities. Chain-only JSON
// avoids the broken table flag serializer even with foreign owner tables.
std::string nft_backend::topology_snapshot() {
    auto tables = nlohmann::json::parse(table_metadata(read_native("list ruleset\n")));
    const auto chains = nlohmann::json::parse(read_snapshot("list chains\n"));

    for(const auto& item : chains.at("nftables")) {
        if(item.contains("chain")) {
            tables.at("nftables").push_back(item);
        }
    }
    return tables.dump();
}

// Native snapshots contain no handles. Ignore traffic counters when comparing
// the committed baseline with live rules, just as the JSON comparison does.
static std::vector<std::string> native_lines(const std::string& snapshot) {
    static const std::regex counters("counter packets [0-9]+ bytes [0-9]+");
    std::vector<std::string> lines;
    std::istringstream input(snapshot);
    std::string line;

    while(std::getline(input, line)) {
        lines.push_back(std::regex_replace(line, counters, "counter"));
    }
    return lines;
}

// Ubuntu 24.04's libnftables supports owner but cannot parse persist.
// A dry-run also checks the running kernel without leaving a probe table.
bool nft_backend::supports_persistent_owner(const std::string& table) {
    // Keep failed capability probes out of the main context's buffers and cache.
    auto probe = make_context(0);
    const auto commands = "create table inet " + table + " { flags owner, persist; }\n";
    nft_ctx_set_dry_run(probe.get(), true);
    if(nft_run_cmd_from_buffer(probe.get(), commands.c_str()) == 0) {
        return true;
    }

    // Noble's grammar accepts exactly one flag. A kernel or permission
    // error must not silently weaken ownership.
    const char* error = nft_ctx_get_error_buffer(probe.get());
    const std::string diagnostic = error ? error : "";
    const bool single_flag_parser = diagnostic.find("syntax error, unexpected comma") != std::string::npos;

    if(!single_flag_parser) {
        throw std::runtime_error("nftables persistence probe failed: " + diagnostic);
    }

    const auto owner_only = "create table inet " + table + " { flags owner; }\n";

    if(nft_run_cmd_from_buffer(probe.get(), owner_only.c_str()) != 0) {
        throw std::runtime_error("nftables owner-only probe failed");
    }
    return false;
}

// Replace interception and chain placement atomically without discarding timed sets.
void nft_backend::configure(configuration config, bool force) {
    if(active_ && active_->table != config.table) {
        throw std::runtime_error("changing network.table requires a restart");
    }
    config.interfaces = resolve_interfaces(config.interfaces);
    for(const auto& name : config.interfaces) {
        worker_log::debug("interfaces", "selected %s", name.c_str());
    }
    if(config.tproxy && config.interfaces.empty()) {
        worker_log::warn("interfaces", "no eligible interfaces for TPROXY");
    }
    const auto snapshot = topology_snapshot();
    const auto priorities = choose_priorities(config, snapshot);
    worker_log::debug("nft", "generating table=%s placement=%s paused=%d",
                      config.table.c_str(), config.placement.c_str(), int(config.paused));
    const auto signature =
        interception_rules(config, priorities, false) + blackhole_rules(config, priorities, false);
    auto next = std::make_unique<configuration>(config);
    if(!force && active_ && signature == last_rules_) {
        worker_log::debug("nft", "rules unchanged, skipping transaction");
        active_ = std::move(next);
        return;
    }

    bool existing_blackhole = false;
    bool existing_persistent_owner = false;
    const auto blackhole_table = config.table + "_blackhole";
    const auto ruleset = nlohmann::json::parse(snapshot);
    for(const auto& item : ruleset.at("nftables")) {
        if(!item.contains("table")) {
            continue;
        }
        const auto& table = item.at("table");
        if(table.value("family", "") != "inet") {
            continue;
        }
        const auto name = table.value("name", "");
        if(name == config.table && !active_) {
            throw std::runtime_error("interception table already exists; refusing takeover");
        }
        if(name == blackhole_table) {
            if(table.value("comment", "") != "smithproxy-networkd blackhole v1") {
                throw std::runtime_error("blackhole table belongs to another application");
            }
            existing_blackhole = true;
            const auto flags = table.value("flags", nlohmann::json::array());
            // The kernel clears owner while an orphaned table keeps persist.
            existing_persistent_owner =
                std::find(flags.begin(), flags.end(), "persist") != flags.end();
        }
    }

    // Ordinary tables also retain timed sets across worker exit. Keep the existing
    // table's ownership mode so a restart never discards leases.
    const bool owned = existing_blackhole ? existing_persistent_owner :
        (active_ ? persistent_owner_ : supports_persistent_owner(blackhole_table));
    if(!owned && !active_) {
        worker_log::warn("nft", "compatibility mode: blackhole table without socket ownership");
    }

    std::string commands = interception_rules(config, priorities, bool(active_));
    if(!existing_blackhole) {
        commands += blackhole_rules(config, priorities, owned);
    } else {
        // An orphaned persistent table may be reclaimed; a live owner prevents takeover.
        // Ownership must be committed before adding base chains to an orphaned table.
        // This changes no rules or leases; the following replacement remains atomic.
        if(owned) {
            execute("add table inet " + blackhole_table + " { flags owner, persist; }\n");
        }
        // New names avoid modifying an existing base chain's immutable attributes.
        // Sets retain their elements and original expiration times throughout.
        for(const auto& item : ruleset.at("nftables")) {
            if(!item.contains("chain")) {
                continue;
            }
            const auto& chain = item.at("chain");
            if(chain.value("family", "") != "inet" || chain.value("table", "") != blackhole_table) {
                continue;
            }
            const auto name = chain.at("name").get<std::string>();
            const bool safe_name =
                !name.empty() &&
                name.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") ==
                    std::string::npos;
            if(!safe_name) {
                throw std::runtime_error("unexpected blackhole chain name");
            }
            commands += "flush chain inet " + blackhole_table + " " + name + "\n";
            commands += "delete chain inet " + blackhole_table + " " + name + "\n";
        }
        const auto suffix =
            "_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const auto generated = blackhole_rules(config, priorities, owned, suffix);
        const auto chains = generated.find("add chain ");
        if(chains == std::string::npos) {
            throw std::runtime_error("missing blackhole chains");
        }
        commands += generated.substr(chains);
    }
    worker_log::debug("nft", "submitting %zu bytes, forced=%d", commands.size(), int(force));
    const auto started = std::chrono::steady_clock::now();
    try {
        execute(commands);
    } catch(...) {
        worker_log::warn("nft", "kernel rejected interception transaction");
        throw;
    }
    const auto elapsed = std::chrono::steady_clock::now() - started;
    worker_log::debug("nft", "transaction committed in %.3f ms",
                      std::chrono::duration<double, std::milli>(elapsed).count());
    persistent_owner_ = owned;
    ++transactions_;
    active_ = std::move(next);
    last_rules_ = signature;
    // The transaction is already committed. A diagnostic read must not cause
    // the caller to roll back routing underneath the now-active firewall.
    expected_table_.clear();
    try {
        expected_table_ = read_native("list table inet " + active_->table + "\n");
    } catch(const std::exception&) {
        worker_log::warn("nft", "transaction committed but table verification unavailable");
    }
}

// The comparison baseline is captured after a successful kernel transaction.
// A generated preview uses today's topology without mutating that baseline.
std::string nft_backend::inspect(operation op, configuration config) {
    if(!active_) throw std::runtime_error("firewall inactive");
    std::ostringstream out;

    if(op == operation_stats) {
        out << "Worker counters\n  Firewall transactions: " << transactions_;
        return out.str();
    }

    if(op == operation_status) {
        out << "Firewall\n  Table: inet " << active_->table << "\n  Placement: " << active_->placement
            << "\n  Blackhole table: " << (persistent_owner_ ? "owner,persist" : "ordinary (compatibility)")
            << "\n  Applied interfaces:";
        for(const auto& name : active_->interfaces) out << ' ' << name;
        if(active_->interfaces.empty()) out << " (none)";
        return out.str();
    }

    if(op == operation_rules_generated) {
        config.interfaces = resolve_interfaces(config.interfaces);
        const auto priorities = choose_priorities(config, topology_snapshot());
        return interception_rules(config, priorities, false);
    }

    const auto command = "list table inet " + active_->table + "\n";
    if(op == operation_rules_list || op == operation_rules_counters) {
        // Stateless output keeps valid counter declarations for copying rules,
        // while the dedicated command includes their live packet/byte values.
        const bool include_counters = op == operation_rules_counters;
        return read_native(command, include_counters ? 0 : NFT_CTX_OUTPUT_STATELESS);
    }

    const auto live = native_lines(read_native(command));

    if(expected_table_.empty()) throw std::runtime_error("no verified firewall snapshot");
    const auto applied = native_lines(expected_table_);
    if(applied == live) return "Interception table: OK";
    if(op == operation_rules_check) return "Interception table: OUT_OF_SYNC (see rules diff)";

    return rule_diff(applied, live);
}

// Owner-protected tables should remain identical between our transactions.
void nft_backend::check() {
    if(!active_ || expected_table_.empty()) {
        throw std::runtime_error("firewall is not ready");
    }
    const auto actual = read_native("list table inet " + active_->table + "\n");
    if(native_lines(actual) != native_lines(expected_table_)) {
        throw std::runtime_error("interception rules have drifted");
    }
}

// Validate local endpoints immediately before creating the atomic lease update.
void nft_backend::blackhole(const tuple& flow, unsigned ttl_ms) {
    if(!active_) {
        throw std::runtime_error("network is not configured");
    }
    execute(blackhole_update(*active_, {flow}, ttl_ms));
}

} // namespace sx::networkd
