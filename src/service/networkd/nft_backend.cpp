#include "worker_log.hpp"
#include "nft_backend.hpp"
#include "interfaces.hpp"
#include <nftables/libnftables.h>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <chrono>
#include <sstream>

namespace sx::networkd {

// Keep buffers private: library diagnostics must not leak into the wire protocol.
nft_backend::nft_backend() : context_(nft_ctx_new(NFT_CTX_DEFAULT)) {
    if(!context_) {
        throw std::runtime_error("cannot allocate nftables context");
    }
    const bool output_ready = nft_ctx_buffer_output(context_) == 0;
    const bool error_ready = nft_ctx_buffer_error(context_) == 0;
    if(!output_ready || !error_ready) {
        nft_ctx_free(context_);
        context_ = nullptr;
        throw std::runtime_error("cannot buffer nftables diagnostics");
    }
    nft_ctx_input_set_flags(context_, NFT_CTX_INPUT_NO_DNS);
    nft_ctx_output_set_flags(context_, NFT_CTX_OUTPUT_JSON | NFT_CTX_OUTPUT_NUMERIC_ALL);
}

// Closing the netlink socket releases ephemeral tables; timed leases persist.
nft_backend::~nft_backend() {
    // A timed lease may outlive Core. Drop only an empty table that this
    // netlink socket owns. An unreadable snapshot must preserve the leases.
    if(active_) {
        try {
            const auto table = active_->table + "_blackhole";
            const auto snapshot = nlohmann::json::parse(execute("list table inet " + table + "\n"));
            bool empty = true;
            for(const auto& item : snapshot.at("nftables")) {
                if(item.contains("element") ||
                   (item.contains("set") && item.at("set").contains("elem"))) {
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
std::string nft_backend::execute(const std::string& commands) {
    if(nft_run_cmd_from_buffer(context_, commands.c_str()) != 0) {
        const char* diagnostic = nft_ctx_get_error_buffer(context_);
        throw std::runtime_error(diagnostic ? diagnostic : "nftables transaction failed");
    }
    const char* output = nft_ctx_get_output_buffer(context_);
    return output ? output : "";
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
    const auto snapshot = execute("list ruleset\n");
    const auto priorities = choose_priorities(config, snapshot);
    worker_log::debug("nft", "generating table=%s placement=%s paused=%d",
                      config.table.c_str(), config.placement.c_str(), int(config.paused));
    const auto signature =
        interception_rules(config, priorities, false) + blackhole_rules(config, priorities);
    auto next = std::make_unique<configuration>(config);
    if(!force && active_ && signature == last_rules_) {
        worker_log::debug("nft", "rules unchanged, skipping transaction");
        active_ = std::move(next);
        return;
    }

    bool existing_blackhole = false;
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
        }
    }

    std::string commands = interception_rules(config, priorities, bool(active_));
    if(!existing_blackhole) {
        commands += blackhole_rules(config, priorities);
    } else {
        // An orphaned persistent table may be reclaimed; a live owner prevents takeover.
        // Ownership must be committed before adding base chains to an orphaned table.
        // This changes no rules or leases; the following replacement remains atomic.
        execute("add table inet " + blackhole_table + " { flags owner, persist; }\n");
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
        const auto generated = blackhole_rules(config, priorities, suffix);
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
    ++transactions_;
    active_ = std::move(next);
    last_rules_ = signature;
    // The transaction is already committed. A diagnostic read must not cause
    // the caller to roll back routing underneath the now-active firewall.
    expected_table_.clear();
    try {
        expected_table_ = execute("list table inet " + active_->table + "\n");
    } catch(const std::exception&) {
        worker_log::warn("nft", "transaction committed but table verification unavailable");
    }
}

// The comparison baseline is captured after a successful kernel transaction.
// A generated preview uses today's topology without mutating that baseline.
std::string nft_backend::inspect(operation op, configuration config) {
    if(!active_) throw std::runtime_error("firewall inactive");
    std::ostringstream out;

    if(op == operation_status || op == operation_stats) {
        out << "Table: inet " << active_->table << " (" << active_->placement << ")\n"
            << "Applied interfaces:";
        for(const auto& name : active_->interfaces) out << ' ' << name;
        out << "\nFirewall transactions: " << transactions_;
        return out.str();
    }

    if(op == operation_rules_generated) {
        config.interfaces = resolve_interfaces(config.interfaces);
        const auto priorities = choose_priorities(config, execute("list ruleset\n"));
        return interception_rules(config, priorities, false);
    }

    const auto command = "list table inet " + active_->table + "\n";
    if(op == operation_rules_list) {
        // Use native nft syntax for operators. Restore JSON even on read failure.
        struct restore_output {
            nft_ctx* ctx;
            unsigned flags;
            ~restore_output() { nft_ctx_output_set_flags(ctx, flags); }
        } restore{context_, nft_ctx_output_get_flags(context_)};
        nft_ctx_output_set_flags(context_, NFT_CTX_OUTPUT_HANDLE | NFT_CTX_OUTPUT_NUMERIC_ALL);
        return execute(command);
    }

    const auto live = rule_lines(execute(command));

    if(expected_table_.empty()) throw std::runtime_error("no verified firewall snapshot");
    const auto applied = rule_lines(expected_table_);
    if(applied == live) return "Interception table: OK";
    if(op == operation_rules_check) return "Interception table: OUT_OF_SYNC (see rules diff)";

    return rule_diff(applied, live);
}

// Owner-protected tables should remain identical between our transactions.
void nft_backend::check() {
    if(!active_ || expected_table_.empty()) {
        throw std::runtime_error("firewall is not ready");
    }
    const auto actual = execute("list table inet " + active_->table + "\n");
    if(rule_lines(actual) != rule_lines(expected_table_)) {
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
