#include "cfgapi.hpp"
#include "cfg_serialization.hpp"
#include <service/networkd/config.hpp>
#include <sstream>
#include <service/network_context.hpp>
#include <service/networkd/client.hpp>
#include <service/networkd/editor.hpp>

namespace {
// Remove only editable fields present in the proposed section. A removed field
// stays in the saved copy, so the comparison below also detects deletions.
void remove_editable_fields(libconfig::Config& document, const libconfig::Setting& proposed) {
    auto& section = document.lookup("network");
    for(int i = 0; i < proposed.getLength(); ++i) {
        const auto* name = proposed[i].getName();
        const bool editable = sx::networkd::network_editable(name);
        if(editable && section.exists(name)) {
            section.remove(name);
        }
    }
}

// Service identity and opaque future fields must survive CLI edits unchanged.
// Compare isolated copies; never strip fields from the actual saved document.
void require_preserved_network_fields(const std::string& original, const std::string& document,
                                         const libconfig::Setting& proposed) {
    libconfig::Config saved_fields, proposed_fields;
    saved_fields.readString(original);
    proposed_fields.readString(document);

    remove_editable_fields(saved_fields, proposed);
    remove_editable_fields(proposed_fields, proposed);

    const auto saved = cfgapi_detail::serialize_config(saved_fields);
    const auto edited = cfgapi_detail::serialize_config(proposed_fields);
    const bool protected_fields_changed = saved != edited;
    if(protected_fields_changed) {
        throw std::runtime_error("unknown or restart-only network field changed");
    }
}

// The daemon parser expects separate documents. Strip the mounted network
// section from a copy of this same revision, leaving the live tree untouched.
std::string proxy_document_for_network(libconfig::Config& tree) {
    const auto logical = cfgapi_detail::serialize_config(tree);
    if(!logical) {
        throw std::runtime_error("cannot snapshot proxy configuration");
    }

    libconfig::Config proxy;
    proxy.readString(*logical);
    proxy.getRoot().remove("network");
    const auto serialized = cfgapi_detail::serialize_config(proxy);
    if(!serialized) {
        throw std::runtime_error("cannot serialize proxy configuration");
    }
    return *serialized;
}
} // namespace

// The child receives only listener settings and network.cfg. Never forward
// the proxy policy, credentials or other archive resources across this boundary.
sx::networkd::config_documents CfgFactory::networkd_documents() const {
    if(!config_archive_ || !config_archive_->is_cftar() ||
       !config_archive_->archive().contains("network.cfg")) {
        return {};
    }

    std::ostringstream settings;
    settings << std::boolalpha << "settings = { accept_tproxy = " << accept_tproxy
             << "; accept_redirect = " << accept_redirect
             << "; plaintext_port = " << std::stoi(listen_tcp_port)
             << "; ssl_port = " << std::stoi(listen_tls_port)
             << "; udp_port = " << std::stoi(listen_udp_port)
             << "; dtls_port = " << std::stoi(listen_dtls_port)
             << "; quic_port = " << std::stoi(listen_quic_port)
             << "; quic_workers = " << num_workers_quic << "; };";
    return {settings.str(), config_archive_->archive().at("network.cfg").data};
}

// Called after the PID claim and before dropping Core's startup privileges.
// The reload worker starts later, after the remaining brokers are ready.
bool CfgFactory::start_networkd() {
    try {
        auto documents = networkd_documents();
        auto collector = std::make_shared<sx::networkd::netd_collector>(
            [this](sx::networkd::event_level level, const std::string& message) {
                const auto severity = level == sx::networkd::event_level::error ? ERR
                    : level == sx::networkd::event_level::warning ? WAR : NOT;
                log.event(severity, "NetworkD: %s", message.c_str());
            });
        // A single master switch or individual topics use the existing log targets.
        collector->trace = [](const std::string& topic, const std::string& text) {
            const logan_lite all{"network"};
            if(*all.level() >= DEB) all.deb("%s: %s", topic.c_str(), text.c_str());
            else logan_lite{"network." + topic}.deb("%s", text.c_str());
        };
        collector->watching = [] {
            for(const char* topic : {"network", "network.interfaces", "network.nft", "network.routing",
                                     "network.health", "network.lifecycle", "network.ipc"}) {
                if(*logan_lite{topic}.level() >= DEB) return true;
            }
            return false;
        };
        collector->start(std::move(documents));
        networkd_events_id_ = networkd_events_service_.add(collector, std::chrono::seconds(2));
        if(!networkd_events_id_) throw std::runtime_error("cannot register NetworkD worker");
        networkd_events_collector_ = std::move(collector);
        return true;
    } catch(const std::exception& error) {
        log.err("NetworkD startup failed: %s", error.what());
        return false;
    }
}

// Publish only committed state, after the entire reload has succeeded.
void CfgFactory::reload_networkd() {
    std::lock_guard<std::recursive_mutex> guard(lock_);

    if(networkd_events_collector_ && !LOAD_ERRORS) {
        networkd_events_collector_->submit(networkd_documents());
    }
}

// Stop the worker before closing the endpoint and reaping the child.
void CfgFactory::stop_networkd() {
    networkd_events_service_.stop();
    if(networkd_events_id_) {
        networkd_events_service_.remove(networkd_events_id_);
        networkd_events_id_ = 0;
    }
    std::lock_guard<std::recursive_mutex> guard(lock_);
    networkd_events_collector_.reset();
}

// The configuration writer must never wait for the child's response.
std::string CfgFactory::diagnose_network(const std::string& command, const std::string& actor) {
    std::shared_ptr<sx::networkd::netd_collector> collector;
    {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        collector = networkd_events_collector_;
    }
    if(!collector) throw std::runtime_error("NetworkD supervisor unavailable");

    const bool control = command == "stop" || command == "start" || command == "restart" ||
                         command == "pause" || command == "resume" || command == "reload" ||
                         command == "rebuild";
    if(control) log.event(NOT, "NetworkD: %s requested by %s", command.c_str(), actor.c_str());

    auto text = collector->diagnose(command);
    if(command != "interfaces" && command != "status") return text;

    // Roles remain authoritative in Core. The worker reports its applied selection.
    const auto snapshot = sx::net::NetworkCtx::instance().snapshot();
    if(!snapshot || !snapshot->valid) return text + "\nCore topology unavailable";

    std::ostringstream out;
    out << text << "\nCore interfaces (generation " << snapshot->generation << ")\n";
    for(const auto& item : snapshot->interfaces) {
        out << "  " << item.name << "  role=" << item.role
            << "  uplink=" << (snapshot->uplinks.count(item.index) ? "yes" : "no") << '\n';
    }
    return out.str();
}

// Validate the mounted document against the same candidate's proxy listeners.
// This runs before a revision is applied and again before archive publication.
std::string CfgFactory::prepare_network_document(libconfig::Config& tree) const {
    const bool stored = config_archive_ && config_archive_->is_cftar() &&
                        config_archive_->archive().contains("network.cfg");
    // Ordinary proxy archives remain valid without a network document.
    if(!stored) {
        if(tree.exists("network")) {
            throw std::runtime_error("migrate network first");
        }
        return {};
    }
    if(!tree.exists("network")) {
        throw std::runtime_error("network section cannot be removed");
    }

    // Retain the original bytes, including comments, when nothing changed.
    const auto& original = config_archive_->archive().at("network.cfg").data;
    const auto document = sx::networkd::network_document(tree, original);
    if(document == original) {
        return document;
    }

    // Preserve fields which the CLI is not allowed to edit.
    require_preserved_network_fields(original, document, tree.lookup("network"));

    // Validate both documents from the same proposed revision with the daemon's
    // parser. Kernel and topology checks still happen when Networkd applies it.
    const auto proxy = proxy_document_for_network(tree);
    sx::networkd::parse_config_files({proxy, document});
    return document;
}
