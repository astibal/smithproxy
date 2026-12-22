#include <ossl_util.hpp>
#include "jsonize.hpp"
#include <libconfig.h++>

namespace jsonize {

    using namespace nlohmann;

    nlohmann::json from(sx::proxy::SessionEpitaph const& what) {

        nlohmann::json info = {
            {"session", what.connection_label},
            {"policy", what.policy},
            {"bytes_up", what.bytes_up},
            {"bytes_down", what.bytes_down},
            {"ja4_ch", what.ja4_client_hello},
            {"ja4_ch_standard", what.ja4_client_hello_standard},
            {"ja4_ch_no_sni", what.ja4_client_hello_no_sni},
            {"ja4_ch_ignore_sni", what.ja4_client_hello_ignore_sni},
            {"ja4_sh", what.ja4_server_hello},
        };

        if(what.parent_connection_id && what.stream_id) {

            info["scope"] = "stream";
            info["parent_id"] = *what.parent_connection_id;
            info["stream_id"] = *what.stream_id;
        }

        return {{"info", std::move(info)}};
    }

    nlohmann::json from(baseCom *xcom, int verbosity) {

        nlohmann::json ret;

        auto *com = dynamic_cast<SSLCom *>(xcom);
        if (com and not com->opt.bypass) {

            auto ssl = com->get_SSL();
            auto session = socle::ossl::session_details(ssl);

            if (session) {
                ret["version"] = session->transport_version;
                ret["cipher"] = session->cipher;
                ret["has_ticket"] = session->has_ticket;
                if (session->has_ticket) {
                    ret["ticket"]["lifetime_hint"] = session->ticket_lifetime_hint;
                }

                if (!com->is_server()) {
                    std::vector<std::string> ext_flags;
                    if (!com->verify_extended_info().empty()) {
                        for (auto const &ei: com->verify_extended_info()) {
                            ext_flags.emplace_back(MitmProxy::verify_flag_string_extended(ei));
                        }
                    }

                    ret["verify"] = {
                            {"origin",        SSLCom::verify_origin_str(com->verify_origin())},
                            {"sx_flag",       MitmProxy::verify_flag_string(com->verify_get())},
                            {"extended_info", ext_flags}
                    };

                }

                auto sni = socle::ossl::server_name(ssl);
                if (sni) {
                    ret["sni"] = *sni;
                }

                if (not com->alpn().empty()) {
                    ret["alpn"] = com->alpn();
                }

                auto scts = SSL_get0_peer_scts(ssl);
                int scts_len = sk_SCT_num(scts);

                if (scts_len > 0 and verbosity >= iDIA) {
                    nlohmann::json sct_entries;
                    auto* connection_context = SSL_get_SSL_CTX(ssl);
                    const CTLOG_STORE *log_store = connection_context
                        ? SSL_CTX_get0_ctlog_store(connection_context) : nullptr;

                    for (int i = 0; i < scts_len; i++) {
                        nlohmann::json sct_detail;

                        auto sct = sk_SCT_value(scts, i);

                        unsigned char *sct_logid{};
                        size_t sct_logid_len = 0;
                        sct_logid_len = SCT_get0_log_id(sct, &sct_logid);
                        if (sct_logid_len > 0)
                            sct_detail["sctlog_id"] = hex_print(sct_logid, sct_logid_len);

                        auto val_stat = SCT_get_validation_status(sct);
                        sct_detail["sctlog_status"] = socle::com::ssl::SCT_validation_status_str(val_stat);

                        if (verbosity >= iDEB) {
                            BioMemory bm;
                            SCT_print(sct, bm, 4, log_store);
                            sct_detail["sctlog_txt"] = bm.str();
                        }

                        sct_entries.push_back(sct_detail);
                    }

                    ret["sct"] = sct_entries;
                }
            }
        }

        return ret;
    }


    nlohmann::json from(MitmProxy *what, int verbosity) {
        nlohmann::json ret;

        std::vector<nlohmann::json> left;
        std::vector<nlohmann::json> right;


        auto host_to_json = [verbosity](baseHostCX *cx) -> nlohmann::json {
            nlohmann::json cret;
            if (auto *mh = dynamic_cast<MitmHostCX *>(cx); mh != nullptr) {
                cret = jsonize::from(mh, verbosity);
            }
            return cret;
        };

        {
            for (auto ii: what->lbs()) left.emplace_back(host_to_json(ii));
            for (auto ii: what->ls()) left.emplace_back(host_to_json(ii));
            for (auto ii: what->lda()) left.emplace_back(host_to_json(ii));
            for (auto ii: what->lpc()) left.emplace_back(host_to_json(ii));

            for (auto ii: what->rbs()) right.emplace_back(host_to_json(ii));
            for (auto ii: what->rs()) right.emplace_back(host_to_json(ii));
            for (auto ii: what->rda()) right.emplace_back(host_to_json(ii));
            for (auto ii: what->rpc()) right.emplace_back(host_to_json(ii));

        }

        if (left.empty()) {
            left.emplace_back(jsonize::from((MitmHostCX *) nullptr, verbosity));
        }
        if (right.empty()) {
            right.emplace_back(jsonize::from((MitmHostCX *) nullptr, verbosity));
        }

        ret["oid"] = what->to_connection_ID();
        if (auto http = what->http_diagnostics(); !http.empty()) {
            ret["http"] = std::move(http);
        }
        if (auto h3 = what->protocol_diagnostics(); !h3.empty()) {
            ret["http3"] = std::move(h3);
        }

        if(auto classifications = what->sift_classifications(); !classifications.empty()) {
            ret["classification"]["sift"] = std::move(classifications);
        }
        if(auto classifications = what->lored_classifications(); !classifications.empty()) {
            ret["classification"]["lored"] = std::move(classifications);
        }
        if(auto status = what->lored_status(); !status.empty()) {
            ret["classification"]["lored_status"] = std::move(status);
        }

        if (auto const protocol = what->session_protocol(); !protocol.empty()) {
            for (auto& endpoint : left) endpoint["com"] = protocol;
            for (auto& endpoint : right) endpoint["com"] = protocol;
        }

        ret["left"] = left;
        ret["right"] = right;


        if (verbosity > DIA) {
            ret["has_parent"] = {(what->parent() != nullptr)};
            ret["is_root"] = what->pollroot();
        }

        if (verbosity >= INF) {
            ret["policy"] = what->matched_policy();

            ret["stats"]["speed"] = {
                    {"up_str",   number_suffixed(what->stats().mtr_up.get() * 8) + "bps"},
                    {"down_str", number_suffixed(what->stats().mtr_down.get() * 8) + "bps"},
                    {"up",       what->stats().mtr_up.get()},
                    {"down",     what->stats().mtr_down.get()}
            };

            ret["stats"]["counters"] = {
                    {"bytes_up",   what->stats().mtr_up.total()},
                    {"bytes_down", what->stats().mtr_down.total()}
            };

            ret["stats"]["flow"] = {
                    {"size", what->first_left() ? what->first_left()->flow().flow_queue().size() : 0}
            };
        }


        return ret;
    }


    nlohmann::json from(MitmHostCX *what, int verbosity) {
        nlohmann::json ret;

        if (what) {
            auto h = what->host().empty() ? "0.0.0.0" : what->host();
            auto p = what->port().empty() ? "0" : what->port();
            auto c = what->com() ? what->com()->shortname() : "none";
            if (c.empty()) c = "unknown";

            ret["host"] = h;
            ret["port"] = p;
            ret["com"] = c;
            if (verbosity >= DIA && what->readbuf() && what->writebuf()) {
                ret["buffers"] = {
                    {"read", {{"size", what->readbuf()->size()}, {"capacity", what->readbuf()->capacity()}}},
                    {"write", {{"size", what->writebuf()->size()}, {"capacity", what->writebuf()->capacity()}}}
                };
            }
        } else {
            ret["host"] = "0.0.0.0";
            ret["port"] = "0";
            ret["com"] = "none";
        }

        return ret;
    }

}
