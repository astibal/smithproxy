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

#include <proxy/mitmhost.hpp>
#include <proxy/mitmcom.hpp>
#include <proxy/flowctx.hpp>
#include <proxy/mitmproxy.hpp>
#include <proxy/nbrhood.hpp>
#include <display.hpp>
#include <log/logger.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <inspect/sigfactory.hpp>
#include <inspect/sxsignature.hpp>
#include <inspect/engine/http.hpp>
#include <inspect/engine.hpp>

std::string MitmHostCX::to_string(int verbosity) const {

    std::stringstream ret;

    if(verbosity > iINF) {
        ret << "MitmHostCX:";

        if (parent_proxy()) {
            ret << "[" << parent_flag() << "]:";
        }
    }
    ret << "<" << AppHostCX::to_string(verbosity) << ">";

    return ret.str();
}


MitmHostCX::MitmHostCX(baseCom* c, const char* h, const char* p ) : AppHostCX::AppHostCX(c,h,p) {
    ClassChar = 'M';
    _deb("MitmHostCX: constructor %s:%s", h, p);
    load_signatures();
}

MitmHostCX::MitmHostCX( baseCom* c, int s ) : AppHostCX::AppHostCX(c,s) {
    ClassChar = 'M';
    _deb("MitmHostCX: constructor %d", s);
    load_signatures();
}

MitmHostCX* MitmHostCX::from_baseHostCX(baseHostCX* ptr) {
    if(not ptr) return nullptr;

    if(ptr->ClassChar == 'M') {
        return static_cast<MitmHostCX*>(ptr);
    }
    else if(auto* mh = dynamic_cast<MitmHostCX*>(ptr) ; mh) {
        return mh;
    }
    return nullptr;
}

std::size_t MitmHostCX::process_in() {

    // eliminate this completely
    _if_deb {
        // incoming data are in the readbuf
        auto const *ptr = baseHostCX::readbuf()->data();
        auto len = baseHostCX::readbuf()->size();

        // our only processing: hex dup the payload to the log
        _dum("Incoming data(%s):\r\n %s", this->c_type(), hex_dump(ptr, static_cast<int>(len), 4, 0, true).c_str());
    }

    return baseHostCX::process_in();
}

void MitmHostCX::parent_proxy(Proxy* p, unsigned char flag) {
    AppHostCX::parent_proxy(p, flag);

    auto* owner = dynamic_cast<MitmProxy*>(p);
    if(owner) owner->attach_flow(*this, static_cast<char>(flag));
}

void MitmHostCX::run_engine() {
    auto& ctx = engine();
    if(not opt_engines_enabled or not ctx.signature) return;

    auto sig = std::dynamic_pointer_cast<MyDuplexFlowMatch>(ctx.signature);
    if(sig and not sig->sig_engine.empty()) {
        engine_run(sig->sig_engine, ctx);
    }
}

void MitmHostCX::load_signatures() {

    _deb("MitmHostCX::load_signatures: start");

    make_sig_states(starttls_sensor(), SigFactory::get().tls() );
    make_sig_states(base_sensor(), SigFactory::get().base());

    auto& factory_signatures = SigFactory::get().signature_tree();

    for(auto const& [name, index ]: factory_signatures.name_index) {

        auto factory_group = factory_signatures.group(name.c_str(), false);
        if(factory_group) {

            // look if we have group too
            auto my_group = signatures().group(name.c_str(), false);

            // create group if it doesn't exist
            if(not my_group) {
                auto n_index = signatures().group_add(name.c_str(), false); // add disabled group
                // assign my_group with a new index-ed group
                my_group = signatures().sensors_[n_index];
            }

            make_sig_states(my_group, factory_group);
        }
    }
    _deb("MitmHostCX::load_signatures: stop");
}


void MitmHostCX::engine_run(std::string const& name, sx::engine::EngineCtx &e) const {

    if(name == "http1") {
        sx::engine::http::v1::start(e);
    } else if(name == "http2") {
#ifdef USE_HTTP2
        sx::engine::http::v2::start(e);
#endif
    } else {
        _deb("unknown engine_run: %s", name.c_str());
    }
}



// End both legs, but leave object ownership and transaction cleanup to the proxy.
void MitmHostCX::terminate_signature_session(sx::inspect::Pcre2RuntimeError const& error) {

    signature_terminated_ = true;
    auto* owner = dynamic_cast<MitmProxy*>(parent_proxy());

    if(owner) owner->state().dead(true);
    if(peer()) peer()->shutdown();

    shutdown();

    try {
        signature_log.err("signature error: name='%s', reason=%s, code=%d, action=terminate",
                          error.signature_name,
                          sx::inspect::Pcre2Match::error_name(error.error_code()),
                          error.error_code());
    }
    catch(std::bad_alloc const&) {
        // Both legs are already shut down and the matcher counted the error.
        // A diagnostic allocation must not escape to the session worker.
    }
}

// Unified FlowCtx ingestion must not let a failure escape to the worker thread.
bool MitmHostCX::ingest(char side, buffer const& data) {

    if(signature_terminated_) return false;

    try {
        return AppHostCX::ingest(side, data);
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        terminate_signature_session(error);
        return false;
    }
}

// Legacy inspection also uses the same session-local termination policy.
void MitmHostCX::pre_read() {

    if(signature_terminated_) return;

    try {
        AppHostCX::pre_read();
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        terminate_signature_session(error);
    }
}

// Legacy inspection also uses the same session-local termination policy.
void MitmHostCX::post_read() {

    if(signature_terminated_) return;

    try {
        AppHostCX::post_read();
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        terminate_signature_session(error);
    }
}

// Legacy inspection also uses the same session-local termination policy.
void MitmHostCX::pre_write() {

    if(signature_terminated_) return;

    try {
        AppHostCX::pre_write();
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        terminate_signature_session(error);
    }
}

// Legacy inspection also uses the same session-local termination policy.
void MitmHostCX::post_write() {

    if(signature_terminated_) return;

    try {
        AppHostCX::post_write();
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        terminate_signature_session(error);
    }
}

void MitmHostCX::inspect(char side) {

    auto const cur_pos = cflow().pos_size();

    if(cur_pos > inspect_cur_flow_size) {
        _deb("MitmHostCX::inspect: flow size change: %d", cur_pos);
        inspect_flow_same_bytes = 0;
    }
    
    if(cur_pos > inspect_cur_flow_size ||
       (cur_pos == inspect_cur_flow_size &&
               flow().flow_queue().back().size() > inspect_flow_same_bytes) ) {

        if(cur_pos == inspect_cur_flow_size) {

            _deb("MitmHostCX::inspect: new data in the  same flow size %d", cur_pos);

        }

        auto set_app_name = [this](auto const& inspector) {
            auto& ctx = engine();
            if(not ctx.application_data) {
                ctx.application_data = std::make_shared<sx::engine::CustomApplicationData>(inspector->proto_name());
            }
        };

        _deb("MitmHostCX::inspect: inspector loop:");
        for(auto const& inspector: inspectors_) {

            bool for_me = inspector->interested(this);
            bool is_completed = inspector->completed();
            if( for_me && (! is_completed )) {
                inspector->update(this);
                
                inspect_verdict = inspector->verdict();
                inspect_verdict_response = inspector->verdict_response();

                _dia("MitmHostCX::inspect[%s]: verdict %d", inspector->c_type(), inspect_verdict);
                if(inspect_verdict == Inspector::OK) {
                    set_app_name(inspector);
                } else if (inspect_verdict == Inspector::CACHED) {
                    set_app_name(inspector);

                    // if connection can be populated by cache, close right side.
                    
                    baseHostCX* p = nullptr;
                    side == 'l' || side == 'L' ? p = peer() : p = this;

                    // NOTE: this doesn't have to be really the best idea, though it is working well
                    //       in most cases

                    auto* verdict_target = dynamic_cast<AppHostCX*>(p);
                    if(verdict_target != nullptr) {
                        inspector->apply_verdict(verdict_target);

                        break;
                    } else {
                        _err("cannot apply verdict on generic cx");
                    }
                } 
            }
        }
        _deb("MitmHostCX::inspect: inspector loop end.");
        
        inspect_cur_flow_size = cur_pos;
        inspect_flow_same_bytes  = flow().flow_queue().back().size();
    }
}


void MitmHostCX::on_detect(std::shared_ptr<duplexFlowMatch> x_sig, flowMatchState& s, vector_range& r) {

    auto sig_sig = std::dynamic_pointer_cast<MyDuplexFlowMatch>(x_sig);

    if(! sig_sig) {
        _war("signature of unknown attributes matched: %s", x_sig->name().c_str());
        return;
    }

    sig_sig->record_match();

    // on_detect receives complete signature hits. Use this same logger for
    // severity filtering and output, independently of proxy/inspect logging.
    signature_log.log(loglevel(sig_sig->sig_severity), signature_log.topic(),
                      "signature matched: cat='%s', name='%s'",
                      sig_sig->sig_category.c_str(), sig_sig->name().c_str());

    auto sigstring = string_format("%s/%s",
                                   sig_sig->sig_category.c_str(),
                                   sig_sig->name().c_str());
    matched_signatures_.emplace_back(sigstring);

    NbrHood::instance().apply(host(), [&sigstring](Neighbor& nbr) {
        if(not nbr.timetable.empty()) {
            nbr.timetable[0].labels.insert(sigstring);
        }
        return true;
    });

    auto prep_ctx = [&]() {
        auto& ctx = engine();
        ctx.origin = this;
        ctx.signature = x_sig;
        // Don't touch caller-supplied engine options.
    };

    if(not sig_sig->sig_engine.empty()) {
        prep_ctx();
    }

    // look if signature enables other groups
    if(auto const& gn = sig_sig->sig_enables;  not gn.empty()) {

        auto gi = signatures().group_index(gn.c_str());
        if(gi.has_value()) {

            _dia("signature enabled %s signature group", gn.c_str());
            signatures().set(gi.value(), true);
        }
    }
}

void MitmHostCX::on_starttls() {
    auto* owner = dynamic_cast<MitmProxy*>(parent_proxy());
    if(not owner) {
        _err("on_starttls: host context has no MitmProxy owner");
        return;
    }

    if(not owner->start_stop_tls().start(*this)) {
        _err("on_starttls: TLS transition rejected");
    }
}
