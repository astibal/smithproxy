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

#include <vars.hpp>
#include <policy/policy.hpp>

#include <charconv>
#include <optional>

using namespace socle;

namespace {

std::optional<unsigned short> parse_policy_port(std::string_view text) {
    unsigned int value = 0;
    auto const [end, error] = std::from_chars(
        text.data(), text.data() + text.size(), value);
    if(error != std::errc{} || end != text.data() + text.size() ||
       value > 65535U) {
        return std::nullopt;
    }
    return static_cast<unsigned short>(value);
}

bool complete_policy_endpoints(std::vector<baseHostCX*> const& endpoints) {
    return std::all_of(endpoints.begin(), endpoints.end(),
        [](baseHostCX const* endpoint) {
            return endpoint != nullptr && endpoint->com() != nullptr;
        });
}

}

std::string PolicyRule::to_string(int verbosity) const {

    std::stringstream from;
    from << "PolicyRule: ";
    if(!ingress_role.empty()) from << " ingress_role=" << ingress_role;
    if(!egress_role.empty()) from << " egress_role=" << egress_role;

    if(is_disabled) {
        from << " -- DISABLED -- ";
    }
    else if(cfg_err_is_disabled) {
        from << " -- ERR_DISABLED -- ";
    }
    else if(cfg_err_is_degraded) {
        from << " -- ERR_DEGRADED -- ";
    }


    switch(proto ? proto->value() : -1) {
        case 6:
            from << "[tcp] ";
            break;
        case 17:
            from << "[udp] ";
            break;
        default:
            if(proto) {
                from << string_format(" [proto-%d] ", proto->value());
            } else {
                from << "[invalid-proto] ";
            }
    }

    for(auto const& it: src) {

        from << "[";
        if(verbosity > iDIA) {
            from << string_format("(0x%x)", this);
        }
        from << it->value()->str() << "]";
    }
    from << ":";

    if(not src_ports.empty()) {
        for (auto const &it: src_ports) {
            if (it->value().first == 0 && it->value().second == 65535)
                from << "(*) ";
            else
                from << string_format("(%d,%d) ", it->value().first, it->value().second);
        }
    }
    else {
        from << "(*) ";
    }
    
    std::stringstream to;

    for(auto const& it: dst) {
        to << "[" << it->value()->str() << "]";
    }
    to << ":";

    if(not dst_ports.empty()) {
        for (auto const &it: dst_ports) {
            if (it->value().first == 0 && it->value().second == 65535)
                to << "(*) ";
            else
                to << string_format("(%d,%d) ", it->value().first, it->value().second);
        }
    }
    else {
        to << "(*) ";
    }
    
    std::stringstream out;
    out << from.str() << "-> " << to.str() << "= ";
    
    switch(action) {
        case POLICY_ACTION_PASS:
            out << "ACCEPT";
            break;
        case POLICY_ACTION_DENY:
            out << "DENY";
            break;
        default:
            out << "???";
    }
    
    switch(nat) {
        case POLICY_NAT_NONE:
            out << "(nonat)";
            break;
        case POLICY_NAT_AUTO:
            out << "(iface)";
            break;
        case POLICY_NAT_POOL:
            out << "( pool)";
            break;
        default:
            out << "(  ?  )";
            break;
    }


    if(verbosity > iINF)
        out << " [" << std::to_string(
            __atomic_load_n(&cnt_matches, __ATOMIC_RELAXED)) << "x]";
    
    out << ": ";

    auto print_profile = [&](const char* pref, auto const& sptr) {
        if(sptr) {
            out << string_format("\n    %s=%s", pref, sptr->element_name().c_str());

            // this would work only with debug builds where DEB is allowed
            if(verbosity > iDIA)
                out << string_format("  (0x%x) ",sptr.get());

        }
    };
    print_profile("auth", profile_auth);
    print_profile("tls", profile_tls);
    print_profile("ssh", profile_ssh);
    print_profile("det", profile_detection);
    print_profile("cont", profile_content);
    print_profile("alg_dns", profile_alg_dns);
    print_profile("script", profile_script);
    print_profile("routing", profile_routing);

    if(not features.empty()) {
        out << "\n    features=[ ";
        for(auto const& feat: features) {
            out << feat->value() << " ";
        }
        out << "]";
    }

    return out.str();
}


bool PolicyRule::match_addrgrp_cx(group_of_addresses const& sources, baseHostCX* cx) const {
    bool match = false;

    if(not cx) return false;
    
     if(sources.empty()) {
         return true;
    }

    std::optional<CidrAddress> address;
    try {
        address.emplace(cx->host());
    } catch(std::exception const&) {
        return false;
    }

    for(auto const& comp: sources) {

        if(not comp or not comp->value()) continue;

        if(comp->value()->match(address->cidr())) {
            _deb("PolicyRule::match_addrgrp_cx: comparing %s with rule %s: matched", address->ip().c_str(), comp->value()->str().c_str());
            match = true;
            break;
        } else {
            _deb("PolicyRule::match_addrgrp_cx: comparing %s with rule %s: not matched", address->ip().c_str(), comp->value()->str().c_str());
        }
    }

    return match;
}

bool PolicyRule::match_rangegrp_cx(group_of_ports const& ranges, baseHostCX* cx) const {
    bool match = false;

    if(not cx) return false;

    const auto parsed_port = parse_policy_port(cx->port());
    if(!parsed_port) return false;
    const auto p = *parsed_port;

    if(ranges.empty()) return true;

    for(auto const& comp: ranges) {

        if(not comp) continue;

        if((p >= comp->value().first) && (p <= comp->value().second)) {
            _deb("PolicyRule::match_rangergrp_cx: comparing %d with %s: matched", p, rangetos(comp->value()).c_str());
            match = true;
            break;
        } else {
            _deb("PolicyRule::match_rangergrp_cx: comparing %d with %s: not matched", p, rangetos(comp->value()).c_str());
        }
    }

    return match;
}

bool PolicyRule::match_rangegrp_vecx(group_of_ports const& ranges, std::vector<baseHostCX*> const& vecx) const {
    if(vecx.empty()) return true;

    int idx = -1;
    for(auto cx: vecx) {
        ++idx;

        if(not match_rangegrp_cx(ranges, cx)) {
            _deb("PolicyRule::match_rangegrp_vecx: item idx %d not matched", idx);
            return false;
        }
        _deb("PolicyRule::match_rangegrp_vecx: item idx %d matched", idx);
    }

    return true;
}


bool PolicyRule::match_addrgrp_vecx(group_of_addresses const& sources, std::vector<baseHostCX*> const& vecx)  const{
    if(vecx.empty()) return true;

    int idx = -1;
    for(auto cx: vecx) {
        ++idx;

        if(not match_addrgrp_cx(sources, cx)) {
            _deb("PolicyRule::match_addrgrp_vecx: item idx %d not matched", idx);
            return false;
        }
        _deb("PolicyRule::match_addrgrp_vecx: item idx %d matched", idx);
    }

    return true;
}

int PolicyRule::sock_2_net(int sock_type) const {
    switch (sock_type) {
        case SOCK_STREAM:
            return 6;
        case SOCK_DGRAM:
            return 17;
        default:
            return 0;
    }
}

bool PolicyRule::match_proto_cx(int acl_proto, const baseHostCX *cx) {

    bool ret = false;

    if( cx && cx->com()) {
        // Keep runtime I/O semantics separate from the transport matched by
        // policy.  This matters for logical streams carried inside QUIC: their
        // MitmProxy behaves like a stream, while the original flow is UDP.
        auto cx_proto = sock_2_net(cx->com()->policy_l4_proto());
        if( cx_proto != 0) {
            if(acl_proto == cx_proto) {
                ret = true;
            }
        }
    }
    return ret;
}



bool PolicyRule::match_proto_vecx(int acl_proto, std::vector<baseHostCX*> const& vec_cx) {

    if(vec_cx.empty()) return true;

    bool ret = false;
    for(auto cx: vec_cx) {
        if(match_proto_cx(acl_proto, cx)) {
            ret = true;
            continue;

        } else {
            ret = false;
            break;
        }
    }

    return ret;
}




bool PolicyRule::match(baseProxy* p, const sx::net::InterfaceSnapshot* network, bool count_match) {
    
    bool lmatch = false;
    bool lpmatch = false;
    bool rmatch = false;
    bool rpmatch = false;

    if(not p) {
        _err("PolicyRule::match: p is nullptr");
        return false;
    }

    if(is_disabled) {
        _dia("PolicyRule::match %s this policy is disabled", p->to_string(iINF).c_str());
        return false;
    }

    // Its intended scope cannot be reconstructed safely.  Stop selection at
    // this rule; policy_action() forces configuration errors to deny.
    if(cfg_err_is_disabled) return true;
    if(!ingress_role.empty() || !egress_role.empty()) {
        const auto owned = network ? std::shared_ptr<const sx::net::InterfaceSnapshot>{}
                                   : sx::net::NetworkCtx::instance().snapshot();
        auto left = p->ls(); left.insert(left.end(), p->lda().begin(), p->lda().end());
        auto right = p->rs(); right.insert(right.end(), p->rda().begin(), p->rda().end());
        if(!match_roles(left, right, network ? *network : *owned)) return false;
    }


    if((p->ls().empty() && p->lda().empty()) ||
       (p->rs().empty() && p->rda().empty()) ||
       !complete_policy_endpoints(p->ls()) ||
       !complete_policy_endpoints(p->lda()) ||
       !complete_policy_endpoints(p->rs()) ||
       !complete_policy_endpoints(p->rda())) {
        _err("PolicyRule::match: proxy has an incomplete endpoint set");
        return false;
    }

    {

        // compare if policy has proto match
        bool proto_match = false;
        int const proto_value = proto ? proto->value() : 0;

        if(proto_value != 0) {
            proto_match = match_proto_vecx(proto_value, p->ls()) &&
                          match_proto_vecx(proto_value, p->lda()) &&
                          match_proto_vecx(proto_value, p->rs()) &&
                          match_proto_vecx(proto_value, p->rda());

        } else {
            // proto 0 means we don't care
            proto_match = true;

        }

        if(!proto_match) goto end;

        lmatch = match_addrgrp_vecx(src,p->ls()) && match_addrgrp_vecx(src,p->lda());
        if(!lmatch) goto end;

        lpmatch = match_rangegrp_vecx(src_ports,p->ls()) && match_rangegrp_vecx(src_ports,p->lda());
        if(!lpmatch) goto end;

        rmatch = match_addrgrp_vecx(dst,p->rs()) && match_addrgrp_vecx(dst,p->rda());
        if(!rmatch) goto end;

        rpmatch = match_rangegrp_vecx(dst_ports,p->rs()) && match_rangegrp_vecx(dst_ports,p->rda());
        if(!rpmatch) goto end;

        end:

        if (proto_match && lmatch && lpmatch && rmatch && rpmatch) {
            _inf("PolicyRule::match %s OK", p->to_string(iINF).c_str());
            if(count_match) __atomic_fetch_add(&cnt_matches, 1U, __ATOMIC_RELAXED);

            return true;

        } else {
            _dia("PolicyRule::match %s FAILED: %d-%d:%d->%d:%d", p->to_string(iINF).c_str(), proto_value, lmatch, lpmatch, rmatch, rpmatch);
        }

    }

    return false;
}

bool PolicyRule::match(std::vector<baseHostCX*>& l, std::vector<baseHostCX*>& r,
                       const sx::net::InterfaceSnapshot* network, bool count_match) {
    bool lmatch = false;
    bool lpmatch = false;
    bool rmatch = false;
    bool rpmatch = false;
    

    std::string ls("???");
    std::string rs("???");

    if(not l.empty() and l[0]) {
        ls = l[0]->str();
    }
    if(not r.empty() and r[0]) {
        rs = r[0]->str();
    }

    if(l.empty() or r.empty() ||
       !complete_policy_endpoints(l) ||
       !complete_policy_endpoints(r)) {
        _dia("PolicyRule::match_lr: incomplete endpoint set");
        return false;
    }

    if(is_disabled) {
        _dia("PolicyRule::match_lr %s <+> %s - this policy is disabled", ls.c_str(), rs.c_str());
        return false;
    }

    if(cfg_err_is_disabled) return true;
    if(!ingress_role.empty() || !egress_role.empty()) {
        const auto owned = network ? std::shared_ptr<const sx::net::InterfaceSnapshot>{}
                                   : sx::net::NetworkCtx::instance().snapshot();
        if(!match_roles(l, r, network ? *network : *owned)) return false;
    }


    // compare if policy has proto match
    bool proto_match = false;
    int const proto_value = proto ? proto->value() : 0;

    if(proto_value != 0) {
        proto_match = match_proto_vecx(proto_value, l) &&
                      match_proto_vecx(proto_value, r);

    } else {
        // proto 0 means we don't care
        proto_match = true;

    }

    if(!proto_match) goto end;

    lmatch = match_addrgrp_vecx(src,l);
    if(!lmatch) goto end;

    lpmatch = match_rangegrp_vecx(src_ports,l);
    if(!lpmatch) goto end;

    rmatch = match_addrgrp_vecx(dst,r);
    if(!rmatch) goto end;

    rpmatch = match_rangegrp_vecx(dst_ports,r);
    if(!rpmatch) goto end;
    
    
    if(*log.level() >= DEB ) {
        for(auto i: l) _dum("PolicyRule::match_lr L: %s", i->str().c_str());
        for(auto i: r) _dum("PolicyRule::match_lr R: %s", i->str().c_str());
        _deb("PolicyRule::match_lr Success: %d-%d:%d->%d:%d", proto_value, lmatch, lpmatch, rmatch, rpmatch);
    }

    end:

    if (proto_match && lmatch && lpmatch && rmatch && rpmatch) {
        _inf("PolicyRule::match_lr %s <+> %s OK", ls.c_str(), rs.c_str());
        if(count_match) __atomic_fetch_add(&cnt_matches, 1U, __ATOMIC_RELAXED);
        
        return true;
    } else {
        _dia("PolicyRule::match_lr %s <+> %s FAILED: %d-%d:%d->%d:%d", ls.c_str(), rs.c_str(), proto_value, lmatch, lpmatch, rmatch, rpmatch);
    }

    return false;
}

bool PolicyRule::match_roles(const std::vector<baseHostCX*>& left,
                             const std::vector<baseHostCX*>& right,
                             const sx::net::InterfaceSnapshot& network) const {
    if(cfg_err_is_disabled) return true;
    static const logan_lite log{"policy.roles"};
    auto matches = [&](const auto& endpoints, const std::string& role, bool ingress) {
        if(role.empty()) return true;
        const char* side = ingress ? "ingress" : "egress";

        if(endpoints.empty()) {
            _deb("policy=%s side=%s result=no-endpoints", policy_name.c_str(), side);
            return false;
        }
        for(auto* cx : endpoints) {
            if(!cx || !cx->com()) {
                _deb("policy=%s side=%s result=no-endpoint-transport", policy_name.c_str(), side);
                return false;
            }
            const auto ifindex = ingress ? cx->com()->ingress_ifindex() : cx->com()->egress_ifindex();
            const auto actual = network.interface_role(ifindex);
            const bool matched = actual && *actual == role;

            _deb("policy=%s side=%s generation=%llu ifindex=%u expected=%s actual=%s matched=%d",
                 policy_name.c_str(), side, static_cast<unsigned long long>(network.generation),
                 ifindex, role.c_str(), actual ? actual->c_str() : "unknown", matched);

            if(!matched) return false;
        }
        return true;
    };
    return matches(left, ingress_role, true) && matches(right, egress_role, false);
}
