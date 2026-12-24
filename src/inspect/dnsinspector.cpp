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

#include <inspect/dnsinspector.hpp>

#include <algorithm>
#include <cctype>
#include <limits>
#include <unordered_set>

namespace {
bool dns_names_equal(std::string_view left, std::string_view right) {
    while(!left.empty() && left.back() == '.') left.remove_suffix(1);
    while(!right.empty() && right.back() == '.') right.remove_suffix(1);
    if(left.size() != right.size()) return false;
    for(std::size_t i = 0; i < left.size(); ++i) {
        const auto l = static_cast<unsigned char>(left[i]);
        const auto r = static_cast<unsigned char>(right[i]);
        if(std::tolower(l) != std::tolower(r)) return false;
    }
    return true;
}

std::string normalized_dns_name(std::string value) {
    while(!value.empty() && value.back() == '.') value.pop_back();
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::optional<DNS_Inspector::dns_observation> make_dns_observation(
    AppHostCX const& cx, DNS_Response const& response) {
    if(response.questions().size() != 1) return std::nullopt;

    auto const& question = response.questions().front();
    if(question.rec_class != 1 || (question.rec_type != A && question.rec_type != AAAA))
        return std::nullopt;

    DNS_Inspector::dns_observation observation;
    observation.client_address = cx.chost();
    observation.hostname = normalized_dns_name(question.rec_str);
    if(observation.client_address.empty() || observation.hostname.empty()) return std::nullopt;

    std::unordered_set<std::string> permitted_names {observation.hostname};
    std::unordered_set<std::string> seen_cnames;
    uint32_t minimum_ttl = std::numeric_limits<uint32_t>::max();

    // CNAME records are not required to be ordered on the wire. Grow the set
    // from the queried name until no additional trusted edge is discovered.
    for(std::size_t pass = 0; pass < response.answers().size(); ++pass) {
        bool changed = false;
        for(auto const& answer : response.answers()) {
            if(answer.class_ != 1 || answer.type_ != CNAME || answer.ttl_ == 0 ||
               answer.rdata_name_.empty() ||
               permitted_names.count(normalized_dns_name(answer.qname_)) == 0) {
                continue;
            }

            auto target = normalized_dns_name(answer.rdata_name_);
            if(target.empty()) continue;
            if(seen_cnames.insert(target).second) observation.cname_chain.push_back(target);
            changed |= permitted_names.insert(std::move(target)).second;
            minimum_ttl = std::min(minimum_ttl, answer.ttl_);
        }
        if(!changed) break;
    }

    std::unordered_set<std::string> seen_addresses;
    for(auto const& answer : response.answers()) {
        if(answer.class_ != 1 || answer.type_ != question.rec_type || answer.ttl_ == 0 ||
           permitted_names.count(normalized_dns_name(answer.qname_)) == 0) {
            continue;
        }

        auto address = answer.ip(false);
        if(!address.empty() && seen_addresses.insert(address).second) {
            observation.addresses.push_back(std::move(address));
            minimum_ttl = std::min(minimum_ttl, answer.ttl_);
        }
    }

    if(observation.addresses.empty() || minimum_ttl == std::numeric_limits<uint32_t>::max())
        return std::nullopt;

    observation.ttl_seconds = minimum_ttl;
    return observation;
}
}


bool DNS_Inspector::dns_prefilter(AppHostCX *cx) {
    auto port = cx->com()->nonlocal_dst_port();
    return port == 53;
}

bool DNS_Inspector::interested(AppHostCX* cx) const {
    return DNS_Inspector::dns_prefilter(cx);
}

void DNS_Inspector::update(AppHostCX* cx) {

    // not entirely sure why we lock whole datagramcom, if we operate on flow and write to DNS cache
    //std::lock_guard<std::recursive_mutex> l(DatagramCom::lock);


    duplexFlow& flow = cx->flow();
    _dia("DNS_Inspector::update[%s]: stage %d start (flow size %d, last flow entry data length %d)", cx->c_type(), stage,
         flow.flow_queue().size(),
         flow.flow_queue().back().size());

    /* INIT */

    if(!in_progress()) {
        if(cx->com()->l4_proto() == SOCK_STREAM)
            is_tcp = true;

        in_progress(true);
    }


    auto const& last_flow_entry = flow.flow_queue().back();


    std::shared_ptr<DNS_Packet> ptr;

    auto shallow_xbuf = last_flow_entry.data()->view();

    unsigned int mem_pos = 0;
    size_t red = 0;

    auto next_packet = [&]() -> std::optional<buffer> {
        if (red >= shallow_xbuf.size())
            return std::nullopt;

        if (!is_tcp)
            return shallow_xbuf.view(red, shallow_xbuf.size() - red);

        const size_t remaining = shallow_xbuf.size() - red;
        if (remaining < sizeof(uint16_t)) {
            _dia("DNS_Inspector::update[%s]: incomplete DNS/TCP length prefix", cx->c_type());
            return std::nullopt;
        }

        const auto data_size = ntohs(shallow_xbuf.get_at<uint16_t>(red));
        if (remaining - sizeof(uint16_t) < data_size) {
            _dia("DNS_Inspector::update[%s]: not enough DNS data in TCP stream: expected %d, but having %d. Waiting for more.",
                 cx->c_type(), data_size, remaining - sizeof(uint16_t));
            return std::nullopt;
        }

        red += sizeof(uint16_t);
        return shallow_xbuf.view(red, data_size);
    };

    auto mem_len = shallow_xbuf.size();
    if(last_flow_entry.source() == 'r') {

        stage = 0;
        std::size_t messages = 0;
        while(red < shallow_xbuf.size()) {
            if(messages >= maximum_outstanding_requests + 1) {
                _war("DNS_Inspector::update[%s]: too many messages in one input block",
                     cx->c_type());
                cx->writebuf()->clear();
                cx->error(true);
                break;
            }

            ptr = std::make_shared<DNS_Request>();

            auto packet = next_packet();
            if (!packet)
                break;
            buffer cur_buf = std::move(*packet);
            auto load_status = ptr->load(&cur_buf);

            if(not load_status) {
                break;
            }

            auto cur_red = load_status.value();

            // A TCP length prefix and a UDP datagram each define exactly one
            // DNS message. Never reinterpret trailing UDP bytes as another
            // transaction: the receiving resolver may ignore them entirely.
            if (cur_red != cur_buf.size())
                break;

            if (cur_red == 0) { cur_red = cur_buf.size(); }
            ++messages;

            _dia("DNS_Inspector::update[%s]: red  %d, load returned %d", cx->c_type(), red, cur_red);
            _deb("DNS_Inspector::update[%s]: flow: %s", cx->c_type(), cx->flow().hr().c_str());

            // on success write to requests_

            red += is_tcp ? cur_buf.size() : cur_red;

            auto const request_id = ptr->id();
            auto existing = requests_.find(request_id);
            if (existing != requests_.end()) {
                _not("DNS_Inspector::update[%s]: detected re-sent request", cx->c_type());
                requests_.erase(existing);
            } else if(requests_.size() >= maximum_outstanding_requests) {
                _war("DNS_Inspector::update[%s]: too many outstanding requests", cx->c_type());
                cx->writebuf()->clear();
                cx->error(true);
                break;
            }

            _dia("DNS_Inspector::update[%s]: adding key 0x%x red=%d, buffer_size=%d, ptr=0x%x", cx->c_type(),
                 request_id, red, cur_buf.size(), ptr.get());
            requests_.emplace(request_id, std::dynamic_pointer_cast<DNS_Request>(ptr));

            _deb("DNS_Inspector::update[%s]: this 0x%x, requests size %d", cx->c_type(), this,
                 requests_.size());

            cx->idle_delay(30);

            _dia("DNS_Inspector::update[%s]: finishing reading from buffers: red=%d, buffer_size=%d", cx->c_type(),
                 red, shallow_xbuf.size());

            // A verdict belongs to one request. Never let a previous cached
            // response leak into a cache miss, an expired entry, or another
            // record type on a persistent TCP connection.
            verdict(OK);
            cached_response.reset();

            // The cache key describes exactly one question (type + name).
            // Reusing it for a multi-question transaction would return a
            // packet whose question section differs from the client's query.
            if (opt_cached_responses && ptr->questions().size() == 1 &&
                ptr->question_class_0() == 1 &&
                (ptr->question_type_0() == A || ptr->question_type_0() == AAAA)) {
                auto lc_ = std::scoped_lock(DNS::get_dns_lock());

                auto cached_entry = DNS::get_routing_cache().get(ptr->cache_key_0());
                if (cached_entry != nullptr) {
                    _dia("DNS answer for %s is already in the cache", cached_entry->question_str_0().c_str());

                    // The canonical cache identity intentionally ignores DNS
                    // case, but a cached wire response must echo the current
                    // query's spelling for clients using 0x20 case entropy.
                    // Forward a differently-cased query to the resolver; its
                    // response will replace this same bounded cache slot.
                    if(cached_entry->questions().size() != 1 ||
                       cached_entry->questions().front().rec_str !=
                           ptr->questions().front().rec_str) {
                        _dia("cached DNS response has incompatible question spelling");
                        cached_entry.reset();
                    }

                    // RD, CD and the query-side AD signal affect resolver
                    // validation/response semantics but are intentionally not
                    // part of the compact policy-cache key. A wire response
                    // may only be reused when those controls match.
                    constexpr uint16_t cache_control_flags = 0x0130U;
                    if(cached_entry &&
                       (cached_entry->flags() & cache_control_flags) !=
                       (ptr->flags() & cache_control_flags)) {
                        _dia("cached DNS response has incompatible query controls");
                        cached_entry.reset();
                    }

                    if (cached_entry && cached_entry->cached_packet != nullptr) {

                        // do TTL check
                        _dia("cached entry TTL check");

                        time_t now = time(nullptr);
                        bool ttl_check = true;

                        for (auto idx: cached_entry->answer_ttl_idx) {
                            uint32_t ttl = ntohl(cached_entry->cached_packet->get_at<uint32_t>(idx));
                            _deb("cached response ttl byte index %d value %d", idx, ttl);
                            if (now >= static_cast<time_t>(ttl) + cached_entry->loaded_at) {
                                _deb("  %ds -- expired", now - (ttl + cached_entry->loaded_at));
                                ttl_check = false;
                            } else {
                                _deb("  %ds left to expiry", (ttl + cached_entry->loaded_at) - now);
                            }
                        }

                        if (ttl_check) {
                            verdict(CACHED);
                            // this  will copy packet to our cached response
                            if (!cached_response)
                                cached_response = std::make_shared<buffer>();

                            cached_response->clear();
                            cached_response->append(cached_entry->cached_packet->data(),
                                                    cached_entry->cached_packet->size());
                            cached_response_id = ptr->id();
                            cached_response_ttl_idx = cached_entry->answer_ttl_idx;
                            cached_response_decrement = now - cached_entry->loaded_at;

                            _dia("cached entry TTL check: OK");
                            _deb("cached response prepared: size=%d, setting overwrite id=%d",
                                 cached_response->size(), cached_response_id);
                        } else {
                            _dia("cached entry TTL check: failed");
                        }

                    }
                } else {
                    _dia("DNS answer for %s is not in cache - reverting to non-cached result",
                         ptr->question_str_0().c_str());
                }
            }
        }
    }
    else if (last_flow_entry.source() == 'w') {

        stage = 1;
        std::size_t messages = 0;
        while(red < shallow_xbuf.size()) {
            if(messages >= maximum_outstanding_requests + 1) {
                _war("DNS_Inspector::update[%s]: too many messages in one output block",
                     cx->c_type());
                cx->writebuf()->clear();
                cx->error(true);
                break;
            }
            if (ptr) {
                _dia("DNS_Inspector::update[%s]: replacing parsed response object",
                     cx->c_type());
            }
            ptr = std::make_shared<DNS_Response>();
            auto ptr_response = std::dynamic_pointer_cast<DNS_Response>(ptr);

            auto packet = next_packet();
            if (!packet)
                break;
            buffer cur_buf = std::move(*packet);

            auto load_status = ptr->load(&cur_buf);

            if(not load_status) {
                break;
            }

            auto cur_red = load_status.value();
            ++messages;

            if (cur_red != cur_buf.size())
                break;

            if (opt_cached_responses and ptr_response) {

                if(not ptr_response->cached_packet) {
                    ptr_response->cached_packet = std::make_unique<buffer>(cur_buf.size());
                }

                ptr_response->cached_packet->size(0);
                ptr_response->cached_packet->append(cur_buf.data(), cur_buf.size());

                _deb("caching response packet: size=%d", ptr_response->cached_packet->size());

            }

            mem_pos += cur_red;
            red += is_tcp ? cur_buf.size() : cur_red;

            _dia("DNS_Inspector::update[%s]: loaded new response (at %d size %d out of %d)", cx->c_type(), red,
                 mem_pos, mem_len);
            if (!validate_response(ptr_response)) {
                // Do not forward the mismatched message. A UDP flow must stay
                // usable for the legitimate reply which may still follow;
                // for DNS/TCP we cannot remove one framed response from the
                // already queued stream safely, so retire that connection.
                cx->writebuf()->clear();
                if(is_tcp) cx->error(true);
                _war("DNS inspection: response id 0x%x has no matching question: dropping %s.",
                     ptr->id(), is_tcp ? "connection" : "datagram");
            } else {
                // DNS response is valid
                responses_++;

                _dia("DNS_Inspector::update[%s]: valid response", cx->c_type());

                if (observe(ptr_response)) {
                    _dia("DNS_Inspector::update[%s]: contains observation data", cx->c_type());

                    if(dns_observer_) {
                        if(auto observation = make_dns_observation(*cx, *ptr_response)) {
                            dns_observer_(*observation);
                        }
                    }

                } else {
                    _dia("DNS_Inspector::update[%s]: no interesting info there, deleted", cx->c_type());
                }

                if (is_tcp)
                    cx->idle_delay(30);
                else
                    cx->idle_delay(10);
            }
        }
    }

    _dia("DNS_Inspector::update[%s]: stage %d end (flow size %d)", cx->c_type(), stage, flow.flow_queue().size());
}




bool DNS_Inspector::observe(std::shared_ptr<DNS_Response> const& ptr) {

    if(!ptr) {
        _deb("DNS cache skipped reason=no-response");
        return false;
    }
    // cache_key_0() is deliberately a compact single-question cache key. Do
    // not alias distinct multi-question transactions through that key.
    if(ptr->questions().size() != 1) {
        _deb("DNS cache skipped reason=question-count count=%zu", ptr->questions().size());
        return false;
    }
    // TC means that this wire response is only a prefix. The client may retry
    // over TCP, but the partial address set must never become policy/cache
    // authority in the meantime.
    const bool truncated = (ptr->flags() & 0x0200U) != 0;
    const unsigned rcode = ptr->flags() & 0x000fU;
    const bool failed = rcode != 0;

    if(truncated || failed) {
        _deb("DNS cache skipped reason=%s rcode=%u", truncated ? "truncated" : "resolver-error", rcode);
        return false;
    }

    const bool is_a_record = !ptr->get_a_anwsers().empty();

    std::string ip = ptr->answer_str_A();
    if(is_a_record && !ip.empty()) {
        _not("DNS inspection: %s is at%s",ptr->question_str_0().c_str(),ip.c_str()); //ip is already prepended with " "
    }
    else {
        _dia("DNS inspection: non-A response for %s",ptr->question_str_0().c_str());
    }
    _dia("DNS response: %s",ptr->str().c_str());


    if(is_a_record) {
        {
            auto lock = std::scoped_lock(DNS::get_dns_lock());
            DNS::get_dns_cache().set(ptr->cache_key_0(), ptr);
        }

        if(not ptr->questions().empty()) {
            auto const& hostname = ptr->questions().front().rec_str;
            std::vector<std::string> addresses;
            for(auto const& answer: ptr->answers()) {
                if(answer.type_ != A and answer.type_ != AAAA) continue;
                auto const address = answer.ip(false);
                if(not address.empty()) addresses.push_back(address);
            }
            if(not addresses.empty() and hostname_observer_) {
                hostname_observer_("dns", addresses, hostname);
            }
        }
    }

    return is_a_record;
}

bool DNS_Inspector::store(std::shared_ptr<DNS_Response> ptr) {

    if(!observe(ptr)) return false;

    // Recheck the current allowlist under the publication locks. A response
    // retained across configuration reload must not repopulate revoked data.
    auto lock = std::scoped_lock(DNS::get_dns_lock(), DNS::get_domain_lock());
    const bool configured = ptr->provenance() == DNS_Response::Provenance::configured;
    const bool permitted = configured &&
        DNS::get().resolvers().contains(ptr->resolver_endpoint());
    if(!permitted) return false;

    std::string question = ptr->cache_key_0();
    DNS::get_routing_cache().set(question, ptr);

    std::pair<std::string,std::string> dom_pair = split_fqdn_subdomain(question);
    _deb("topdomain = %s, subdomain = %s",dom_pair.first.c_str(), dom_pair.second.c_str());

    const bool has_subdomain = !dom_pair.first.empty() && !dom_pair.second.empty();
    if(has_subdomain) {

        auto subdom_cache = DNS::get_domain_cache().get(dom_pair.first);
        if(subdom_cache) {

            _dia("Top domain cache entry found for domain %s",dom_pair.first.c_str());
            if(subdom_cache->get(dom_pair.second) != nullptr) {
                _dia("Sub domain cache entry found for subdomain %s",dom_pair.second.c_str());
            }


            // optimized-out in Release
            _if_dum {
                for( auto const& [subdom_str, subdom_exp ]: subdom_cache->cache()) {
                    _dum("Sub domain cache list: entry %s, expiring in %d", subdom_str.c_str(), subdom_exp->ptr()->expired_at() - ::time(nullptr));
                }
            }

            subdom_cache->set(dom_pair.second,new expiring_int(1,28000));
        }

        else {
            _dia("Top domain cache entry NOT found for domain %s",dom_pair.first.c_str());
            auto new_subdom_cache = DNS::make_domain_entry(dom_pair.first);
            new_subdom_cache -> set(dom_pair.second, new expiring_int(1, DNS::sub_ttl));

            DNS::get_domain_cache().set(dom_pair.first, new_subdom_cache);
        }
    }

    return true;
}

bool DNS_Inspector::validate_response(std::shared_ptr<DNS_Response> ptr) {
    if(!ptr) return false;

    const auto id = ptr->id();
    auto request_it = requests_.find(id);
    if(request_it == requests_.end() || !request_it->second) {
        _dia("DNS_Inspector::validate_response: request 0x%x not found", id);
        _err("validating DNS response for %s failed.", ptr->str().c_str());
        return false;
    }

    // A transaction ID alone is not a request identity: it is only 16 bits
    // and may be guessed, reused or collide. Bind the reply to the complete
    // question before consuming the outstanding transaction.  A mismatched
    // datagram must not make the later legitimate reply look unsolicited.
    auto const& request = request_it->second;
    auto const& expected = request->questions();
    auto const& received = ptr->questions();
    bool valid = (ptr->flags() & 0x8000U) != 0 &&
                 (ptr->flags() & 0x7800U) == (request->flags() & 0x7800U) &&
                 expected.size() == received.size() && !expected.empty();
    if(valid) {
        for(std::size_t i = 0; i < expected.size(); ++i) {
            if(expected[i].rec_type != received[i].rec_type ||
               expected[i].rec_class != received[i].rec_class ||
               !dns_names_equal(expected[i].rec_str, received[i].rec_str)) {
                valid = false;
                break;
            }
        }
    }

    if(!valid) {
        _war("DNS response 0x%x does not match its outstanding question", id);
        return false;
    }
    requests_.erase(request_it);
    _dia("DNS_Inspector::validate_response: request 0x%x matched", id);
    return true;
}

std::string DNS_Inspector::to_string(int verbosity) const {
    std::string r = Inspector::to_string(verbosity)+"\n  ";

    r += string_format("tcp: %d requests: %d valid responses: %d",is_tcp, requests_.size(), responses_);

    return r;
}

void DNS_Inspector::apply_verdict(AppHostCX* cx) {
    _deb("DNS_Inspector::apply_verdict called");

    //TODO: dirty, make more generic
    if(cached_response  != nullptr) {
        _deb("DNS_Inspector::apply_verdict: mangling response id=%d",cached_response_id);
        cached_response->set_at<uint16_t>(0, htons(cached_response_id));

        for(auto i: cached_response_ttl_idx) {
            uint32_t orig_ttl = ntohl(cached_response->get_at<uint32_t>(i));
            uint32_t new_ttl = orig_ttl - cached_response_decrement;
            _deb("DNS_Inspector::apply_verdict: mangling original ttl %d to %d at index %d",orig_ttl,new_ttl,i);

            cached_response->set_at<uint32_t>(i, htonl(new_ttl));

        }

        auto write_or_queue_tail = [cx](unsigned char* data,
                                        std::size_t size) {
            const auto written = cx->io_write(data, size, MSG_NOSIGNAL);
            if(written < 0) {
                if(errno == EAGAIN || errno == EWOULDBLOCK) {
                    cx->writebuf()->append(data, size);
                } else {
                    cx->error(true);
                }
                return written;
            }
            const auto consumed = std::min(
                static_cast<std::size_t>(written), size);
            if(consumed < size) {
                // TCP writes may make positive partial progress. Preserve the
                // unsent suffix in the ordinary output queue so the proxy's
                // next writable dispatch completes this response in order.
                cx->writebuf()->append(data + consumed, size - consumed);
            }
            return written;
        };

        if(! is_tcp) {
            _deb("udp encapsulation");
            int w = write_or_queue_tail(
                cached_response->data(), cached_response->size());

            _dia("DNS_Inspector::apply_verdict: %d bytes written of cached response size %d", w, cached_response->size());
        } else {
            _deb("tcp encapsulation");
            // uint16_t* ptr = (uint16_t*)cached_response->data();
            uint16_t len = htons(cached_response->size());
            buffer b;
            b.append(&len,sizeof(uint16_t));
            b.append(cached_response->data(),cached_response->size());
            int w = write_or_queue_tail(b.data(), b.size());

            _dia("DNS_Inspector::apply_verdict: %d bytes written of cached response size %d",w,b.size());
        }

    } else {
        // what to do now?
        _err("cannot send cached response, original reply not found.");
    }
}
