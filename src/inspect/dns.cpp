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

#include <arpa/inet.h>
#include <openssl/rand.h>
#include <algorithm>
#include <cctype>
#include <fcntl.h>
#include <unordered_set>
#include <unistd.h>

#include <epoll.hpp>
#include <socketinfo.hpp>
#include <privileged_socket.hpp>
#include <inspect/dns.hpp>
#include <inspect/dns_socket_io.hpp>
#include <log/logger.hpp>


const char* DNSFactory::dns_record_type_str(int a) {
    switch(a) {
        case A: return str_a;
        case NS: return str_ns;
        case AAAA: return str_aaaa;
        case CNAME: return str_cname;
        case TXT: return str_txt;
        case OPT: return str_opt;
        case SOA: return str_soa;

        default: return _unknown;
    }
}


unsigned int DNSFactory::skip_qname(const unsigned char* ptr, unsigned long maxlen, std::string* str_storage) const {
    if(ptr == nullptr || maxlen == 0) return 0;
    _deb("skip_qname:\r\n%s",hex_dump(ptr, static_cast<int>(maxlen), 4, 0, true).c_str());

    unsigned int pos = 0;
    while(pos < maxlen) {
        const uint8_t label_len = ptr[pos];
        if(label_len == 0) return pos + 1;

        if((label_len & 0xc0U) == 0xc0U) {
            return pos + 2 <= maxlen ? pos + 2 : 0;
        }
        if((label_len & 0xc0U) != 0 || label_len > 63 || pos + 1 + label_len >= maxlen) {
            return 0;
        }

        if(str_storage) {
            if(!str_storage->empty()) str_storage->push_back('.');
            str_storage->append(reinterpret_cast<const char*>(ptr + pos + 1), label_len);
        }
        pos += 1 + label_len;
    }
    return 0;
}


namespace {

void append_dns_presentation_label(std::string& output,
                                   const unsigned char* label,
                                   std::size_t size) {
    for(std::size_t index = 0; index < size; ++index) {
        const auto ch = label[index];
        if(ch == '.' || ch == '\\') {
            output.push_back('\\');
            output.push_back(static_cast<char>(ch));
        } else if(ch >= 0x21U && ch <= 0x7eU) {
            output.push_back(static_cast<char>(ch));
        } else {
            // DNS labels are arbitrary octets.  Keep their textual identity
            // injective instead of letting controls/NUL truncate consumers or
            // making an octet dot indistinguishable from a label separator.
            output.push_back('\\');
            output.push_back(static_cast<char>('0' + ch / 100U));
            output.push_back(static_cast<char>('0' + (ch / 10U) % 10U));
            output.push_back(static_cast<char>('0' + ch % 10U));
        }
    }
}

std::optional<std::string> decode_qname(const unsigned char* qname_start,
                                        const unsigned char* packet_start,
                                        size_t packet_size,
                                        unsigned int loopmax) {
    if(qname_start == nullptr || packet_start == nullptr || packet_size == 0 || loopmax == 0 ||
       qname_start < packet_start || qname_start >= packet_start + packet_size) return std::nullopt;

    std::string result;
    size_t pos = static_cast<size_t>(qname_start - packet_start);
    size_t expanded_wire_size = 0;
    std::unordered_set<size_t> visited;

    for(unsigned int steps = 0; steps < loopmax; ++steps) {
        if(pos >= packet_size || !visited.insert(pos).second) return std::nullopt;
        const uint8_t label_len = packet_start[pos];

        if(label_len == 0) {
            if(++expanded_wire_size > 255) return std::nullopt;
            return result;
        }

        if((label_len & 0xc0U) == 0xc0U) {
            if(pos + 1 >= packet_size) return std::nullopt;
            const size_t target = (static_cast<size_t>(label_len & 0x3fU) << 8U) |
                                  packet_start[pos + 1];
            if(target >= packet_size) return std::nullopt;
            pos = target;
            continue;
        }

        if((label_len & 0xc0U) != 0 || label_len > 63 || pos + 1 + label_len >= packet_size ||
           expanded_wire_size + 1 + label_len > 254) return std::nullopt;
        expanded_wire_size += 1 + label_len;
        if(!result.empty()) result.push_back('.');
        append_dns_presentation_label(result, packet_start + pos + 1, label_len);
        pos += 1 + label_len;
    }

    return std::nullopt;
}

} // namespace

std::string DNSFactory::construct_qname(const unsigned char* qname_start, const unsigned char* packet_start, size_t packet_size, unsigned int loopmax) {
    return decode_qname(qname_start, packet_start, packet_size, loopmax).value_or(std::string{});
}

std::size_t DNSFactory::generate_dns_request(unsigned short id, buffer& b, std::string const& h, DNS_Record_Type t) {
    std::string_view normalized = h;
    if (!normalized.empty() && normalized.back() == '.')
        normalized.remove_suffix(1);

    if (normalized.empty() || normalized.size() > 253) {
        b.clear();
        return 0;
    }
    std::size_t label_start = 0;
    while (label_start < normalized.size()) {
        auto const dot = normalized.find('.', label_start);
        auto const label_end = dot == std::string_view::npos ? normalized.size() : dot;
        auto const label_size = label_end - label_start;
        if (label_size == 0 || label_size > 63) {
            b.clear();
            return 0;
        }
        if (dot == std::string_view::npos)
            break;
        label_start = dot + 1;
    }

    std::string hostname = "." + std::string(normalized);
    //need to add dot at the beginning

    b.size(hostname.size()+DNS_REQUEST_OVERHEAD);

    // transaction ID
    b.set_at<uint16_t>(0, htons(id));

    //
    b.set_at<uint16_t>(2, htons(0x0100));

    // number of questions
    b.set_at<uint16_t>(4, htons(1));

    // number of answers
    b.set_at<uint16_t>(6, 0);

    // n of authorities
    b.set_at<uint16_t>(8, 0);

    // n of additionals
    b.set_at<uint16_t>(10, 0);

    unsigned char* queries = &b.data()[12];

    uint8_t* len_ptr = queries;
    uint8_t piece_sz = 0;

    for(unsigned int i = 0; i < hostname.size(); ++i) {
        char A = hostname[i];
        if(A == '.') {
            // write a len of previous piece
            *len_ptr = piece_sz;

            // mark this byte as length field and reset piece size
            len_ptr = &queries[i];
            piece_sz = 0;
        } else {

            //write character into target buffer
            queries[i] = A;
            piece_sz++;
        }
    }
    // set last piece size
    *len_ptr = piece_sz;

    unsigned char* trailer = &queries[hostname.size()];
    trailer[0] = 0x00;

    const uint16_t typ = htons(t);
    ::memcpy(&trailer[1], &typ, sizeof(typ));

    const uint16_t clas = htons(0x0001);
    ::memcpy(&trailer[3], &clas, sizeof(clas));

    return b.size();
}


int DNSFactory::send_dns_request(std::string const& hostname, DNS_Record_Type t,
                                 AddressInfo const& nameserver, uint16_t* request_id) {
    _dia("resolve_dns_s: query %s for type %s: nameserver: %s", hostname.c_str(),
             DNSFactory::get().dns_record_type_str(t),
             SockOps::ss_str(nameserver.as_ss()).c_str());

    buffer b(256);

    unsigned char rand_pool[2]{};
    if (RAND_bytes(rand_pool, 2) != 1) {
        _err("resolve_dns_s: cannot generate transaction id");
        return -4;
    }
    uint16_t id = 0;
    ::memcpy(&id, rand_pool, sizeof(id));
    if (request_id)
        *request_id = id;

    auto req_sz = DNSFactory::get().generate_dns_request(id, b, hostname, t);
    if (req_sz == 0) {
        _err("resolve_dns_s: invalid query hostname");
        return -5;
    }
    _dum("DNS generated request: size %zub\n%s", req_sz, hex_dump(b).c_str());

    // create UDP socket
    auto sock = raw::unique<int>(
        ::socket(nameserver.family, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP),
        raw::deleter::close);

    // The proxy event loop reserves descriptor zero as "not attached". A
    // daemon started with closed stdin can still receive fd 0 from socket(),
    // so move that valid socket to a representable descriptor before handoff.
    if(sock.value == 0) {
        const int promoted = static_cast<int>(sx::dns::io_detail::retry_on_eintr(
            [&] { return ::fcntl(sock.value, F_DUPFD_CLOEXEC, 1); }));
        if(promoted < 0) {
            _err("resolve_dns_s: cannot promote descriptor zero: %s",
                 string_error().c_str());
            return -1;
        }
        ::close(sock.value);
        sock.value = promoted;
    }


    if(sock.value >= 0) {

        if (0 != sx::dns::io_detail::retry_on_eintr([&] {
                return ::connect(sock.value, (sockaddr *) nameserver.as_ss(),
                                 sizeof(sockaddr_storage));
            })) {
            _err("resolve_dns_s: cannot connect: %s", string_error().c_str());
            return -2;
        }

        if (sx::dns::io_detail::retry_on_eintr(
                [&] { return ::send(sock.value, b.data(), b.size(), 0); }) < 0) {
            _dia("%s", string_format("resolve_dns_s: cannot write remote socket: %d", sock.value).c_str());
            return -3;
        }

        return sock.release();
    } else {
        _err("resolve_dns_s: cannot create socket %s", string_error().c_str());
        return -1;
    }
}


std::pair<DNS_Response *, ssize_t> DNSFactory::recv_dns_response(
        int send_socket, unsigned int timeout_sec, std::optional<uint16_t> expected_id,
        std::string_view expected_hostname, DNS_Record_Type expected_type) {
    DNS_Response *ret = nullptr;
    ssize_t l = 0;

    if(send_socket < 0) {

        // return negative response immediately
        return { nullptr, -1 };
    }


    auto poll_result = 1;

    // wait on socket
    if(timeout_sec > 0) {
        // utilize epoll and wait for the socket to be ready (or timeout)
        epoll e;
        e.init();
        e.add(send_socket, EPOLLIN);
        poll_result = e.wait(static_cast<int>(timeout_sec) * 1000);
    }

    // e.wait returns number of successful elements from which we added
    if(poll_result >= 1) {
        // EDNS permits replies well above the Ethernet MTU. recv() truncates
        // a datagram irreversibly when the supplied buffer is short, so keep
        // enough space for the complete UDP payload and let the DNS parser
        // enforce its own structural bounds.
        buffer recv_buffer(65536);
        l = sx::dns::io_detail::retry_on_eintr([&] {
            return ::recv(send_socket, recv_buffer.data(), recv_buffer.capacity(),
                          timeout_sec > 0 ? 0 : MSG_DONTWAIT);
        });
        _deb("recv_dns_response(%d,%u): recv() returned %zd", send_socket, timeout_sec, l);

        _deb("buffer: ptr=%p, size=%zu, capacity=%zu",
             static_cast<void*>(recv_buffer.data()), recv_buffer.size(), recv_buffer.capacity());

        if(l > 0) {
            recv_buffer.size(l);

            _deb("received %zd bytes", l);
            _dum("\n%s\n",hex_dump(recv_buffer).c_str());


            auto* resp = new DNS_Response();
            auto parsed = resp->load(&recv_buffer);
            _dia("parsed %zu bytes", parsed.value_or(0));
            _dia("DNS response: \n %s", resp->to_string(iINF).c_str());

            if(not parsed || *parsed != recv_buffer.size()) {
                _err("discarding malformed DNS response");
                delete resp;
            } else if (!(resp->flags() & 0x8000U)) {
                _war("discarding DNS packet without response flag");
                delete resp;
            } else if (expected_id && resp->id() != *expected_id) {
                _war("discarding DNS response with transaction id 0x%x, expected 0x%x",
                     resp->id(), *expected_id);
                delete resp;
            } else if (!expected_hostname.empty()) {
                auto names_equal = [](std::string_view left, std::string_view right) {
                    while (!left.empty() && left.back() == '.') left.remove_suffix(1);
                    while (!right.empty() && right.back() == '.') right.remove_suffix(1);
                    if (left.size() != right.size()) return false;
                    for (std::size_t i = 0; i < left.size(); ++i) {
                        auto const l = static_cast<unsigned char>(left[i]);
                        auto const r = static_cast<unsigned char>(right[i]);
                        if (std::tolower(l) != std::tolower(r)) return false;
                    }
                    return true;
                };
                auto const& questions = resp->questions();
                if (questions.size() != 1
                    || questions.front().rec_class != 1
                    || questions.front().rec_type != expected_type
                    || !names_equal(questions.front().rec_str, expected_hostname)) {
                    _war("discarding DNS response for an unrelated question");
                    delete resp;
                } else {
                    ret = resp;
                }
            } else {
                ret = resp;
            }

            if(ret) {
                ret->cached_packet = std::make_unique<buffer>();
                ret->cached_packet->append(recv_buffer);
            }

        } else {
            _deb("nothing in socket: %d", l);
        }

    } else {
        _dia("synchronous mode: timeout, or an error occurred.");
    }

    // Only a fully correlated response on our connected resolver socket can
    // acquire routing provenance. Parsing traffic never grants this authority.
    const bool correlated = ret && expected_id.has_value() &&
        !expected_hostname.empty() && expected_type != UNKNOWN;
    const bool resolvers_available = DNS::get().resolvers().count() != 0;
    if(correlated && resolvers_available) {
        auto endpoint = SockOps::peer_endpoint(send_socket);
        const bool peer_matches = endpoint && DNS::get().resolvers().contains(*endpoint);
        if(peer_matches) {
            ret->resolver_endpoint_ = std::move(*endpoint);
            ret->provenance_ = DNS_Response::Provenance::configured;
        }
    }

    return { ret, l };
}

DNS_Response* DNSFactory::resolve_dns_s (std::string const& hostname, DNS_Record_Type t, AddressInfo const& nameserver, unsigned int timeout_s) {

    uint16_t request_id = 0;
    const int send_socket = send_dns_request(hostname, t, nameserver, &request_id);
    auto resp = recv_dns_response(send_socket, timeout_s, request_id, hostname, t);

    if(send_socket >= 0) {
        ::close(send_socket);
    }
    return resp.first;

}


/*
 * returns value of 0 on OK completely, >0 if  there are still some bytes; nullopt on failure
 */
std::optional<size_t> DNS_Packet::load(const buffer *src) {

    if(!src) return std::nullopt;

    // A packet object is reusable. Never merge a new wire transaction with
    // semantic or TTL-offset state retained by an earlier load().
    id_ = flags_ = questions_ = answers_ = authorities_ = additionals_ = 0;
    questions_list_.clear();
    answers_list_.clear();
    authorities_list_.clear();
    additionals_list_.clear();
    answer_ttl_idx.clear();
    loaded_at = ::time(nullptr);

    try {

        if (src->size() >= DNS_HEADER_SZ) {
            id_ = ntohs(src->get_at<unsigned short>(0));
            flags_ = ntohs(src->get_at<unsigned short>(2));
            questions_ = ntohs(src->get_at<unsigned short>(4));
            answers_ = ntohs(src->get_at<unsigned short>(6));
            authorities_ = ntohs(src->get_at<unsigned short>(8));
            additionals_ = ntohs(src->get_at<unsigned short>(10));
            //std::string    rq((const char*)&src->data()[DNS_HEADER_SZ]);

            uint16_t questions_togo = questions_;
            uint16_t answers_togo = answers_;
            uint16_t authorities_togo = authorities_;
            uint16_t additionals_togo = additionals_;

            _dia("DNS_Packet::load: processing [0x%x] Q: %d, A: %d, AU: %d, AD: %d  (buffer length=%d)", id_,
                 questions_,
                 answers_, authorities_, additionals_, src->size());
            _deb("DNS Packet dump:\r\n%s", hex_dump(src->data(), src->size(), 4, 0, true).c_str());

            unsigned int mem_counter = DNS_HEADER_SZ;

            bool failure = false;

            /* QUESTION */
            if (questions_togo > 0) {
                _dia("DNS Inspect: Questions: start (count %d)", questions_togo);

                for (; mem_counter < src->size() && questions_togo > 0; ) {
                    _deb("DNS_Packet::load: question loop start: current memory pos: %d", mem_counter);
                    DNS_Question question_temp;
                    const auto qname_len = DNSFactory::get().skip_qname(
                        src->data() + mem_counter, src->size() - mem_counter);
                    const auto qname = decode_qname(
                        src->data() + mem_counter, src->data(), src->size(), 128);
                    if(qname_len == 0 || !qname.has_value()) {
                        failure = true;
                        break;
                    }

                    const size_t fields = mem_counter + qname_len;
                    if(fields + 4 > src->size()) {
                        failure = true;
                        break;
                    }
                    question_temp.rec_str = *qname;
                    question_temp.rec_type = ntohs(src->get_at<unsigned short>(fields));
                    question_temp.rec_class = ntohs(src->get_at<unsigned short>(fields + 2));
                    mem_counter = fields + 4;
                    questions_list_.push_back(question_temp);
                    questions_togo--;

                    if (!failure) {
                        _dia("DNS_Packet::load: OK question[%d]: name: %s, type: %s, class: %d",
                             questions_togo, question_temp.rec_str.c_str(),
                             DNSFactory::get().dns_record_type_str(question_temp.rec_type), question_temp.rec_class);
                    } else {
                        _dia("DNS_Packet::load: FAILED question[%d]", questions_togo);
                        break;
                    }
                }
            }

            /* ANSWER section */
            if (!failure && answers_togo > 0) {
                _dia("DNS Inspect: Answers: start (count %d)", answers_togo);

                for (unsigned int i = mem_counter; i < src->size() && answers_togo > 0;) {
                    DNS_Answer answer_temp;
                    const auto qname_len = DNSFactory::get().skip_qname(src->data() + i, src->size() - i);
                    const auto qname = decode_qname(
                        src->data() + i, src->data(), src->size(), 128);
                    if(qname_len == 0 || !qname) {
                        failure = true;
                        break;
                    }
                    const size_t fields = i + qname_len;
                    if(fields + 10 > src->size()) {
                        failure = true;
                        break;
                    }

                    answer_temp.qname_ = *qname;
                    answer_temp.type_ = ntohs(src->get_at<unsigned short>(fields));
                    answer_temp.class_ = ntohs(src->get_at<unsigned short>(fields + 2));
                    answer_ttl_idx.push_back(fields + 4);
                    answer_temp.ttl_ = ntohl(src->get_at<uint32_t>(fields + 4));
                    answer_temp.datalen_ = ntohs(src->get_at<uint16_t>(fields + 8));
                    const size_t record_end = fields + 10 + answer_temp.datalen_;
                    if (record_end <= src->size()) {
                        if(answer_temp.datalen_ > 0) {
                            answer_temp.data_.append(src->view(fields + 10, answer_temp.datalen_));
                            if(answer_temp.type_ == CNAME) {
                                const auto cname_encoded = DNSFactory::get().skip_qname(
                                    src->data() + fields + 10,
                                    answer_temp.datalen_);
                                const auto cname = decode_qname(
                                    src->data() + fields + 10,
                                    src->data(), src->size(), 128);
                                if(cname_encoded != answer_temp.datalen_ || !cname) {
                                    failure = true;
                                    break;
                                }
                                answer_temp.rdata_name_ = *cname;
                            }
                        }
                    } else {
                        _err("DNS_Packet::load: answer[%d]: malformed packet: data boundary check failed", answers_togo);
                        failure = true;
                        break;
                    }
                    mem_counter = record_end;
                    i = record_end;

                    _dia("DNS_Packet::load: answer[%d]: name: %d, type: %d, class: %d, ttl: %d, len: %d, buflen: %d",
                         answers_togo,
                         answer_temp.name_, answer_temp.type_, answer_temp.class_, answer_temp.ttl_,
                         answer_temp.datalen_, answer_temp.data_.size());
                    answers_list_.push_back(answer_temp);
                    answers_togo--;
                }
            }

            /* AUTHORITIES section */
            if (!failure && authorities_togo > 0) {

                _dia("DNS Inspect: Authorities: start (count %d)", authorities_togo);

                for (unsigned int i = mem_counter; i < src->size() && authorities_togo > 0;) {
                    DNS_Answer answer_temp;

                    auto xi = DNSFactory::get().skip_qname(src->data() + i, src->size() - i);
                    auto qname = decode_qname(
                        src->data() + i, src->data(), src->size(), 128);

                    if(xi == 0 || !qname) {
                        failure = true;
                        break;
                    }

                    //unsigned short pre_type = ntohs(src->get_at<unsigned short>(i+1));
                    unsigned short pre_type = ntohs(src->get_at<unsigned short>(i + xi));
                    i += (xi + 2);

                    _dum("xi: %d, pre-type: %d", xi, pre_type);

                    if (pre_type == SOA or pre_type == NS) {
                        //answer_temp.name_ = ntohs(src->get_at<unsigned short>(i));
                        answer_temp.qname_ = *qname;
                        answer_temp.type_ = pre_type;//ntohs(src->get_at<unsigned short>(i+1));
                        answer_temp.class_ = ntohs(src->get_at<unsigned short>(i));
                        answer_temp.ttl_ = ntohl(src->get_at<uint32_t>(i + 2));
                        answer_temp.datalen_ = ntohs(src->get_at<uint16_t>(i + 6));


                        _dum("DNS_Packet::load: authorities[%d]: name: %d, type: %d, class: %d, ttl: %d, len: %d",
                             authorities_togo,
                             answer_temp.name_, answer_temp.type_, answer_temp.class_, answer_temp.ttl_,
                             answer_temp.datalen_);

                        // i is incremented already by size of QNAME, 8 is size of prev fields
                        if(i + 8 + answer_temp.datalen_ > src->size()) {
                            failure = true;
                            break;
                        }
                        if(answer_temp.datalen_ > 0)
                            answer_temp.data_.append(src->view(i + 8, answer_temp.datalen_));

                        i += ( 8 + answer_temp.datalen_);
                        mem_counter = i;

                        _dia("DNS_Packet::load: authorities[%d]: name: %d, type: %d, class: %d, ttl: %d, len: %d, buflen: %d",
                             authorities_togo,
                             answer_temp.name_, answer_temp.type_, answer_temp.class_, answer_temp.ttl_,
                             answer_temp.datalen_, answer_temp.data_.size());
                        authorities_list_.push_back(answer_temp);
                        authorities_togo--;
                    } else {
                        mem_counter = src->size();
                        i = src->size();

                        failure = true;
                        break;
                    }
                }
            }

            /* ADDITIONALS */
            if (!failure && additionals_togo > 0) {

                _dia("DNS Inspect: Additionals: start (count %d)", additionals_togo);

                for (unsigned int i = mem_counter; i < src->size() && additionals_togo > 0;) {


                    auto xi = DNSFactory::get().skip_qname(src->data() + i, src->size() - i);
                    auto qname = decode_qname(
                        src->data() + i, src->data(), src->size(), 128);

                    if(xi == 0 || !qname) {
                        failure = true;
                        break;
                    }


                    //unsigned short pre_type = ntohs(src->get_at<unsigned short>(i+1));
                    unsigned short pre_type = ntohs(src->get_at<unsigned short>(i + xi));
                    i += (xi + 2);


                    _dia("DNS inspect: Additionals: packet pre_type = %s(%d)",
                         DNSFactory::get().dns_record_type_str(pre_type), pre_type);

                    if (pre_type == OPT) {
                        //THIS IS DNSSEC ADDITIONALS - we need to handle it better, now remove

                        DNS_DnssecAdditionalInfo answer_temp;
                        //answer_temp.name_ = src->get_at<uint8_t>(i);
                        answer_temp.opt_ = pre_type;
                        answer_temp.udp_size_ = ntohs(src->get_at<unsigned short>(i));
                        i += 2;
                        answer_temp.higher_bits_rcode_ = src->get_at<uint8_t>(i);
                        i += 1;
                        answer_temp.edns0_version_ = src->get_at<uint8_t>(i);
                        i += 1;
                        answer_temp.z_ = ntohs(src->get_at<uint16_t>(i));
                        i += 2;
                        answer_temp.datalen_ = ntohs(src->get_at<uint16_t>(i));
                        i += 2;


                        if (i + answer_temp.datalen_ <= src->size()) {

                            if (answer_temp.datalen_ > 0 and i + answer_temp.datalen_ <= src->size()) {
                                answer_temp.data_.append(src->view(i, answer_temp.datalen_));
                                i += answer_temp.datalen_;
                            }

                            _dia("DNS_Packet::load: additional info[%d]: name: %d, opt: %d, udp: %d, "
                                 "hb_rcode: %d, edns0: %d, z: %d, len %d, buflen: %d",
                                 additionals_togo, answer_temp.name_, answer_temp.opt_, answer_temp.udp_size_,
                                 answer_temp.higher_bits_rcode_, answer_temp.edns0_version_, answer_temp.z_,
                                 answer_temp.datalen_, answer_temp.data_.size());

                            mem_counter = i;


                            additionals_togo--;
                        } else {
                            mem_counter = src->size();
                            i = src->size();
                        }
                    } else if (pre_type == A || pre_type == AAAA || pre_type == TXT) {
                        DNS_Answer answer_temp;
                        //answer_temp.name_ = ntohs(src->get_at<unsigned short>(i));

                        // i is shifted already, use memcounter
                        answer_temp.qname_ = *qname;

                        answer_temp.type_ = pre_type;
                        answer_temp.class_ = ntohs(src->get_at<unsigned short>(i));
                        i += 2;
                        answer_ttl_idx.push_back(i);
                        answer_temp.ttl_ = ntohl(src->get_at<uint32_t>(i));
                        i += 4;
                        answer_temp.datalen_ = ntohs(src->get_at<uint16_t>(i));
                        i += 2;

                        // i is incremented already by size of QNAME and all fields
                        if(i + answer_temp.datalen_ > src->size()) {
                            failure = true;
                            break;
                        }
                        if (answer_temp.datalen_ > 0) {
                            answer_temp.data_.append(src->view(i, answer_temp.datalen_));
                            i += answer_temp.datalen_;
                        }

                        mem_counter = i;

                        _deb("mem_counter: %d, size %d", i, src->size());

                        _dia("DNS_Packet::load: additional answer[%d]: name: %d, type: %d, class: %d, ttl: %d, len: %d, buflen: %d",
                             additionals_togo, answer_temp.name_, answer_temp.type_, answer_temp.class_,
                             answer_temp.ttl_,
                             answer_temp.datalen_, answer_temp.data_.size());

                        additionals_list_.push_back(answer_temp);
                        additionals_togo--;
                    } else {

                        _war("unsupported additional message, skipping the rest of message.");

                        mem_counter = src->size();
                        i = mem_counter;

                        failure = true;
                        break;
                    }
                }

                //fix additionals number, for case we omitted some
                additionals_ = additionals_list_.size();
            }

            if (!failure && questions_togo == 0 && answers_togo == 0 && authorities_togo == 0 &&
                additionals_togo == 0) {
                _dia("DNS_Packet::load: finished mem_counter=%d buffer_size=%d", mem_counter, src->size());

                return mem_counter;
            }
        }

    } catch (std::out_of_range const& e) {
        _err("error loading packet: %s", e.what());
    }
    return std::nullopt;
}


std::string DNS_Packet::to_string(int verbosity) const {
    std::string r = string_format("%s: id: %d, type 0x%x [ ",c_type(),id_,flags_);
    for(auto x = questions_list_.begin(); x != questions_list_.end(); ++x) {
        r += x->hr();
        if(x+1 != questions_list_.end()) {
            r += ",";
        }
    }
    r+=" ]";

    if( ! answers_list_.empty() ) {
        r += " -> [";
        for(auto x = answers_list_.begin(); x != answers_list_.end(); ++x) {
            r += x->hr();
            if(x+1 != answers_list_.end()) {
                r += " | ";
            }
        }
        r+=" ]";
    }

    return r;

}


std::string DNS_Packet::answer_str_A() const {
    std::string ret;

    for(auto const& x: answers_list_) {
        if(x.type_ == A || x.type_ == AAAA) {
            ret += " " + x.ip();
        }
    }

    return ret;
}



std::string DNS_Packet::answer_str_list() const {
    std::stringstream ret;

    for(auto const& x: answers_list_) {
        if(x.type_ == A || x.type_ == AAAA) {
            ret << "[ " << DNSFactory::dns_record_type_str(x.type_) << ":" << x.ip() << " ] ";
        }
        else {
            ret << "[ " << DNSFactory::dns_record_type_str(x.type_) << " "
                << hex_print(x.data_.data(), x.data_.size()) << " " << x.data_.size() << "B ] " ;
        }
    }

    return ret.str();
}


std::string DNS_Packet::answer_hex_dump() const {
    std::stringstream ret;

    for(auto const& x: answers_list_) {
        ret << "[\n" << DNSFactory::dns_record_type_str(x.type_) << ": \n"
            << hex_dump(const_cast<unsigned char*>(x.data_.data()), x.data_.size()) << "\n# Size: " << x.data_.size() << "B\n] " ;
    }

    return ret.str();
}



std::vector<std::unique_ptr<CidrAddress>> DNS_Packet::get_a_anwsers() const {
    std::vector<std::unique_ptr<CidrAddress>> ret;

    // Address policy and the shared cache represent Internet-class DNS only.
    // The compact cache key does not carry QCLASS, so accepting another
    // class here would alias distinct DNS namespaces.
    if(questions_list_.empty() || questions_list_.front().rec_class != 1)
        return ret;
    auto normalize = [](std::string_view value) {
        while(!value.empty() && value.back() == '.') value.remove_suffix(1);
        std::string result(value);
        std::transform(result.begin(), result.end(), result.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return result;
    };
    const auto now = time(nullptr);
    auto is_live = [this, now](DNS_Answer const& answer) {
        if(answer.ttl_ == 0) return false;
        if(now < loaded_at) return true;
        return static_cast<std::uint64_t>(now - loaded_at) < answer.ttl_;
    };

    std::unordered_set<std::string> permitted_names;
    permitted_names.insert(normalize(questions_list_.front().rec_str));
    // Resolve only CNAME edges rooted in the actual question. Iterate to a
    // fixed point so wire ordering cannot make an unrelated address trusted.
    for(std::size_t pass = 0; pass < answers_list_.size(); ++pass) {
        bool changed = false;
        for(auto const& answer: answers_list_) {
            if(answer.class_ != 1 || answer.type_ != CNAME || !is_live(answer) ||
               answer.rdata_name_.empty() ||
               permitted_names.count(normalize(answer.qname_)) == 0) {
                continue;
            }
            changed |= permitted_names.insert(normalize(answer.rdata_name_)).second;
        }
        if(!changed) break;
    }

    const auto requested_type = questions_list_.front().rec_type;
    for(auto const& answer: answers_list_) {
        if(answer.class_ != 1 || answer.type_ != requested_type ||
           !is_live(answer) ||
           (answer.type_ != A && answer.type_ != AAAA) ||
           permitted_names.count(normalize(answer.qname_)) == 0) {
            continue;
        }
        if(auto* address = answer.cidr(); address)
            ret.emplace_back(std::make_unique<CidrAddress>(address));
    }

    return ret;
}

// returns sleep time for the next cleanup
unsigned int DNS::cleanup() {

    logan_lite log = logan_lite("com.dns.cleaner");

    auto lc_ = std::scoped_lock(DNS::get_dns_lock());

    int min_ttl = 300;
    int processed = 0;
    int removed = 0;

    // Reporting entries expire independently and cannot postpone active refresh.
    for(auto* current : {&DNS::get_dns_cache(), &DNS::get_routing_cache()}) {
        auto& cache = *current;
        auto cache_lock = std::scoped_lock(cache.getlock());

        for(auto it = cache.cache().begin(); it != cache.cache().end(); ) {
            processed++;

            _deb("dns_cache_cleanup: %s", it->first.c_str());

            auto ttl = it->second->ptr()->current_ttl().value_or(-1);
            if(ttl < 0) {
                _deb("dns_cache_cleanup:     ttl %d -- removing", ttl);
                it = cache.erase(it);
                removed++;
            } else {
                _deb("dns_cache_cleanup:     ttl %d -- keeping", ttl);

                // find time to sleep for a next call
                if( ttl < min_ttl) {
                    min_ttl = ttl;
                    _deb("dns_cache_cleanup:     ttl %d -- setting up new minttl", ttl);
                }

                ++it;
            }
        }
    }

    // cap max waiting time to ~5 minutes
    if(min_ttl > 300) {
        min_ttl = 300;
    }

    auto ret = 10 + min_ttl;


    _dia("dns_cache_cleanup: processed %d entries, removed %d, next scan in %ds", processed, removed, ret);

    // wait at least 10 seconds to next laundry
    return ret;
}
