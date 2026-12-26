#include "control.hpp"
#include "address.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace sx::networkd {
namespace {

// Strictly decode one host endpoint; masks, wildcards and mapped ANY are not accepted.
std::string decode_address(const std::uint8_t* bytes, int family) {
    const bool ipv4 = family == 4;
    const bool ipv6 = family == 6;
    if(!ipv4 && !ipv6) {
        throw std::invalid_argument("unsupported address family");
    }
    const bool trailing_data =
        ipv4 && std::any_of(bytes + 4, bytes + 16, [](auto byte) { return byte != 0; });
    if(trailing_data || unspecified_address(bytes, family)) {
        throw std::invalid_argument("blackhole requires concrete host addresses");
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    if(!inet_ntop(ipv4 ? AF_INET : AF_INET6, bytes, text.data(), text.size())) {
        throw std::invalid_argument("invalid endpoint");
    }
    return text.data();
}

// Control commands must not carry ignored payload that could conceal a bad request.
void require_empty_payload(const wire_request& request) {
    const bool addresses_empty =
        std::all_of(std::begin(request.source_address), std::end(request.source_address),
                    [](auto b) { return b == 0; }) &&
        std::all_of(std::begin(request.destination_address), std::end(request.destination_address),
                    [](auto b) { return b == 0; });
    if(request.family || request.protocol || request.flags || request.source_port ||
       request.destination_port || request.ttl_ms || !addresses_empty) {
        throw std::invalid_argument("unexpected control command payload");
    }
}
} // namespace

// An error never becomes a successful acknowledgement, including callback exceptions.
wire_response handle_request(const wire_request& request, const control_actions& actions) {
    wire_response response{};
    response.magic = htonl(protocol_magic);
    response.version = htons(protocol_version);
    response.request_id = request.request_id;
    try {
        if(ntohl(request.magic) != protocol_magic || ntohs(request.version) != protocol_version) {
            throw std::invalid_argument("unsupported protocol");
        }
        const auto operation = ntohs(request.operation);
        const bool reload = operation == operation_reload || operation == operation_reload_paused;
        const bool daemon_control = operation == operation_ping || reload ||
                                    operation == operation_check || operation == operation_pause ||
                                    operation == operation_resume;
        if(diagnostic_request(operation) || operation == operation_rebuild) {
            require_empty_payload(request);
            actions.diagnose(static_cast<sx::networkd::operation>(operation));
        } else if(daemon_control) {
            require_empty_payload(request);
            if(reload) {
                actions.reload();
            } else if(operation == operation_check) {
                actions.check();
            } else if(operation == operation_pause || operation == operation_resume) {
                actions.pause(operation == operation_pause);
            }
        } else if(operation == operation_blackhole_add || operation == operation_blackhole_remove) {
            const bool tcp_or_udp = request.protocol == 6 || request.protocol == 17;
            const bool ports_present = request.source_port != 0 && request.destination_port != 0;
            const bool bidirectional = ntohs(request.flags) == request_flag_reverse;
            const auto ttl = ntohl(request.ttl_ms);
            const bool valid_ttl = operation == operation_blackhole_add ? ttl > 0 : ttl == 0;
            if(!tcp_or_udp || !ports_present || !bidirectional || !valid_ttl) {
                throw std::invalid_argument("invalid blackhole command");
            }
            tuple flow{request.family,
                       request.protocol,
                       decode_address(request.source_address, request.family),
                       decode_address(request.destination_address, request.family),
                       ntohs(request.source_port),
                       ntohs(request.destination_port)};
            actions.apply(flow, ttl);
        } else {
            throw std::invalid_argument("unknown operation");
        }
        response.status = htons(status_ok);
    } catch(const std::invalid_argument& error) {
        response.status = htons(status_bad_request);
        std::strncpy(response.message, error.what(), sizeof(response.message) - 1);
    } catch(const std::exception&) {
        response.status = htons(status_backend_error);
        std::strncpy(response.message, "operation failed; no success acknowledgement",
                     sizeof(response.message) - 1);
    }
    return response;
}

} // namespace sx::networkd
