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
#include <climits>
#include <libgen.h>

#include <service/cfgapi/cfgvalue.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cfgapi/capture_quota.hpp>
#include <common/log/logan.hpp>
#include <utils/str.hpp>


// @brief  - return true for numbers in the closed range
// @param template A integer range1
// @param template B interer range2
// @param v - string to check
// @note  template lambdas supported since C++20

CfgValue::filter_retval VALUE_UINT_RANGE_GEN(std::function<long long()> callableA, std::function<long long()> callableB, std::string const& v) {

    auto [ may_val, descr ] = CfgValue::VALUE_UINT(v);

    long long intA = callableA();
    long long intB = callableB();

    auto err = string_format("value must be a non-negative number in range <%ld,%ld>", intA, intB);

    auto const parsed = CfgValue::parse_nonnegative_integer(v);

    if(may_val.has_value() and parsed.has_value()) {
        auto const port_value = *parsed;
        if(port_value < intA or port_value > intB)
            return CfgValue::filter_retval::reject(err);
        else
            return CfgValue::filter_retval::accept(may_val.value());
    }
    else {
        return CfgValue::filter_retval::reject(err);
    }

}

template <long long A, long long B>
CfgValue::filter_retval VALUE_UINT_RANGE(std::string const& v) {

    auto a = []() { return A; };
    auto b = []() { return B; };

    return VALUE_UINT_RANGE_GEN(a, b, v);
}

template <long long A, long long B>
CfgValue::filter_retval VALUE_INT_RANGE(std::string const& value) {
    long long parsed{};
    const auto [end, error] = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    const bool complete_number =
        error == std::errc{} && end == value.data() + value.size();
    const bool within_range = complete_number && parsed >= A && parsed <= B;
    if(within_range) {
        return CfgValue::filter_retval::accept(value);
    }

    return CfgValue::filter_retval::reject(
        string_format("value must be a number in range <%lld,%lld>", A, B));
}



class is_in_vector {
public:
    using container_fetcher = std::vector<std::string>();

    is_in_vector(container_fetcher v, std::string n): get_the_container(std::function(v)), name(std::move(n)) {}
    is_in_vector(is_in_vector const& ref) : get_the_container(ref.get_the_container), name(ref.name) {}
    is_in_vector& operator=(is_in_vector const& ref) = default;


    CfgValue::filter_retval operator()(std::string const& v) {

        auto what = std::invoke(get_the_container);

        if(std::any_of(what.begin(), what.end(), [&v](auto const& k){ return k == v; }))
            return  CfgValue::filter_retval::accept(v);

        return CfgValue::filter_retval::reject(name);
    }
private:
    std::function<container_fetcher> get_the_container;
    std::string name;
};



void CfgValueHelp::init() {

    add("default", "")
    .help_quick("enter <value>");


    // NetworkD shares the configuration editor but stores its own document.
    // These descriptions also supply value completion to the CLI.
    add("network", "NetworkD traffic interception and host routing");
    for(const char* key : {"enabled", "tcp_all", "udp_all", "ipv6_udp", "redirect_exempt_lan",
                          "manage_routing", "manage_sysctls", "forwarding", "nonlocal_bind", "tcp_low_latency"}) {
        add(std::string("network.") + key, "Enable or disable " + std::string(key))
            .help_quick("<bool>: true or false")
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);
    }
    for(const char* key : {"tcp_ports", "tls_ports", "udp_ports", "dtls_ports", "drop_udp_ports"}) {
        add(std::string("network.") + key, "Destination port list for " + std::string(key))
            .help_quick("<ports>: comma-separated ports; toggle adds or removes ports")
            .may_be_empty(true)
            .value_filter(VALUE_UINT_RANGE<1, 65535>);
    }
    add("network.interfaces", "Interface names or prefixes; * selects eligible interfaces, + follows routes")
        .help_quick("<names>: interface names, ut+, * or +").may_be_empty(true);
    add("network.placement", "Place interception before or after foreign firewall chains")
        .help_quick("before | after")
        .suggestion_generator([](auto const&, auto const&) { return std::vector<std::string>{"before", "after"}; });
    for(const char* key : {"redirect_tcp_port", "redirect_tls_port", "redirect_dns_port", "tcp_syn_retries",
                          "blackhole_max_ttl_ms", "mark", "mask", "routing_table", "routing_priority"}) {
        add(std::string("network.") + key, "NetworkD " + std::string(key))
            .help_quick("<integer>: validated against the NetworkD configuration");
    }
    add("network.redirect_exempt_uids", "User IDs exempt from local-output redirects")
        .help_quick("<uids>: comma-separated numeric user IDs").may_be_empty(true);

    add("settings.certs_ctlog", "file containing certificate transparency log list")
            .help_quick("<string>: local CT log-list file; empty disables CT validation")
            .may_be_empty(true);

    add("settings.certs_ctlog_url", "optional source for automatic CT log-list updates")
            .help_quick("<string>: URL downloaded into settings.certs_ctlog; empty uses the local file")
            .may_be_empty(true);

    add("settings.certs_path", "directory containing the active certificate material")
            .help_quick("<string>: certificate directory (default: /etc/smithproxy/certs/default/)")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_DIR);

    add("settings.certs_ca_key_password", "TLS-resigning CA private key protection password")
            .help_quick("<string>: enter string value");

    add("settings.custom_cert_fallback_dir", "optional external server custom certificate fallback")
            .help_quick("<string>: directory containing ip/ and sni/; empty disables fallback")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_DIR);

    add("settings.ca_bundle_path", "trusted CA store path (to verify server-side connections)")
            .help_quick("<string>: enter valid path")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_DIR);

    add("settings.ca_bundle_file", "trusted CA bundle file (preferred over directory)")
            .help_quick("<string>: enter valid path to file")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_FILE);

    // listening ports

    add("settings.plaintext_port", "base divert port for non-SSL TCP traffic")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);

    add("settings.ssl_port", "base divert port for SSL TCP traffic")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);

    add("settings.udp_port", "base divert port for non-DTLS UDP traffic")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);

    add("settings.dtls_port", "base divert port for DTLS UDP traffic")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);

    add("settings.quic_port", "base divert port for QUIC UDP traffic")
            .help_quick("<number>: original QUIC port; use TPROXY --on-port 0")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1, 65535>);

    add("settings.socks_port", "base SOCKS proxy listening port")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);

    add("settings.http_connect_port", "base HTTP CONNECT proxy listening port")
            .help_quick("<number>: a high port number")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024, 65535>);


    // worker setup

    add("settings.accept_tproxy", "whether to accept incoming connections via TPROXY")
            .live_action("tproxy", CfgValue::live_apply_t::tproxy)
            .help_quick("<bool>: enable the TPROXY listener")
            .may_be_empty(false)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.accept_redirect", "whether to accept incoming connections via REDIRECT")
            .live_action("redirect", CfgValue::live_apply_t::redirect)
            .help_quick("<bool>: enable the REDIRECT listener")
            .may_be_empty(false)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.accept_socks", "whether to accept incoming connections via SOCKS")
            .live_action("socks", CfgValue::live_apply_t::socks)
            .help_quick("<bool>: enable the SOCKS listener")
            .may_be_empty(false)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.accept_http_connect", "whether to accept incoming connections via HTTP CONNECT")
            .live_action("http-connect", CfgValue::live_apply_t::http_connect)
            .help_quick("<bool>: enable the explicit HTTP CONNECT listener")
            .may_be_empty(false)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.extended_local_destination_protection",
        "block explicit proxy connections to local and loopback addresses")
            .help_quick("<bool>: protect local services on every host interface")
            .may_be_empty(false)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.policy_fail_open", "allow traffic when no policy rule matches")
            .help_quick("<bool>: legacy no-match allow; default false (deny)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.policy_access_request_fail_open", "allow traffic without a positive access-request webhook response")
            .help_quick("<bool>: legacy webhook failure allow; default false (deny)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    //


    auto VALUE_ZERO = []() -> int { return 0; };
    auto HW_THREADS = []() -> int { return static_cast<int>(std::thread::hardware_concurrency()); };
    auto HW_FILTER = [&] (std::string const& v) {
        return VALUE_UINT_RANGE_GEN(VALUE_ZERO, HW_THREADS, v);
    };

    add("settings.plaintext_workers", "non-SSL TCP traffic worker thread count")
            .live_action("plaintext", CfgValue::live_apply_t::workers_tproxy)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);


    add("settings.ssl_workers", "SSL TCP traffic worker thread count")
            .live_action("TLS", CfgValue::live_apply_t::workers_tproxy)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);

    add("settings.udp_workers", "non-DTLS traffic worker thread count")
            .live_action("UDP", CfgValue::live_apply_t::workers_tproxy)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);


    add("settings.dtls_workers", "DTLS traffic worker thread count")
            .live_action("DTLS", CfgValue::live_apply_t::workers_tproxy)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);

    add("settings.quic_workers", "QUIC session worker count per address family")
            .live_action("QUIC", CfgValue::live_apply_t::workers_tproxy)
            .help_quick("<number>: -1 disabled, 0 or 1 one worker, N workers per IPv4/IPv6 (max 4xCPU)")
            .may_be_empty(false)
            .value_filter([](std::string const& value) {
                if (value == "-1") return CfgValue::filter_retval::accept(value);
                return VALUE_UINT_RANGE_GEN([] { return 0LL; }, [] {
                    return 4LL * std::max(1U, std::thread::hardware_concurrency());
                }, value);
            });

    add("settings.socks_workers", "SOCKS proxy traffic thread count")
            .live_action("SOCKS", CfgValue::live_apply_t::workers_socks)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);

    add("settings.http_connect_workers", "HTTP CONNECT proxy traffic thread count")
            .live_action("HTTP CONNECT", CfgValue::live_apply_t::workers_http_connect)
            .help_quick("<number> acceptor subordinate worker threads count (max 4xCPU)")
            .may_be_empty(false)
            .value_filter(HW_FILTER);




    add("settings.ssl_autodetect", "Detect TLS ClientHello on unusual ports")
            .help_quick("<bool> set true to wait a short moment for TLS ClientHello on plaintext ports")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.ssl_autodetect_harder", "Detect TSL ClientHello on unusual ports - wait a bit longer")
            .help_quick("<bool> set true to wait a bit longer for TLS ClientHello on plaintext ports")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.ssl_use_ktls", "request kernel TLS record offload")
            .help_quick("<bool> opt in on hosts with supported TLS hardware offload (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);


    add("settings.ssl_ocsp_status_ttl", "OCSP response validity in seconds")
            .help_quick("<seconds>: 0..2147483647")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);


    add("settings.ssl_crl_status_ttl", "downloaded CRL validity in seconds")
            .help_quick("<seconds>: 0..2147483647")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);


    add("settings.log_level", "default file logging verbosity level")
            .help_quick("<number> between 0 and 8 to highest verbosity. Debug level is set by topics in CLI")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,8>);

    add("settings.log_file", "log file")
            .help_quick("<filename template> file for logging. Must include '^s' for default instance name expansion.")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BASEDIR)
            .value_filter([](std::string const& v) -> CfgValue::filter_retval {

                std::string orig = v;
                std::string base = v;
                base = ::basename((char*)v.c_str());

                auto where = base.find("^s");
                if(where == v.npos) {

                    return CfgValue::filter_retval::reject("filename must contain '^s' for default instance name expansion.");
                }

                sx::str::string_replace_all(orig, "^s", "%s");
                return CfgValue::filter_retval::accept(orig);
            });

    add("settings.log_console", "toggle logging to standard output")
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL);


    add("settings.syslog_server", "IP address of syslog server")
        .value_filter(CfgValue::VALUE_IPHOST);

    add("settings.syslog_port", "syslog server port")
        .value_filter(VALUE_UINT_RANGE<0,65535>);

    add("settings.syslog_facility", "syslog facility")
        .help_quick("syslog facility (default 23 = local7)")
        .value_filter(VALUE_UINT_RANGE<0,32>);




    add("settings.syslog_level", "syslog logging verbosity level")
        .help_quick("syslog level (default 6 = informational)")
        .value_filter(VALUE_UINT_RANGE<0,8>);



    add("settings.syslog_family", "IPv4 or IPv6?")
        .help_quick("set to 4 or 6 for ip version")
        .value_filter([](std::string const& v) -> CfgValue::filter_retval {
            if(v == "4" or v == "6") {
                return CfgValue::filter_retval::accept(v);
            }
            return CfgValue::filter_retval::reject("must be empty to set default, 4, or 6.");
        });

    add("settings.sslkeylog_file", "where to dump TLS keying material")
        .help_quick("file path where to dump tls keys (if set)")
        .value_filter(CfgValue::VALUE_BASEDIR);

    add("settings.write_payload_dir", "root directory for packet dumps")
        .help_quick("directory path for payload dump files")
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_DIR);

    add("settings.default_write_payload", "enable payload capture by default")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.write_payload_file_prefix", "packet dumps file context")
            .help_quick("<string>: optional dump filename prefix")
            .may_be_empty(true);

    add("settings.write_payload_file_suffix", "packet dumps file suffix")
            .help_quick("<string>: optional dump filename suffix")
            .may_be_empty(true);

    add("settings.write_pcap_single_quota", "pcap_single rollover size in MiB (0 means never)")
            .help_quick("<MiB>")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0LL, cfgapi_detail::maximum_capture_quota_mib>);

    add("settings.messages_dir", "directory containing response message templates")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_DIR);

    add("settings.tpool_log", "collect thread-pool task diagnostics")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.nameservers", "DNS resolver addresses")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_IPADDRESS);

    add("settings.udp_quick_ports", "UDP ports eligible for quick handling")
            .may_be_empty(true)
            .value_filter(VALUE_UINT_RANGE<0, 65535>);

    add("settings.tuning", "** tune selected internals");
    // Accept removed thread-spray knobs so older configuration files keep
    // loading. They are intentionally ignored and no longer emitted.
    add("settings.tuning.proxy_thread_spray_min", "deprecated and ignored")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,65535>);
    add("settings.tuning.subproxy_thread_spray_bytes_min", "deprecated and ignored")
                .may_be_empty(false)
                .value_filter(VALUE_UINT_RANGE<0,1024000000>);
    add("settings.tuning.host_bufsz_min", "initial io buffer size")
            .help_quick("<bytes>: 1500..10000000")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1500,10000000>);
    add("settings.tuning.host_bufsz_max_multiplier", "multiplier of min to get maximal buffer size")
            .help_quick("<number>: 1..1024000000")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,1024000000>);
    add("settings.tuning.host_write_full", "unwritten remote bytes threshold to slower reads")
            .help_quick("<bytes>: 1024..1024000000")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024,1024000000>);
    add("settings.tuning.host_io_batch", "maximum bytes drained by one host I/O dispatch")
            .help_quick("<bytes>: 16384..16777216")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<16384,16777216>);
    add("settings.tuning.quic_listener_rcvbuf", "QUIC A-side socket receive buffer request")
            .help_quick("<bytes>: 0..1073741824; default 1048576; 0 keeps OS default; shared per address family; restart required")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,1073741824>);
    add("settings.tuning.quic_inbox_packets", "QUIC ingress packet limit per worker")
            .help_quick("<number>: 1..1048576 packets per worker; restart required; multi-worker listeners only")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,1048576>);
    add("settings.tuning.quic_inbox_bytes", "QUIC ingress payload byte limit per worker")
            .help_quick("<bytes>: 1024..1073741824 per worker; allocated on demand; restart required; multi-worker listeners only")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024,1073741824>);
    add("settings.tuning.tls_write_chunk", "maximum plaintext bytes offered to one SSL_write")
            .help_quick("<bytes>: 1024..1048576")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1024,1048576>);
    add("settings.tuning.host_open_timeout", "connection open timeout in seconds")
            .help_quick("<seconds>: 0..65535")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,65535>);
    add("settings.tuning.host_idle_timeout", "idle connection timeout in seconds")
            .help_quick("<seconds>: 0..65535")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,65535>);
    add("settings.tuning.nbr_cache_size", "maximum number of cached neighbors")
            .help_quick("<entries>: 1..2147483647")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,INT_MAX>);

    add("settings.tuning.pcre2_match_limit", "maximum PCRE2 match operations per search")
            .help_quick("<number>: positive PCRE2 operation limit; default 100000")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,INT_MAX>);
    add("settings.tuning.pcre2_depth_limit", "maximum PCRE2 backtracking depth per search")
            .help_quick("<number>: positive interpreter depth limit; default 1000")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,INT_MAX>);
    add("settings.tuning.pcre2_heap_limit_kib", "maximum temporary PCRE2 heap per search")
            .help_quick("<KiB>: positive interpreter heap limit; default 1024")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,INT_MAX>);
    add("settings.tuning.signature_regex_engine", "signature regular-expression engine")
            .help_quick("<builtin|pcre2>: select legacy std::regex or bounded PCRE2; default builtin")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() { return std::vector<std::string>{"builtin", "pcre2"}; },
                "builtin or pcre2"))
            .suggestion_generator(
                [](std::string const&, std::string const&) {
                    return std::vector<std::string>{"builtin", "pcre2"};
                });



    for(auto const* section : {"detection_signatures", "starttls_signatures"}) {
        add(std::string(section) + ".[x].on_match_error", "action on PCRE2 runtime failure")
            .help_quick("<continue|terminate>: continue traffic or terminate the session; default continue")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() { return std::vector<std::string>{"continue", "terminate"}; },
                "continue or terminate"))
            .suggestion_generator(
                [](std::string const&, std::string const&) {
                    return std::vector<std::string>{"continue", "terminate"};
                });
    }

    add("settings.cli", "** configure CLI specific settings");

    add("settings.cli.ssh", "SSH CLI listener options");
    add("settings.cli.ssh.enabled", "enable the SSH CLI listener")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);
    add("settings.cli.ssh.address", "address where the SSH CLI listener binds")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_ANY);
    add("settings.cli.ssh.port", "port where the SSH CLI listener binds")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1, 65535>);
    add("settings.cli.ssh.bind_interface", "interface used by the SSH CLI listener")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);


    add("settings.socks", "** configure SOCKS specific settings");
    add("settings.socks.async_dns", "run DNS requests asynchronously")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.socks.ipver_mixing", "allow SOCKS address-family mixing")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.socks.prefer_ipv6", "prefer IPv6 SOCKS destinations")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);


    add("settings.socks.proxy_authorization", "require proxy authentication for SOCKS")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.http_connect", "** configure HTTP CONNECT specific settings");
    add("settings.http_connect.proxy_authorization", "require proxy authentication for HTTP CONNECT")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);


    add("settings.accept_api", "whether to accept HTTP API request")
            .help_quick("<bool>: set to 'false' to disable API server (default: true)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.admin", "administration options");
    add("settings.admin.group", "system group with granted access; empty means root.")
            .help_quick("<string>: existing group name")
            .may_be_empty(true);

    add("settings.web_rating", "web-rating service options");
    add("settings.web_rating.wot_key", "Web of Trust API credential")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.http_api", "API access options");
    add("settings.http_api.keys", "API access keys to retrieve API access tokens")
            .help_quick("[<string>,...]: opaque API keys; an empty list disables key login")
            .may_be_empty(true);
    add("settings.http_api.key_timeout", "Expiration timeout for session tokens")
            .help_quick("<positive integer>: ttl in seconds")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1LL, 4294967295LL>);

    add("settings.http_api.port", "TCP port for API HTTPS access")
            .help_quick("<number>: port number (default: 55555)")
            .value_filter(VALUE_UINT_RANGE<1024,65535>);

    add("settings.http_api.bind_address", "IPv4 address to bind API port")
            .help_quick("<ip>: IPv4 address")
            .value_filter(CfgValue::VALUE_IPADDRESS)
            .may_be_empty(true);

    add("settings.http_api.bind_interface", "bind API to certain interface for isolation")
            .help_quick("<string>: network interface name")
            .value_filter(CfgValue::VALUE_ANY)
            .may_be_empty(true);

    add("settings.http_api.allowed_ips", "set of IPs which are allowed to access IP (empty means all)")
            .help_quick("[<address>,...]: IPv4, IPv6, or CIDR; empty allows all")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_IPADDRESS);


#ifdef USE_PAM
    add("settings.http_api.pam_login", "enable API login using system account")
            .help_quick("<bool>: set to false to disable API login via PAM")
#else
    add("settings.http_api.pam_login", "(NOT USABLE) enable API login using system account")
            .help_quick("<bool>: (NOT USABLE) set to false to disable API login via PAM")
#endif
            .may_be_empty(false)
            .help_quick("<bool>: set to false to disable API login via PAM")
            .value_filter(CfgValue::VALUE_BOOL);


    add("settings.http_api.key_extend_on_access", "If set, tokens are refreshed when used")
            .help_quick("<bool>: set true to refresh tokens when used (default: true)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.http_api.loopback_only", "Listen to loopback only (default)")
            .help_quick("<bool>: set true to listen only on loopback address (default: true)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);
    add("settings.http_api.allow_api_header", "allow API authentication through the request header")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);


    add("settings.webhook.enabled", "enable sending http(s) webhooks updates to compatible service")
            .help_quick("<bool>: set true to enable (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.url", "http(s) webhook service URL")
            .help_quick("<url>: HTTP or HTTPS webhook endpoint")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.tls_verify", "https webhooks service certificate validity check")
            .help_quick("<bool>: set false to disable - not recommended (default: true)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.synchronous_mode", "wait for all controlling webhook replies")
            .help_quick("<bool>: enable synchronous webhook operation (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.sift", "send content to the local Sift decision engine")
            .help_quick("<bool>: enable the secondary sx-siftd webhook (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.sift_url", "sx-siftd webhook URL")
            .help_quick("<string>: local engine endpoint (default: http://127.0.0.1:18081/webhook)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.sift_tenant_id", "Sift tenant identity")
            .help_quick("<string>: isolate flows under this tenant; restart required (default: default)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.sift_instance_id", "Sift producer instance identity")
            .help_quick("<string>: stable Smithproxy ID; restart required (default: webhook hostid or hostname)")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.sift_payload_limit_per_direction", "soft Sift payload limit per flow direction")
            .help_quick("<bytes>: stop before the next complete message after this L/R limit (default: 262144)")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<1,1073741824>);

    add("settings.webhook.sift_lored_mode", "request LoreD enrichment through Sift")
            .help_quick("<disabled|optional|required>: per-request LoreD policy (default: disabled)")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() { return std::vector<std::string>{"disabled", "optional", "required"}; },
                "disabled, optional, or required"))
            .suggestion_generator(
                [](std::string const&, std::string const&) {
                    return std::vector<std::string>{"disabled", "optional", "required"};
                });

    add("settings.webhook.sift_lored_include_url", "allow Sift to send observed URLs to LoreD")
            .help_quick("<bool>: opt in to URL/path disclosure to LoreD (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.hostid", "webhook identity value override")
            .help_quick("<string>:  override hostid string to custom value (default: <hostname>)")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.bind_interface", "bind updates to custom interface (ie. to work with VRFs)")
            .help_quick("<string>:  interface name (default: <hostname>)")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("settings.webhook.api_override", "override temporarily webhook URL (even empty) via API from your app")
            .help_quick("<bool>: set true to enable (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.ping_interval", "send ping + info each <interval> seconds")
            .help_quick("<int>: set custom value - not recommended (default: 120s)")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);

    add("settings.webhook.nbr_update_interval", "send neighbor update each <interval> seconds")
            .help_quick("<int>: set custom value - not recommended (default: 120s)")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);

    add("settings.webhook.nbr_tag_refresh_age", "request neighbor tags update each <interval> seconds")
            .help_quick("<int>: set custom value - not recommended (default: 180s)")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);

    add("settings.webhook.task_debug", "collect debug information for webhook thread tasks")
            .help_quick("<bool>: set true to enable - (small performance hit) (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("settings.webhook.task_debug_dump", "collect debug dumps for webhook thread tasks")
            .help_quick("<bool>: set true to enable - (performance hit likely) (default: false)")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    for(auto const* field : {
            "log_data_crc",
            "log_sockets",
            "log_online_cx_name",
            "log_srclines",
            "log_srclines_always",
        }) {
        add(std::string("debug.") + field, "enable or disable global debug output")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    for(auto const* module : {
            "sslcom",
            "sslmitmcom",
            "sslcertstore",
            "proxy",
            "epoll",
            "alg_dns",
            "pkt_dns",
        }) {
        add(std::string("debug.log.") + module, "per-module debug verbosity")
                .may_be_empty(false)
                .value_filter(VALUE_UINT_RANGE<iNON, iEXT>);
    }

    for(auto const* module : {"mtrace", "openssl_mem_dbg"}) {
        add(std::string("debug.log.") + module, "enable or disable module diagnostics")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    add("proto_objects", "IP protocols")
        .help_quick("list of protocol objects");

    add("proto_objects.[x].id", "IP protocol number (tcp=6, udp=17)")
        .help_quick("<number> protocol id (1-255)")
        .may_be_empty(false)
        .value_filter(VALUE_UINT_RANGE<1,255>);


    add("port_objects", "TCP/UDP ports");
    add("port_objects.[x].start", "port range start")
        .may_be_empty(false)
        .value_filter(VALUE_UINT_RANGE<0,65535>);
    add("port_objects.[x].end", "port range end")
        .may_be_empty(false)
        .value_filter(VALUE_UINT_RANGE<0,65535>);

    add("address_objects", "addresses and fqdn names");
    add("address_objects.[x].type", "'cidr' or 'fqdn'")
        .may_be_empty(false)
        .value_filter(is_in_vector([]() -> std::vector<std::string> { return { "cidr", "fqdn" }; },"only allowed options"))
        .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> { return { "cidr", "fqdn" }; });

    add("address_objects.[x].value", "value depends on 'type'")
        .may_be_empty(false);

    add("settings.interfaces", "ordered interface-role rules");
    add("settings.interfaces.[x].description", "administrator-visible rule description")
        .may_be_empty(true)
        .value_filter(CfgValue::VALUE_ANY);
    add("settings.interfaces.[x].match_type", "interface selector type")
        .may_be_empty(true)
        .value_filter(is_in_vector(
            []() -> std::vector<std::string> { return {"if_name", "if_address"}; },
            "must be if_name or if_address"))
        .suggestion_generator(
            [](const std::string&, const std::string&) -> std::vector<std::string> {
                return {"if_name", "if_address"};
            });
    add("settings.interfaces.[x].match", "interface name or address selected by match_type")
        .may_be_empty(true)
        .value_filter(CfgValue::VALUE_ANY);
    add("settings.interfaces.[x].role", "role assigned to matching interfaces")
        .may_be_empty(true)
        .value_filter(CfgValue::VALUE_ANY);

    add("tls_ca.[x].path", "certificate authority filesystem path")
        .may_be_empty(true)
        .value_filter(CfgValue::VALUE_ANY);

    add("policy.[x].name", "administrator-visible policy name")
        .may_be_empty(true)
        .value_filter(CfgValue::VALUE_ANY);

    add("policy.[x].disabled", "disable this policy without removing it")
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL)
        .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    for(auto const* field : {"ingress_role", "egress_role"}) {
        add(std::string("policy.[x].") + field,
            "optional interface role to match")
                .may_be_empty(true)
                .value_filter(CfgValue::VALUE_ANY);
    }


    add("policy.[x].proto", "protocol to match (see proto_objects)")
        .may_be_empty(false)
        .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_proto(); },"must be in proto_objects"))
        .suggestion_generator([](std::string const& section, std::string const& variable) {
            return CfgFactory::get()->keys_of_db_proto();
        });

    add("policy.[x].src", "source address to match")
        .may_be_empty(true)
        .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_address(); },"must be in address_objects"))
        .suggestion_generator([](std::string const& section, std::string const& variable) {
            return CfgFactory::get()->keys_of_db_address();
        });
    add("policy.[x].dst", "destination address to match")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_address(); },"must be in address_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_address();
            });

    add("policy.[x].dport", "destination port to match")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_port(); },"must be in port_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_port();
            });

    add("policy.[x].sport", "source port to match")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_port(); },"must be in port_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_port();
            });

    add("policy.[x].features", "connection optional features")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_features(); },"must a valid feature tag "))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_features();
            });


    add("policy.[x].action", "action to take with matching traffic")
            .may_be_empty(false)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return {"accept", "deny", "reject"}; },"accept, deny, or legacy reject"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return {"accept", "deny"};
            });

    add("policy.[x].nat", "nat options")
            .may_be_empty(false)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return {"auto", "none"}; },"auto, or none"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return {"auto", "none"};
            });

    add("policy.[x].tls_profile", "tls options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_tls(); },"must be in tls_profiles"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_tls();
            });

    add("policy.[x].ssh_profile", "SSH MITM options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_ssh(); },"must be in ssh_profiles"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_ssh();
            });

    add("ssh_profiles.[x].host_key", "private host key presented by the SSH MITM server")
            .help_quick("<string>: filesystem or CF resource path")
            .may_be_empty(false);

    add("ssh_profiles.[x].hostkey_policy", "upstream SSH host key verification policy")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() { return std::vector<std::string>{"insecure", "accept-new", "strict"}; },
                "insecure, accept-new, or strict"))
            .suggestion_generator(
                [](std::string const&, std::string const&) {
                    return std::vector<std::string>{"insecure", "accept-new", "strict"};
                });

    for(auto const* feature : {"shell", "exec", "subsystem", "pty", "environment",
                               "local_forward", "remote_forward", "x11", "agent"}) {
        add(std::string("ssh_profiles.[x].") + feature,
            "pass or reject this SSH feature")
                .may_be_empty(false)
                .value_filter(is_in_vector(
                    []() { return std::vector<std::string>{"pass", "reject"}; },
                    "pass or reject"))
                .suggestion_generator(
                    [](std::string const&, std::string const&) {
                        return std::vector<std::string>{"pass", "reject"};
                    });
    }

    add("policy.[x].detection_profile", "detection options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_detection(); },"must be in detection_profiles"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_detection();
            });

    add("policy.[x].content_profile", "content options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_content(); },"must be in content_profiles"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_content();
            });

    add("policy.[x].auth_profile", "auth options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_auth(); },"must be in auth_profiles"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_auth();
            });

    add("policy.[x].script_profile", "script processing options")
            .may_be_empty(true)
            .value_filter(is_in_vector(
                []() { return CfgFactory::get()->keys_of_db_prof_script(); },
                "must be in script_profiles"))
            .suggestion_generator(
                [](std::string const&, std::string const&) {
                    return CfgFactory::get()->keys_of_db_prof_script();
                });

    add("policy.[x].alg_dns_profile", "alg_dns_profile options")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_prof_alg_dns(); },"must be in alg_dns_profile"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_prof_alg_dns();
            });

    add("policy.[x].routing", "routing")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() -> std::vector<std::string> { return CfgFactory::get()->keys_of_db_routing_or_none(); },"must be in routing, or 'none'"))
            .suggestion_generator([](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                return CfgFactory::get()->keys_of_db_routing_or_none();
            });


    add("content_profiles.[x].write_format", "payload capture format")
            .help_quick("<string>: smcap, pcap, pcap_single")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() { return std::vector<std::string>{"smcap", "pcap", "pcap_single"}; },
                "smcap, pcap, or pcap_single"))
            .suggestion_generator([](std::string const&, std::string const&) {
                return std::vector<std::string>{"smcap", "pcap", "pcap_single"};
            });

    for(auto const* field : {
            "write_payload",
            "webhook_enable",
            "webhook_lock_traffic",
            "ja4_tls_ch",
            "ja4_tls_ch_ignore_sni",
            "ja4_tls_sh",
            "ja4_http",
        }) {
        add(std::string("content_profiles.[x].") + field,
            "enable or disable the content option")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    for(auto const* field : {"write_limit_client", "write_limit_server"}) {
        add(std::string("content_profiles.[x].") + field, "legacy payload byte limit")
                .may_be_empty(false)
                .value_filter(VALUE_UINT_RANGE<0LL, 9007199254740991LL>);
    }

    add("content_profiles.[x].rules_session_filter", "optional session-name regular expression")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("content_profiles.[x].content_rules.[x].match", "payload match regular expression")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_ANY);
    add("content_profiles.[x].content_rules.[x].replace", "replacement expression")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);
    add("content_profiles.[x].content_rules.[x].fill_length",
        "pad replacement to the matched length")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    add("content_profiles.[x].content_rules.[x].replace_each_nth",
        "replace every nth match")
            .may_be_empty(false)
            .value_filter(VALUE_INT_RANGE<INT_MIN, INT_MAX>);

    add("detection_profiles.[x].mode", "0 = disabled, 1 = pre-read detection, 2 = post-read detection")
            .help_quick("<integer>: 0-2")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,2>);


    add("detection_profiles.[x].engines_enabled", "enable/disable L7 engines")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("detection_profiles.[x].kb_enabled", "enable/disable knowledge base information collection")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    for(auto const* field : {"match_request_id", "randomize_id", "cached_responses"}) {
        add(std::string("alg_dns_profiles.[x].") + field,
            "enable or disable the DNS ALG option")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    add("script_profiles.[x].type", "script execution type")
            .may_be_empty(false)
            .value_filter(VALUE_INT_RANGE<-1, 1>);
    add("script_profiles.[x].script-file", "script module path")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    for(auto const* field : {"authenticate", "resolve"}) {
        add(std::string("auth_profiles.[x].") + field,
            "enable or disable the legacy authentication option")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    const auto add_auth_identity_reference = [this](
            const char* field,
            auto available_profiles,
            const char* validation_message) {
        add(std::string("auth_profiles.[x].identities.[x].") + field,
            "profile selected for the legacy identity")
                .may_be_empty(true)
                .value_filter(is_in_vector(available_profiles, validation_message))
                .suggestion_generator(
                    [available_profiles](std::string const&, std::string const&) {
                        return available_profiles();
                    });
    };
    add_auth_identity_reference(
        "detection_profile",
        []() { return CfgFactory::get()->keys_of_db_prof_detection(); },
        "must be in detection_profiles");
    add_auth_identity_reference(
        "content_profile",
        []() { return CfgFactory::get()->keys_of_db_prof_content(); },
        "must be in content_profiles");
    add_auth_identity_reference(
        "tls_profile",
        []() { return CfgFactory::get()->keys_of_db_prof_tls(); },
        "must be in tls_profiles");
    add_auth_identity_reference(
        "alg_dns_profile",
        []() { return CfgFactory::get()->keys_of_db_prof_alg_dns(); },
        "must be in alg_dns_profiles");

    for(auto const* field : {
            "inspect",
            "no_fallback_bypass",
            "use_pfs",
            "left_use_pfs",
            "right_use_pfs",
            "left_disable_reuse",
            "right_disable_reuse",
            "allow_untrusted_issuers",
            "allow_invalid_certs",
            "allow_self_signed",
            "ocsp_stapling",
            "ct_enable",
            "failed_certcheck_replacement",
            "failed_certcheck_override",
            "only_custom_certs",
            "sslkeylog",
        }) {
        add(std::string("tls_profiles.[x].") + field,
            "enable or disable the TLS profile option")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_BOOL)
                .suggestion_generator(CfgValue::SUGGESTION_BOOL);
    }

    for(auto const* field : {"ocsp_mode", "ocsp_stapling_mode"}) {
        add(std::string("tls_profiles.[x].") + field, "certificate revocation mode")
                .may_be_empty(false)
                .value_filter(VALUE_UINT_RANGE<0, 2>);
    }

    for(auto const* field : {
            "client_hello_timeout",
            "handshake_timeout",
            "failed_certcheck_override_timeout",
        }) {
        add(std::string("tls_profiles.[x].") + field, "positive TLS timeout")
                .may_be_empty(false)
                .value_filter(VALUE_UINT_RANGE<1, INT_MAX>);
    }

    add("tls_profiles.[x].failed_certcheck_override_timeout_type",
        "certificate override timeout mode")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0, 1>);

    add("tls_profiles.[x].client_cert_action", "client-certificate handling policy")
            .may_be_empty(false)
            .value_filter(is_in_vector(
                []() {
                    return std::vector<std::string>{
                        "block_or_replacement",
                        "empty_client_cert",
                        "tls_bypass",
                        "use_configured",
                    };
                },
                "block_or_replacement, empty_client_cert, tls_bypass, or use_configured"))
            .suggestion_generator([](std::string const&, std::string const&) {
                return std::vector<std::string>{
                    "block_or_replacement",
                    "empty_client_cert",
                    "tls_bypass",
                    "use_configured",
                };
            });

    add("tls_profiles.[x].sni_filter_bypass", "SNI names excluded from inspection")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("tls_profiles.[x].redirect_warning_ports", "ports redirected to warning content")
            .may_be_empty(true)
            .value_filter(VALUE_UINT_RANGE<0, 65535>);

    add("tls_profiles.[x].sni_based_cert", "enable/disable loading custom, sni-based certificates (no mitm)")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("tls_profiles.[x].ip_based_cert", "enable/disable loading custom, address based certificates (no mitm)")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("tls_profiles.[x].sni_filter_use_dns_cache",
        "allow SNI bypass filters to match destination addresses from the DNS cache")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("tls_profiles.[x].sni_filter_use_dns_domain_tree",
        "allow wildcard SNI bypass filters to match the DNS domain tree")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("tls_profiles.[x].align_crypto_params",
        "mirror the upstream TLS version, cipher suite and certificate key type when possible")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("tls_profiles.[x].alpn_block",
        "reject ALPN negotiation instead of accepting the offered application protocol")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);


    add("tls_profiles.[x].alerts", "[all|unusual|mute] - adjust loging into event list")
            .help_quick(CfgValue::HELP_BOOL)
            .may_be_empty(false)
            .value_filter(is_in_vector(
                    []() -> std::vector<std::string> { return {"all", "unusual", "mute"}; },"[all|unusual|mute]"))
            .suggestion_generator(
                    [](std::string const& section, std::string const& variable) -> std::vector<std::string> {
                        return {"all", "unusual", "mute"};
                    });

    const auto add_signature_schema = [this](const char* section) {
        const std::string prefix = std::string(section) + ".[x].";

        for(auto const* field : {"name", "cat", "group", "enables", "engine"}) {
            add(prefix + field, "signature metadata")
                    .may_be_empty(std::string_view(field) != "name")
                    .value_filter(CfgValue::VALUE_ANY);
        }

        add(prefix + "side", "connection side selected by the signature")
                .may_be_empty(false)
                .value_filter(is_in_vector(
                    []() { return std::vector<std::string>{"client", "server"}; },
                    "client or server"))
                .suggestion_generator([](std::string const&, std::string const&) {
                    return std::vector<std::string>{"client", "server"};
                });
        add(prefix + "severity", "signature severity")
                .may_be_empty(false)
                .value_filter(VALUE_INT_RANGE<INT_MIN, INT_MAX>);

        const std::string flow_prefix = prefix + "flow.[x].";
        add(flow_prefix + "side", "flow direction")
                .may_be_empty(false)
                .value_filter(is_in_vector(
                    []() { return std::vector<std::string>{"r", "w"}; },
                    "r or w"))
                .suggestion_generator([](std::string const&, std::string const&) {
                    return std::vector<std::string>{"r", "w"};
                });
        add(flow_prefix + "type", "flow matcher type")
                .may_be_empty(false)
                .value_filter(is_in_vector(
                    []() { return std::vector<std::string>{"regex", "simple"}; },
                    "regex or simple"))
                .suggestion_generator([](std::string const&, std::string const&) {
                    return std::vector<std::string>{"regex", "simple"};
                });
        add(flow_prefix + "signature", "flow matcher expression")
                .may_be_empty(false)
                .value_filter(CfgValue::VALUE_ANY);
        for(auto const* field : {"bytes_start", "bytes_max"}) {
            add(flow_prefix + field, "non-negative matcher byte boundary")
                    .may_be_empty(false)
                    .value_filter(VALUE_UINT_RANGE<0, INT_MAX>);
        }
    };
    add_signature_schema("starttls_signatures");
    add_signature_schema("detection_signatures");

    init_routing();
    init_captures();

    #ifdef USE_EXPERIMENT
    init_experiment();
    #endif
}


void CfgValueHelp::init_routing() {
    add("routing.[x].dnat_address", "change destination address")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_address(); },"must be in address_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_address();
            });

    add("routing.[x].dnat_port", "change destination port ")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { return CfgFactory::get()->keys_of_db_port(); },"must be in port_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                return CfgFactory::get()->keys_of_db_port();
            });
    add("routing.[x].dnat_lb_method", "how to distribute connections if more targets")
            .may_be_empty(true)
            .value_filter(is_in_vector([]() { std::vector<std::string> r {"round-robin", "sticky-l3", "sticky-l4" }; return r; }, "must be in port_objects"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                std::vector<std::string> r {"round-robin", "sticky-l3", "sticky-l4" }; return r;
            });
    add("routing.[x].rewrite_sni", "exact client SNI to rewrite on the outbound TLS connection")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);
    add("routing.[x].rewrite_sni_to", "replacement SNI for the outbound TLS connection")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);
}

void CfgValueHelp::init_captures () {
    add("captures.options.metadata", "export SXME connection metadata and fingerprints")
        .help_quick(CfgValue::HELP_BOOL)
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL)
        .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("captures.options.statistics", "collect and export full SXST entropy and flow statistics")
        .help_quick(CfgValue::HELP_BOOL)
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL)
        .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("captures.options.transport", "export SXTL negotiated transport security metadata")
        .help_quick(CfgValue::HELP_BOOL)
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL)
        .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("captures.options.protocol_events", "export SXPP protocol lifecycle events")
        .help_quick(CfgValue::HELP_BOOL)
        .may_be_empty(false)
        .value_filter(CfgValue::VALUE_BOOL)
        .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("captures.local.enabled", "globally enable/disable file captures")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("captures.local.pcap_quota", "Max size of pcap_single file (in MB). Zero means no limits.")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_UINT);

    add("captures.local.dir", "directory where to write capture files")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_DIR);
    add("captures.local.file_prefix", "capture filename prefix")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);
    add("captures.local.file_suffix", "capture filename suffix")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);

    add("captures.local.format", "capture file format")
            .may_be_empty(false)
            .value_filter(is_in_vector([]() { std::vector<std::string> r {"pcap_single", "pcap", "smcap" }; return r; },
                                       "write into single pcap, per-connection pcap, or per connection smcap"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                std::vector<std::string> r {"pcap_single", "pcap", "smcap" }; return r;
            });

    add("captures.remote.enabled", "globally enable/disable tunnelled capture emission")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL);

    add("captures.remote.tun_type", "select tunnelling protocol")
            .may_be_empty(false)
            .value_filter(is_in_vector([]() { std::vector<std::string> r {"gre", }; return r; },
                                       "tunnel type"))
            .suggestion_generator([](std::string const& section, std::string const& variable) {
                std::vector<std::string> r{"gre",};
                return r;
            });

    add("captures.remote.gre_format", "select GRE capture record format")
            .may_be_empty(false)
            .value_filter(is_in_vector([]() {
                return std::vector<std::string>{"traffic", "pcapng", "spq1"};
            }, "plaintext packets, native PCAPNG records, or SPQ1 records"))
            .suggestion_generator([](std::string const&, std::string const&) {
                return std::vector<std::string>{"traffic", "pcapng", "spq1"};
            });

    add("captures.remote.tun_dst", "set tunnel destination IP address")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_IPHOST);
    add("captures.remote.tun_ttl", "set tunnel TTL (ie. to not accidentally leave your premises)")
            .may_be_empty(false)
            .value_filter(VALUE_UINT_RANGE<0,255>);
    add("captures.remote.bind_interface", "interface used for the capture tunnel")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);



}

#ifdef USE_EXPERIMENT
void CfgValueHelp::init_experiment() {
    add("experiment.enabled_1", "enable/disable experiment #1")
            .may_be_empty(false)
            .value_filter(CfgValue::VALUE_BOOL)
            .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    add("experiment.param_1", "set parameter for experiment #1")
            .may_be_empty(true)
            .value_filter(CfgValue::VALUE_ANY);
}
#endif

std::pair<std::optional<std::string>, std::string> CfgValueHelp::value_check(std::string const& varname, std::string const& value_argument) {

    auto masked_varname = sx::str::cli::mask_array_index(varname);

    auto cli_e = find(masked_varname);
    bool may_be_empty = true;

    struct filter_result_e {
        filter_result_e(bool b, std::string const& v) : value_filter_check(b), value_filter_check_response(v) {};
        bool value_filter_check = true;
        std::string value_filter_check_response;
    };
    std::list<filter_result_e> filter_result;
    auto value_modified = value_argument;


    if(not cli_e.has_value()) {
        // try also mask the parent
        auto masked_parent = sx::str::cli::mask_parent(varname);
        cli_e = find(masked_parent);
    }


    if(cli_e.has_value()) {
        may_be_empty = cli_e->get().may_be_empty();

        if(not value_modified.empty()) {

            for(auto this_filter: cli_e->get().value_filter()) {
                auto retval = std::invoke(this_filter, value_modified);

                // value is not applicable according to this filter
                if(not retval.accepted()) {

                    filter_result.emplace_back(false, retval.get_comment());

                    break;
                } else {
                    value_modified = retval.get_value();
                    filter_result.emplace_back(true, retval.get_comment());
                }
            }
        }
    }


    // empty value check
    if(value_argument.empty() and not may_be_empty) {

        return { std::nullopt, "this attribute cannot be empty" };
    }


    for(auto const& fr: filter_result) {
        if(not fr.value_filter_check) {
            return { std::nullopt, string_format("Value check failed: %s", fr.value_filter_check_response.c_str()) };
        }
    }



    auto path_elems = string_split(masked_varname, '.');
    try {
        if (masked_varname.find("policy.[x]") == 0) {

            // check policy
            if(path_elems[2] == "src" or path_elems[2] == "dst") {

                auto addrlist = CfgFactory::get()->keys_of_db_address();
                if(std::find(addrlist.begin(), addrlist.end(), value_modified) == addrlist.end()) {
                    return { std::nullopt, string_format("policy values for %s: %s not found address db", path_elems[2].c_str(), value_modified.c_str()) };
                }
            }
        }
    }
    catch(std::out_of_range const& e) {
        return { std::nullopt, "value_check: returning FAILED: out of range" };
    }

    return { value_modified, "" };
}


std::string CfgValueHelp::help(help_type_t htype, const std::string& section, const std::string& key) {

    std::regex match ("\\[[0-9]+\\]");
    std::string masked_section  = std::regex_replace (section, match, "[x]");

    auto what = masked_section + "." + key;
    auto cli_e = find(what);

    if(not cli_e.has_value()) {
        std::regex remove_last_part("\\.[^.]+$");
        masked_section = std::regex_replace(section, remove_last_part, ".[x]");
        cli_e = find(masked_section + "." + key);
    }


    if(cli_e.has_value()) {
        if (htype == CfgValueHelp::help_type_t::HELP_QMARK) {
            return cli_e->get().help_quick();
        } else {
            return cli_e->get().help();
        }
    }

    return std::string();
}
