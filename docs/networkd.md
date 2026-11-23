# Optional Networkd service

Build with `-DSMITHPROXY_NETWORKD=ON` and the distribution's libnftables development
package. The main proxy links only the small Unix-socket client, not libnftables.
Installation does not enable the daemon or replace existing services.

Networkd reads `smithproxy.cfg` from the native CFtar archive. It never writes
configuration, assigns inside/outside roles, or executes `smithproxy.startup.cfg`.
The packaged service currently targets the default tenant only.

Add a top-level section to the main configuration inside the archive:

```libconfig
networking = {
    table = "smithproxy_networkd";
    placement = "before";
    interfaces = [ "-" ];
    control_socket = "/run/smithproxy-networkd/control.sock";
    mark = 1;
    mask = 1;
};
```

`control_socket` tells Smithproxy where to notify after a successful archive save;
the daemon's endpoint is set by its command-line argument. Keep them identical.
A failed notification is logged as a warning without reversing a completed save.
Unsaved edits do not change Networkd's active configuration.

Interface selectors are `*` (all addressed non-loopback interfaces), `-` (those
without a default route), or `+` (those with a default route). A selector must
stand alone; otherwise supply explicit names. Netlink events trigger reevaluation.
Networkd does not publish these results back to Smithproxy's role monitor.

Placement means lower or higher hook priority than existing IPv4/IPv6 base
chains, within supported bounds. It is not exclusive host firewall management.
No unrelated table is flushed. A terminal drop in another firewall still applies.

## Deployment

Networkd manages native nftables, IPv4/IPv6 fwmark policy routing and the host
sysctls formerly applied by `sx_network`. It uses rtnetlink directly, without
iptables compatibility, shell execution or an iproute2 subprocess. Native
Networkd does not execute arbitrary shell hooks from the startup configuration;
translate their intended network settings explicitly before switching.

With TPROXY enabled, `manage_routing` and `manage_sysctls` default to true. Routing
uses `routing_table=100`, `routing_priority=10000` and the configured `mark/mask`.
Reserved kernel tables and conflicting entries are rejected before mutation.
Exact existing routes/rules can be borrowed and survive clean shutdown. Entries
created by this process are removed on clean shutdown, after interception stops.
After a crash, exact leftover entries can be borrowed on restart. Do not use the
same routing table/priority for independent tenant daemons.

Host defaults are `forwarding=true`, `nonlocal_bind=true`, `tcp_syn_retries=3` and
legacy `tcp_low_latency=true`. The last knob has no effect on modern kernels and
is skipped if absent. Sysctls are left in place on normal stop, as in the old
script. Reload failure attempts to restore tracked sysctls and newly added
routes. This is not a kernel-wide atomic transaction: changing `ip_forward` can
reset other IPv4 defaults. Configure routing/sysctls externally and set the two
management flags false when another service owns them. Routing identifiers and
management mode cannot change during reload; they require a restart.

The daemon unit uses systemd `Type=notify`: readiness follows the initial kernel
commit. `systemctl reload sx-networkd` waits for a control-socket acknowledgement
and reports failure if the new configuration cannot be applied.

For an explicit switch of the default tenant, install the provided **full unit**
example `/usr/share/smithproxy/networkd/sx-core@default.networkd.service` as
`/etc/systemd/system/sx-core@default.service`. Preserve any site-specific settings.
A drop-in cannot remove the template's existing `Requires=sx-network@default.service`.
Reload systemd, stop/disable the old default network service and check timer,
then start the core with its new dependency. These operations are not performed
by the installer. The daemon unit conflicts with the legacy default service/timer.

The socket lives in a dedicated systemd runtime directory. By default only root
is authorized. For a proxy running under another UID, override
`Environment=NETWORKD_ALLOWED_UID=<numeric UID>` in the Networkd unit. The socket
is mode 0600 and requests also require matching `SO_PEERCRED` (root is allowed).
Networkd and the proxy must refer to the same archive and relevant network namespace.

## Lifetime and blackholing

SIGTERM removes the ephemeral interception table by closing its owner socket.
Blackhole sets persist across restart; their elements retain their original TTL.
Startup refuses foreign tables and live owners. Failed reloads retain old rules.
A manually started daemon refuses an existing socket path; systemd cleans its
runtime directory between service instances, including after crashes.

Blackhole commands are synchronous, bidirectional and require concrete IPv4/IPv6
TCP/UDP tuples with nonzero ports. Unspecified and local endpoints are rejected.
Kernel rules additionally exclude local endpoints if topology changes later.
Successful replies follow kernel acknowledgement, without an arbitrary sleep.
A caller must not shut down a socket after a timeout or error. Its requested TTL
must cover the intended teardown/quarantine interval.

The client API is available for integration; this patch does not add a Spider
`stall-fail` action or change proxy teardown. Ordinary sockets with a local
endpoint cannot be blackholed under this contract. Transparent flows must use
their actual nonlocal tuple; a local endpoint must never be disguised to bypass
validation.

## Verification

`unit.networkd_blackhole` covers validation and acknowledgement ordering.
`tests/integration/networkd/process_test.py BUILD_DIRECTORY` creates isolated
user/network namespaces and tests real nftables, emitted FIN/RST packets,
topology changes, reload failures, readiness and persistent leases across restart.
This is not yet a real Smithproxy socket-shutdown integration test.

`save_notification_test.py BUILD_DIRECTORY` runs a proxy with temporary CFtar
resources and verifies the saved networking subtree before acknowledging its
notification. It requires loopback access; run it in a disposable namespace.

`tests/integration/networkd/transparent_test.py BUILD_DIRECTORY` creates two
isolated network namespaces and verifies actual IPv4/IPv6 TCP and UDP delivery
through daemon-generated TPROXY rules. It covers plaintext, TLS, catch-all TCP,
DNS and DTLS listener selection using transparent fixture sockets. It also verifies
that established TCP survives pause, new UDP is not intercepted until resume, and
tenant address restrictions and listener offsets work for both IP families. Networkd itself installs the policy routes and sysctls in the fixture. This does not test forwarding of bypassed traffic or the full proxy runtime.


## Operations and legacy settings

`--check SOCKET` verifies live policy routes, sysctls and the committed interception
table. The daemon repeats this check every 30 seconds and logs only health
transitions, replacing the legacy check/watch timer. It does not silently repair
administrator changes: an explicit reload repairs missing managed prerequisites.
`--pause SOCKET` and `--resume SOCKET` replace bypass/unbypass for new transparent
interception. Established transparent socket diversion, redirect and blackhole
leases remain active. Pause survives reload but not process restart.

The binary protocol adds check=5, pause=6 and resume=7; all require empty payloads
and acknowledge only after the corresponding action completes. Blackhole opcodes
remain 10001/10002.

| Legacy setting | Main configuration / behavior |
|---|---|
| SMITH_RUN_TRANSPARENT / SMITH_RUN_REDIRECT | settings.accept_tproxy / accept_redirect |
| SMITH_RUN_SOCKS | settings.accept_socks; no firewall action, as before |
| SMITH_INTERFACE | networking.interfaces, including `-`, `+`, `*` |
| SMITH_TCP/TLS/UDP/DTLS_PORTS | networking.tcp_ports / tls_ports / udp_ports / dtls_ports |
| SMITH_TCP/UDP_PORTS_ALL | networking.tcp_all / udp_all |
| TEMP_DTLS_DROP | networking.drop_udp_ports |
| SMITH_IPV6_UDP_BYPASS | networking.ipv6_udp=false; QUIC remains blocked |
| SMITH_QUIC_ENABLED / PORTS | settings.quic_workers / quic_port |
| SMITH_*_TPROXY | listener ports from settings; optional tenant_index offset |
| DIVERT_FWMARK / FWMASK / IP_RULE | networking.mark / mask / routing_table |
| REDIRECT_TCP/TLS/DNS_PORT | networking.redirect_tcp_port / redirect_tls_port / redirect_dns_port |
| REDIRECT_EXEMPT_USERS | networking.redirect_exempt_uids; root remains exempt |
| REDIRECT_EXEMPT_LAN | networking.redirect_exempt_lan |
| BYPASS_CONNECTIONS | networking.bypass entries with source, destination, port |
| tenant table index and ranges | networking.tenant_index and tenant_ranges |
| SMITH_CHAIN_NAME / DIVERT_CHAIN_NAME | networking.table; private internal chains |
| before/after shell hooks | explicitly migrate required behavior; no shell execution |

Nondefault tenants require explicit `tenant_ranges`, a unique table name, control
socket and routing table/priority. `tenant_index` offsets TPROXY listener ports,
not redirect ports, matching the old script. The packaged service still targets
the default tenant; additional tenants can run the same executable with their own
archive and endpoint. The daemon never assigns or publishes inside/outside roles.
DNS redirect defaults to `settings.udp_port + 973`, matching the proxy listener.
Explicit listener overrides are available for migration but must match the proxy.

`tests/integration/networkd/host_state_test.py BUILD_DIRECTORY` checks native route
installation, sysctl defaults, health, pause/resume, drift repair, routing conflicts,
rollback after a rejected firewall commit and preservation of borrowed state.
