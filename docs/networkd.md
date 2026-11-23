# Optional Networkd service

Build with `-DSMITHPROXY_NETWORKD=ON` and the distribution's libnftables development
package. The main proxy links only the small Unix-socket client, not libnftables.
Installation does not enable the daemon or replace existing services.

Networkd reads `smithproxy.cfg` from the native CFtar archive. It never writes
configuration, assigns inside/outside roles, or executes `smithproxy.startup.cfg`.
The packaged services separate shared host state from per-tenant firewall state.

Add a top-level section to the main configuration inside the archive:

```libconfig
networking = {
    table = "smithproxy_networkd";
    placement = "before";
    interfaces = [ "-" ];
    mark = 1;
    mask = 1;
};
```

`control_socket` tells Smithproxy where to notify after a successful archive save;
the default is `/run/smithproxy-networkd/TENANT/control.sock`. Omit this setting
when using the packaged template; an explicit override must match the daemon endpoint.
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
After a crash, exact leftover entries can be borrowed on restart. Packaged tenant
instances only check this state; the host instance alone creates or repairs it.

Host defaults are `forwarding=true`, `nonlocal_bind=true`, `tcp_syn_retries=3` and
legacy `tcp_low_latency=true`. The last knob has no effect on modern kernels and
is skipped if absent. Sysctls are left in place on normal stop, as in the old
script. Reload failure attempts to restore tracked sysctls and newly added
routes. This is not a kernel-wide atomic transaction: changing `ip_forward` can
reset other IPv4 defaults. Configure routing/sysctls externally and set the two
management flags false when another service owns them. Routing identifiers and
management mode cannot change during reload; they require a restart.

The services use `Type=notify`: readiness follows successful initial application.
The dependency chain is `sx-core@NAME` -> `sx-networkd@NAME` -> `sx-networkd-host`.
The host reads `/etc/smithproxy/smithproxy.cftar` for shared routing/sysctl policy,
independent of the default proxy's `accept_tproxy`. Stopping default or the last
tenant leaves the host running. Stopping/restarting the host propagates to tenant
services and cores. After an unexpected host failure, explicitly restart affected
cores once the host is healthy; dependency startup is not automatic recovery of
previously stopped consumers.

For an explicit switch, install the provided **full template**
`/usr/share/smithproxy/networkd/sx-core@.networkd.service` as
`/etc/systemd/system/sx-core@.service`. Preserve site-specific settings and remove
any old explicit `sx-core@default.service` override. A drop-in cannot clear old
`Requires` dependencies. Reload systemd, stop/disable legacy network services and
check timers, then start each core with its new dependency. Installation performs
none of these actions. Each tenant unit conflicts with its legacy service/timer.
All archives must already contain the migrated `networking` settings; conversion
of arbitrary legacy startup scripts is not implemented by this patch.

`systemctl reload sx-networkd@NAME` waits for a synchronous acknowledgement.
Tenant reload refuses missing shared prerequisites; reload `sx-networkd-host`
to repair them. Shared policy changes require a coordinated restart of the host
and dependent tenants. Saving tenant configuration notifies only that tenant.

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

Tenant names, numeric indices and IPv4/IPv6 ranges come from
`smithproxy.tenants.cfg`. Named instances prefer `smithproxy.NAME.cftar`; a
present but unusable tenant archive or legacy configuration is an error, not a
fallback. With no tenant-specific configuration, they read the shared archive.
Registry indices offset both TPROXY and default redirect listeners; QUIC still
matches its original service port and targets its offset listener. Shared policy
is inherited from the main archive, with conflicting tenant overrides rejected.
Tables receive a `_tINDEX` suffix and sockets have separate runtime directories.

Duplicate names/indices and overlapping named CIDRs are rejected. Names must use
at most 32 alphanumeric, underscore or hyphen characters. Default excludes all
registered named ranges, even when those tenants are stopped. Registry changes
require coordinated reloads of default and affected tenants; changing a running
tenant's index requires restart. Registry files are not watched automatically.
Blackhole admission and live rules obey the same tenant scope. Traffic between
two named tenant ranges retains the legacy source-or-destination matching rule;
this patch does not define a new precedence policy for such traffic.
The daemon never assigns or publishes inside/outside roles.
DNS redirect defaults to `settings.udp_port + 973`, matching the proxy listener.
Explicit listener overrides are available for migration but must match the proxy.

`tests/integration/networkd/host_state_test.py BUILD_DIRECTORY` checks native route
installation, sysctl defaults, health, pause/resume, drift repair, routing conflicts,
rollback after a rejected firewall commit and preservation of borrowed state.

`tests/integration/networkd/tenant_services_test.py BUILD_DIRECTORY` exercises
shared-host lifetime, three tenant instances, IPv4/IPv6 TCP/UDP/QUIC delivery,
reload and restart isolation, invalid shared-policy overrides, drift repair and
unchanged archive contents inside isolated network namespaces.
