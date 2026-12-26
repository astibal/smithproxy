# NetworkD as a Smithproxy child

Build with `-DSMITHPROXY_NETWORKD=ON` to install the private child and the
offline archive tool alongside Core. Only the child links libnftables.
> [!WARNING]
> **NETWORKD USES A DIFFERENT SERVICE AND CONFIGURATION WORKFLOW.**
> Enabled builds install `smithproxy.service` and a private worker. They stop
> installing `sx_network` and the legacy templated Core/networking units.
> Existing installed units and timers must be stopped and disabled during
> [manual cutover](networkd-cutover.md). Installing the build leaves the
> configuration and existing AppArmor profile in place. A disabled or missing
> `network.cfg` leaves Core running without NetworkD interception.

The option defaults to OFF; the legacy installation path remains available
in that build mode. There is no `smithproxy-networkd.service` to enable.

## Activation and ownership

Core reads the CFtar. Only a separate `network.cfg` with explicit activation
and at least one of `settings.accept_tproxy` or `settings.accept_redirect`
starts NetworkD. CONNECT and SOCKS alone require no network child.
An example document after reviewing the interfaces is

```
network = {
    enabled = true;
    interfaces = [ "lan0" ];
};
```

Core starts the priv broker before dropping its startup identity. That broker
launches the NetworkD sibling on demand and returns a private socket to Core.
A private Unix sequenced-packet socket on descriptor 3 carries the listener
settings and the complete network document. No public socket, file polling,
archive access or separate systemd unit is required. The child waits for a
valid configuration before opening network resources. Core decides interface
roles. Netlink events trigger rule reconciliation within the configured scope.

Startup waits for the initial acknowledgement. A successful save or configuration
reload queues the latest document. A save confirms persistence. Check
`show event list` for the application result. A rejected replacement leaves the
previous generation in place. Core detects channel loss, asks the priv broker
to reap the old process and start a replacement, then replays the latest saved
configuration. This works after `--run-as` without restarting Core. Interception
may be temporarily unavailable while the rules are restored. A running Core
does not by itself guarantee connectivity during the interruption.

On disable or parent EOF the child releases its interception table, owned
routes and rules. Existing timed leases survive until expiration. A clean
shutdown removes the empty lease table. NetworkD uses protocol 243 and
per-network-namespace markers in /run to recover routing ownership after a
crash. Without a writable /run, only in-memory ownership is available.
The legacy sx_network script uses protocol 242 and separate ownership records.
Entries that predate tracking are preserved and may require manual review.
No other instance coordinates
shared host resources. Use separate network namespaces for isolated instances.

## Operator diagnostics

In privileged EXEC mode, start with `diag network status` and
`diag network check`. Status combines the last worker health sample with
Core's current interface roles. Check reads live state without repairing it.
A queued or retrying configuration can differ from the active one.

| Command under `diag network` | What it shows |
|---|---|
| `interfaces` | Configured selectors, applied interface names and Core roles |
| `stats`, `events` | Supervisor counters, worker counters since start and up to 32 recent messages |
| `rules list` | Copyable live rule definitions without handles or packet/byte values |
| `rules counters` | Live rules with packet/byte counts, reset when rules are replaced |
| `rules generated` | Preview using the worker's active settings and current topology |
| `rules check`, `rules diff` | Last acknowledged interception snapshot versus live kernel state, excluding handles and counter values |
| `routing list`, `routing generated` | Relevant live policy rules and routes, or the desired entries |
| `routing check`, `routing diff` | Missing entries, direct conflicts and possible mark overlaps |
| `sysctl list`, `sysctl check` | Managed values or just mismatches |

Diff lines use `-` for missing and `+` for unexpected entries. Rule order
matters. A mark overlap alone does not establish a conflict since other
selectors can narrow a rule. The separate timed lease table is outside
the interception diff. Reports larger than 512 KiB are rejected.

Use `debug set network 8` or select a topic such as `network.interfaces`,
`network.routing`, `network.nft`, `network.health`, `network.ipc` or
`network.lifecycle`. Core picks up worker traces on its two-second collector interval.
For live output, check the internal and terminal thresholds with
`debug level` and `debug term`. Set both to 8 if needed.
The worker keeps up to 64 pending debug lines separately from operational
events and reports overflow. Repeated identical warnings on the same topic
are suppressed for 30 seconds. Warnings remain active without tracing.

Query the level first with `debug set network` and restore that number afterwards.

### Manual operations

These commands affect live traffic. They leave the saved configuration intact.

- `diag network reload` replays the latest configuration submitted by Core.
- `diag network rebuild` forces the active worker to reapply its current rules.
- `diag network pause` suspends interception across worker recovery.
  Use `diag network resume` to resume it.
- `diag network stop` stops the worker and suppresses automatic restarts
  until `diag network start` or a Core restart. A disabled configuration
  still prevents startup. Owned interception and routing state is released.
  Timed leases and host sysctl values can remain.
- `diag network restart` replaces the worker and applies the latest submitted
  configuration. Core stays up but interception may be interrupted.

## Editing

Use `configure network` alongside `configure engine`, `configure admin` and
`configure gui`. Both `configure network` and `configure engine` followed by
`edit network` edit the same running revision. Use `save config` to publish
listener changes and network.cfg together. The document must exist first.

```
configure network
set enabled true
save config
```

## Bypass collection CLI

Bypass entries use the same configuration session and revision history:

```
configure network
edit bypass
add 192.0.2.0/24 198.51.100.0/24 443
edit 0
set port 8443
end
remove [0]
save config
```

`add` requires source network, destination network and destination port. The
candidate must pass the Networkd parser before entering the running revision:
addresses must be valid and share a family, and the port must be 1–65535.
Both IPv4 and IPv6 are supported. A failed add/set/remove keeps the revision unchanged.

## Legacy setting map

| Legacy setting | Main configuration / behavior |
|---|---|
| SMITH_RUN_TRANSPARENT / SMITH_RUN_REDIRECT | settings.accept_tproxy / accept_redirect |
| SMITH_RUN_SOCKS | settings.accept_socks; no firewall action, as before |
| SMITH_INTERFACE | network.interfaces, including `-`, `+`, `*` |
| SMITH_TCP/TLS/UDP/DTLS_PORTS | network.tcp_ports / tls_ports / udp_ports / dtls_ports |
| SMITH_TCP/UDP_PORTS_ALL | network.tcp_all / udp_all |
| TEMP_DTLS_DROP | network.drop_udp_ports |
| SMITH_IPV6_UDP_BYPASS | network.ipv6_udp=false; QUIC remains blocked |
| SMITH_QUIC_ENABLED / PORTS | settings.quic_workers / quic_port |
| SMITH_*_TPROXY | listener ports from settings |
| DIVERT_FWMARK / FWMASK / IP_RULE | network.mark / mask / routing_table |
| REDIRECT_TCP/TLS/DNS_PORT | network.redirect_tcp_port / redirect_tls_port / redirect_dns_port |
| REDIRECT_EXEMPT_USERS | network.redirect_exempt_uids; root remains exempt |
| REDIRECT_EXEMPT_LAN | network.redirect_exempt_lan |
| BYPASS_CONNECTIONS | network.bypass entries with source, destination, port |


## Roadmap: optional whole-host firewall management

Design direction agreed on 2026-11-23; this section describes future work, not
implemented behavior or a change to the current migration scope.

Today Networkd primarily prepares traffic delivery to Smithproxy, replaces the
network responsibilities of `sx_network`, and provides scoped operations such
as connection blackholing. Whole-host firewall ownership will be an explicit
opt-in mode. Deployments that only need proxy traffic steering must remain usable
without enabling it.

The future mode will also manage native nftables policy for traffic that does
not belong in Smithproxy. Reuse the existing Smithproxy policy model and its
administrative interface, with additional OS-level targets. Working names are
`OS accept` and `OS reject`; the final configuration/API names are not decided.
These are packet-filter decisions, distinct from the existing proxy-level
`accept` and `reject` actions.

Intended evaluation order:

1. Evaluate OS-target policy rules first, preserving their relative policy order.
2. A matching OS accept permits traffic through the host network stack without
   diverting it into Smithproxy. A matching OS reject rejects it in the kernel;
   it also never enters Smithproxy.
3. Traffic not decided by the OS-policy stage continues to the existing proxy
   steering rules and the applicable remaining host policy.

Networkd will compile these OS-target rules into the host firewall ruleset. The
result is one administrative policy surface for both proxy and non-proxy traffic,
with kernel enforcement of OS decisions. Whole-host policy must have host-level
ownership with an explicit lifetime independent of individual listeners.

Dynamic policy objects are part of this direction, not just static IP/port
rules. An FQDN address object referenced by an OS-target policy should use the
addresses maintained by Smithproxy's existing resolution mechanism. Networkd
will translate that resolved policy into native nftables sets/rules and update
them as the resolved addresses change. This does not imply a second independent
DNS resolver in Networkd.

A future "internet service" object (not currently implemented in Smithproxy)
should likewise be usable as a policy destination and expand into the relevant
kernel-matchable sets/rules managed by Networkd. Its exact schema and data source
remain undecided. The intent is to reuse meaningful policy objects across proxy
and OS enforcement, rather than require administrators to maintain a separate
static firewall policy.

Updates need a defined handoff from object resolution to kernel enforcement,
including additions/removals, IPv4/IPv6, expiry, failed or empty resolution,
restart recovery, and atomic replacement of the affected generation. These
failure semantics remain design work; they must not silently broaden access.

Implementation details still requiring design:

- Define which existing policy predicates can be evaluated by the kernel. Do not
  silently weaken or ignore proxy-only conditions when compiling OS rules.
- Specify INPUT/OUTPUT/FORWARD coverage, the unmatched-traffic default, and coexistence versus exclusive ownership of other rules.
- Implement the intended bypass across netfilter hooks explicitly: an nftables
  `accept` verdict alone does not guarantee that later chains or hooks cannot
  process or divert the packet.
- Define rejection behavior, atomic publication/recovery, and management-access
  protection before enabling whole-host ownership.
