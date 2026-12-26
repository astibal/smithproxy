# Replacement of sx_network

This is a behavior comparison against `etc/smithproxy.startup.sh`, not a claim
that arbitrary shell configuration can be executed by Networkd. Native firewall
operations use libnftables; routes and interface events use netlink.

| Legacy behavior | Networkd replacement | Evidence |
|---|---|---|
| start / stop | private child acknowledgement and parent EOF | CLI and host-state integration |
| bypass / unbypass | pause / resume for new TPROXY and REDIRECT flows | transparent and redirect traffic tests |
| check / watch | explicit check and periodic health events | host-state and event tests |
| interface `-`, `+`, `*`, explicit names | topology selectors and netlink-triggered rebuild | config/rule units; process topology test |
| TCP, TLS, UDP, DTLS ports and catch-all | ordered specific-port matches then catch-all | migration input matrix; transparent traffic test |
| QUIC enabled or blocked | configured proxy port | rule units |
| IPv6 UDP bypass and extra UDP drops | ipv6_udp and drop_udp_ports | migration matrix; rule units |
| local destination protection | fib local/broadcast/multicast exclusions | generated rules and blackhole validation tests |
| explicit bidirectional bypass triples | source/destination/port entries for TCP and UDP | three-namespace bypass traffic test |
| local OUTPUT TCP/TLS/DNS redirects | native NAT output chain | IPv4/IPv6 redirect traffic tests |
| root / user / LAN redirect exemptions | root plus numeric UID list and LAN switch | redirect traffic test |
| fwmark/mask and policy routing table | explicit settings and host-owned prerequisites | host-state conflict/rollback/borrowed-state tests |
| forwarding, nonlocal bind, SYN retries, low latency | child-managed sysctls | host-state tests; low-latency knob skipped when unavailable |
| instance isolation | run separate network namespaces | legacy scoped inputs rejected |
| startup configuration persistence | network.cfg in the same CFtar; legacy startup retained | migration matrices, CLI and document preservation tests |

Defaults audited directly: interface selector `-`; TCP ports
80/25/587/21/143/110/5222/65000; TLS ports 443/465/636/993/995/10443;
UDP port 53; empty DTLS/drop lists; TCP-all on; UDP-all off; IPv6 UDP on;
TPROXY ports 50080/50443; redirect ports 51080/51443/51053; mark/mask 1/1;
routing table 100; LAN exemption off. Listener overrides must agree with the
actual proxy configuration during automatic migration.

## Explicit differences and boundaries

- Startup shell hooks, expansions and conditionals are not run by the daemon or
  migration tool. Translate the intended behavior explicitly before cutover.
  Unsupported input fails before publication; it is not silently discarded.
- Automatic migration accepts numeric UID exemptions. Account names require
  explicit conversion to the intended deployment UID.
- Chain names are replaced by an owned nftables table with internal chains.
  Unknown legacy variables are rejected, including obsolete chain-name overrides.
- Table placement is explicit (`before` or `after`). Networkd does not take over
  foreign firewall tables. An accept verdict does not override later unrelated
  nftables base chains; whole-host firewall ownership remains future work.
