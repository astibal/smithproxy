# Interface roles and policies

Linux packet-info socket APIs are required. TCP listeners enable IP_PKTINFO and
IPV6_RECVPKTINFO; the accepted connection reads IP_PKTOPTIONS or
IPV6_2292PKTOPTIONS before policy selection, including delayed TLS initialization.
UDP retains the first datagram's interface on its existing flow. No helper daemon
or packet verdict queue is involved. The index is the kernel's logical ingress
at the socket layer, not a promise of the original physical port or first SYN.

```
settings = {
    interfaces = (
        {
            description = "Guest ethernet";
            match_type = "if_name";
            match = "enp2s0";
            role = "Guest";
        },
        {
            description = "Office subnet";
            match_type = "if_address";
            match = "10.20.0.0/16";
            role = "Office";
        }
    );
};
```

Rules are ordered: first match wins for each interface. `match_type` is either
`if_name` or `if_address`. An interface name is matched exactly; an address match
is an IP or CIDR containing at least one assigned interface address, not a traffic
selector or route to that network. IPv4 and IPv6 are supported. Multiple interfaces
may have the same role. A selector matching no interfaces is valid. An explicitly
added row remains inert until `match_type`, `match`, and `role` are all populated.

Schema upgrade converts the older nested single-selector representation. A rare
legacy rule containing both name and address selectors keeps its original AND
semantics and serialization until an administrator replaces it explicitly.

Unmatched loopbacks have role Local; interfaces referenced by unicast default
routes have role Outside; every other interface, including unaddressed devices,
has role Inside. Defaults in all routing tables count, including backup defaults;
this is classification, not a claim that all those routes are selected. Defaults
using RTA_NH_ID nexthop objects are currently unresolved: role metadata becomes
unavailable rather than guessing Inside. Inline multipath defaults are supported. There
are no order-dependent numbered aliases. A custom role replaces the automatic
role. Removing settings.interfaces restores automatic roles. Diagnostics remain
available through `diag sys netlink info`, now including per-interface roles.

Policies accept optional nonempty string selectors `ingress_role` and
`egress_role`. Omission means unrestricted. A non-existent role matches no
interfaces. If an active policy needs interface metadata that cannot be obtained,
selection denies rather than skipping a potential deny rule. Configurations
without role selectors do not require route lookups and retain existing behavior.

Egress means the result of a destination-only kernel RTM_GETROUTE query at policy
selection. Queries use private sockets and a 100 ms whole-exchange deadline; they
run once per destination endpoint per selection, not once per rule. Hostnames
must already have been resolved. IPv4-mapped targets are normalized. Unreachable,
blackhole, prohibited, ambiguous and failed results are unknown, not interface 0.
This does not model custom source/mark/UID/VRF/port-based routing or enforce the
physical path after later routing changes. No NFQUEUE/NFLOG enforcement is added.

Role assignment uses immutable snapshots. A failed default-route dump makes role
metadata unavailable and triggers resynchronization; it does not turn an uncertain uplink into an authorized
Inside interface. Local-address protection continues to use address validity
independently. Interface and routing notifications refresh the snapshot.

## Configuration transactions

`parse_interface_roles()` is a pure candidate parser: it does not query the
network or mutate NetworkCtx. `load_settings()` parses the complete list before
publishing one replacement snapshot under its existing configuration lock.
Serialization retains list order. Applying the previous configuration through
`load_settings()` restores its rules, including restoring defaults when the list
is absent. This follows cfg-transactions' apply/rollback path; candidate
preparation must not call the runtime setter. Malformed selectors set LOAD_ERRORS
and leave the previous role map intact, allowing the transaction layer to reject
and roll back the commit. Pure semantic prevalidation can call the parser.

## Validation

Build and run `sx_gtests_network_context` and the InterfaceMetadata and
PolicyInterfaces tests in `sx_gtests`.

For the real veth/TPROXY tests, build the probe with the same compiler as the
project and run in a disposable user/network namespace:

```
g++ -std=c++20 -pthread -Isrc src/service/network_context.cpp \
    tests/integration/network_context_probe.cpp -o /tmp/network-context-probe
unshare -Urn python3 tests/integration/interface_ingress.py /tmp/network-context-probe
```

The script checks TCP/UDP IPv4/IPv6, IPv4 accepted by IPv6, local and TPROXY
traffic, route lookup, automatic roles with/without default routes and custom-role
reset. It needs iproute2, nftables and enabled unprivileged user namespaces.

### Route cache and generations

Every policy selection resolves each destination interface, even when no policy
uses interface roles. A failed lookup clears the stored egress index; it blocks
selection only when interface metadata is required by the active policies.

NetworkCtx caches numeric destination lookups in a shared 16,384-entry LRU.
IPv4-mapped IPv6 addresses share an entry with their IPv4 equivalent. Positive
entries expire after 30 seconds and unknown routes after one second. Link,
address, route and rule updates, as well as resynchronization, invalidate the
cache and advance `route_generation`. A lookup invalidated while in flight is
not cached or returned as a current result. Kernel queries run outside the cache
lock.

`role_generation` advances only when the effective index-to-role mapping or its
validity changes. Reloading an equivalent role map leaves it unchanged and does
not flush the route cache. Both generations are exposed by network diagnostics.
These counters do not automatically revalidate or terminate existing sessions.

Network diagnostics and the text session-list footer show UTC timestamps
`route_changed_at` and `role_changed_at` in ISO 8601 form. An unobserved change
has a null timestamp. Generations describe the current NetworkCtx snapshot,
not the historical policy decision. The footer is printed once per list.
Session API entries contain only their interface metadata; shared generations
and timestamps are available from `/api/diag/network/interfaces`.
Equivalent role reloads preserve both the role generation and its timestamp.

NetworkCtx reports important transitions to the event trail: synchronization
loss/recovery, role validity, interface additions/removals/renames/flags,
address changes, effective role changes, role-rule configuration updates,
routing-state refresh/cache invalidation, and monitor shutdown. Rejected role
configuration is also recorded. Identical synchronization failures are logged
only once until recovery or a different error. Individual cache hits, misses
and per-session lookups are not events. Events describe published state;
logging callbacks run after releasing the role-publication lock.
