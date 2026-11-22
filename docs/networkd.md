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

Networkd currently manages nftables only. TPROXY policy routing, forwarding and
other host prerequisites must already be configured independently. Stopping the
legacy `sx_network` service may remove its routes and sysctls: prepare their
replacement before switching a transparent installation. Native Networkd does
not automatically translate the old shell startup configuration.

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
