# Switching from sx_network to NetworkD

> [!WARNING]
> **BREAKING NETWORKING AND SYSTEMD SERVICE CHANGE — MANUAL CUTOVER REQUIRED**
>
> A NetworkD-enabled installation uses **`smithproxy.service`**. Core's
> privileged broker launches and recovers the private network worker.
> The legacy `sx_network`, `sx-core@default.service`, `sx-network@default.service`
> and `sx-network-check@default.timer` workflow must be retired during cutover.
> **An upgrade can leave those old files and enabled units on disk.**
>
> **Stop and disable the old workflow before activating NetworkD. Keep traffic
> isolated or guarded throughout the change.** A running Core with a missing
> or disabled `network.cfg` does not install NetworkD interception. Migration
> deliberately leaves networking disabled. Verify the applied rules and real
> traffic before removing the guard.

## What changes

| Area | NetworkD-enabled installation |
|---|---|
| systemd entry point | `smithproxy.service`, without an instance suffix |
| network process | `smithproxy-networkd`, launched privately by the priv broker |
| separate NetworkD unit | None; do not create or enable `smithproxy-networkd.service` |
| network configuration | `network.cfg` inside the same CFtar as `smithproxy.cfg` |
| startup shell configuration | Migration input retained for rollback; the worker does not execute shell hooks |
| firewall management | Native libnftables, with owned interception and timed blackhole tables |
| policy routing/sysctls | Managed according to `network.cfg`; foreign state is preserved |
| edits | `configure network`, or `configure engine` then `edit network`, followed by `save config` |
| health and troubleshooting | `diag network status`, `check`, `events`, rule/routing diffs and lifecycle commands |

`-DSMITHPROXY_NETWORKD=ON` selects this installation layout. Its CMake default
is OFF. Disabled builds retain the legacy script and unit installation path.
Enabled builds stop installing those legacy files. Installation does not
remove older copies, disable their units, migrate archives or start services.
The new unit declares conflicts with the default legacy Core/network units
and check timer; explicit retirement is still required to prevent boot-time
or manually scheduled legacy activation.

## 1. Prepare and preserve the current deployment

- Save a recoverable CFtar copy, the previous binaries and libraries, unit
  files, drop-ins and the current enabled/disabled service state. Keep them
  outside files which the new installation or migration may replace.
- Keep a management path outside the traffic being intercepted. For a routed
  deployment, arrange a maintenance window, traffic isolation or an independent
  forwarding guard so stopping interception cannot expose a direct path.
- Review site routing profiles, tunnel marks, custom shell hooks and firewall
  rules. NetworkD does not replace destination rewriting or whole-host firewall
  policy. Preserve the deployment's routing profiles and tunnel guards.
- Build the matching Core, priv-broker implementation and worker from one
  revision. Install the distribution's libnftables development files first.
  Populate the Git submodules and retain the deployment's OpenSSL/QUIC build
  choice, including the [older-OpenSSL compatibility option](../README.md#quic-build-defaults)
  where needed.

```sh
cmake -S . -B build-networkd -DCMAKE_BUILD_TYPE=Release -DSMITHPROXY_NETWORKD=ON
cmake --build build-networkd --parallel 8
```

The following examples use `/etc/smithproxy/smithproxy.cftar`. Substitute the
archive path actually loaded by Core in every offline command. If you use a
custom archive, retain the corresponding Core `-c` override in the new unit.

## 2. Retire the legacy workflow during the protected window

Run these commands for the legacy default units that exist on your host.
Stopping the timer alone does not stop an already running check service.
Also retire any cron job, watchdog or custom unit that invokes `sx_network`.

```sh
sudo systemctl stop sx-network-check@default.timer sx-network-check@default.service
sudo systemctl stop sx-core@default.service sx-network@default.service
sudo systemctl disable sx-network-check@default.timer sx-core@default.service sx-network@default.service
```

Ensure the old Core and script/check processes have stopped before replacing
binaries or editing the archive offline. Preserve foreign firewall and routing
state. Do not admit traffic during the gap between the two networking managers.

## 3. Install and review confinement

```sh
sudo cmake --install build-networkd
sudo systemctl daemon-reload
sudo systemctl cat smithproxy.service
```

Review the effective unit and all overrides. Drop-ins for `sx-core@default`
belong to a different unit name and are not copied to `smithproxy.service`.
Carry custom archive arguments, the tested `--run-as` setting and other
required site options into a deliberate `smithproxy.service` override.
Remove dependencies that would restart the retired legacy network workflow.

A full installation provides Core and the matching helpers. Installing only
the `networkd` component provides the worker, offline tool and new unit; it
does not update an old Core binary. Keep the executable set consistent.

Existing AppArmor profiles are preserved by installation. If AppArmor is in
use, merge the NetworkD additions from `etc/apparmor/usr.bin.smithproxy` into
the installed profile, retain site-specific permissions and reload the profile.
Include the worker execute rule and the documented process/sysctl/routing-state
access. Verify confinement after startup. Replacing only the binaries can leave
an older profile that prevents the worker from starting or applying networking.

## 4. Preview, migrate and validate offline

```sh
sudo smithproxy-network-config --migration-preview /etc/smithproxy/smithproxy.cftar
sudo smithproxy-network-config --migrate-config /etc/smithproxy/smithproxy.cftar
sudo smithproxy-network-config --validate /etc/smithproxy/smithproxy.cftar
```

Review interfaces, catch-all choices, protocol ports, exclusions and routes.
Translate unsupported shell expressions and hooks explicitly. Unsupported
input fails before publication. Legacy scoped settings also require review
before deploying one configuration.

Migration adds `network.cfg` to the same CFtar, preserves the startup document
and saves a recovery copy as `.previous.bak.cftar`. Keep the separate backup
from step 1 as well. A valid existing `network.cfg` is preserved unchanged,
including its existing activation setting. Validation never changes the kernel.

**A newly migrated document has `network.enabled = false`.** Migration success
alone does not activate interception or make the new service a replacement for
running `sx_network`.

## 5. Start Core, activate and verify

```sh
sudo systemctl start smithproxy.service
```

In the privileged Smithproxy CLI, review the migrated document before enabling it.

```text
show config network
configure network
set enabled true
save config
end
diag network status
diag network check
diag network events
diag network rules list
diag network rules counters
diag network routing list
```

A save confirms archive persistence and queues application. Wait for the
configuration to settle and inspect the worker's application result. Confirm
selected interfaces, expected routes and marks, rule placement and real traffic
on every required path, including IPv6 where used. Check AppArmor/kernel logs.
Only then admit traffic and enable the new service for future boots.

```sh
sudo systemctl enable smithproxy.service
```

NetworkD starts only when explicitly enabled and TPROXY or REDIRECT listeners
are active. CONNECT/SOCKS alone need no worker. Core continues running during
worker recovery, but interception/connectivity can be interrupted. A deployment
requiring fail-closed routing needs a guard that survives worker loss.

The ordinary rule list is copyable and omits current counter values. The
separate counter command reports packets and bytes, reset when rules are
replaced. See [operator diagnostics](networkd.md#operator-diagnostics).

## 6. Roll back as one consistent deployment

Keep the traffic guard or isolation active. Stop and disable the new service.

```sh
sudo systemctl disable --now smithproxy.service
```

Verify the worker exited and released owned interception/routing state. Timed
blackhole entries can remain until their TTL expires, and host sysctl values
can remain changed. Account for these when restoring the previous setup.

Restore the saved binary/library set, CFtar, old units and drop-ins together.
Reload systemd, restore the previous enabled state and start the legacy Core,
network unit and timer as previously configured. Verify interception and all
traffic paths before removing the guard. Starting the old script alongside an
active NetworkD worker is not a rollback procedure.
