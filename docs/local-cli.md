# Local administrator console

`smithproxy-cli` opens the native Smithproxy CLI from a controlling terminal.
It authenticates against the same managed-administrator/PAM policy and throttle
state as the HTTP and SSH administrator login. Membership in a local Unix group
only admits the process to the sockets; it does not grant administrator access.

```sh
smithproxy-cli --user alice
smithproxy-cli --tenant 2 --user alice
smithproxy-cli \
  --auth-socket /srv/example/state/admin-auth.sock \
  --cli-socket /srv/example/state/smithproxy-cli.sock
```

Without `--user`, the client asks for the administrator name. Passwords are
read from `/dev/tty`; there is deliberately no password option, environment
variable, URL, pipe, or stdin input. The client
restores terminal settings after success, rejection, disconnect, or a handled
termination signal.

## Runtime access policy

The client needs read/write access to both of these mode-`0660` Unix sockets:

| tenant | authentication | CLI ingress |
| --- | --- | --- |
| 0 | `/run/smithproxy/admin-auth.sock` | `/run/smithproxy-cli.sock` |
| N | `/run/smithproxy/tenant-N/admin-auth.sock` | `/run/smithproxy-cli-tenant-N.sock` |

Both paths can be selected explicitly for isolated or virtualized instances:

```sh
smithproxy \
  --admin-auth-socket /srv/example/state/admin-auth.sock \
  --cli-socket /srv/example/state/smithproxy-cli.sock

smithproxy-cli \
  --auth-socket /srv/example/state/admin-auth.sock \
  --cli-socket /srv/example/state/smithproxy-cli.sock
```

An explicit path overrides only that endpoint. Any endpoint without an override
continues to use its tenant-aware default.

With `smithproxy --run-as USER`, both sockets are owned by that account and its
primary group. Add approved operator accounts to that deployment-controlled
group, then start a new login session so supplementary groups are refreshed.
Keep the group narrow: it permits local authentication attempts and consumes a
small bounded amount of Core work, although every session still requires valid
Smithproxy administrator credentials and remains subject to throttling.

With an external `smithproxy-cli-broker`, run the broker as the same service
identity as Core and publish `--cli-socket` with that identity's primary group.
The operator must be admitted to both socket paths; differing socket owners are
rejected by the client as a deployment error.

If Smithproxy runs as root without `--run-as`, the default group is normally
`root`; invoke `smithproxy-cli` through an explicitly reviewed `sudo` policy
instead of broadening that group. A custom service identity should use a
dedicated primary group shared only with approved operators. Do not make either
socket or `/run/smithproxy` world-accessible. Core rejects unsafe runtime
ownership/modes and the client verifies that both peers have the expected
owner before sending credentials or a handoff capability.

## Handoff security

For every invocation the client creates a fresh 256-bit proof. Core issues a
30-second, single-use capability bound to the `local` component, the kernel
UID and PID observed on the authentication socket, and a digest of that proof.
The public broker independently reads fresh `SO_PEERCRED` data and forwards it
with the proof and capability. Core opens the full administrator session only
when every binding matches and acknowledges the handoff before terminal bytes
are relayed.

Only digests of the proof and capability are retained while pending. Passwords,
proofs, and wire capabilities are cleansed after use and are never written to
logs. Password changes, disabling/removing an administrator,
and explicit administrator logout revoke pending capabilities and terminate
matching live local CLI sessions.
