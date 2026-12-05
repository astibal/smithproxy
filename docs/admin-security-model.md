# Administrator security model

> **Status: obsolete historical design.** This document records the initial
> plan that preserved a legacy administrator mode. It is not normative and
> remains only as design history. Current work follows the
> [Administrator Access Strategy](administrator-access-strategy.md):
> administrator access is always authenticated, while initial administrator
> setup is deliberately kept simple and broadly reachable through the
> supported authentication frontends.

The material below records the earlier native-administrator and bootstrap
design. It must not be used as the contract for new implementation work.

## Sources of truth

- Smithproxy Core is the only writer of persistent configuration.
- `admin.cfg` is a protected root member of the native CFtar archive.
- Administrator mutations use the typed Admin API and the shared atomic CFtar
  writer. The generic archive-resource API cannot read, replace, or remove
  root control files.
- A missing `admin.cfg` is an inert legacy state. It performs no migration or
  write and retains the existing PAM login path.
- A malformed present `admin.cfg` fails closed. It is not silently replaced.

## Credential capabilities

Credential classes are independent, not progressively stronger aliases:

| Credential | Standard API | Admin API | Archive API |
| --- | ---: | ---: | ---: |
| configured API key | yes | no | no |
| GUI management key | yes | yes | no |
| archive key | no | no | yes |
| managed administrator session | yes | yes | no |
| permitted PAM administrator session | yes | yes | no |

An archive credential therefore cannot manage administrators or use ordinary
diagnostic/configuration endpoints. A management credential cannot download or
restore an archive unless it is separately granted archive capability.

## Runtime GUI credentials

Core owns the management and gateway credential files after bootstrap. It:

- accepts only a fresh launcher seed owned by the Core user and trusted Core
  group, with safe mode, size, content, regular-file type, and modification
  time;
- uses no-follow opens and atomic replacement;
- rotates current material on schedule and accepts previous material only for
  a bounded overlap;
- replaces stale or unsafe bootstrap material;
- ignores and restores external replacement after assuming ownership;
- removes both generations when that credential class is disabled;
- starts the proxy data plane even when credential publication fails.

Management credentials are enabled by default. Gateway credentials are
disabled by default and use the same implementation with an independent path
and policy. Default runtime paths are isolated below `tenant-N` for non-primary
tenants; explicitly configured paths remain authoritative.

## Administrator lifecycle and recovery

The final enabled administrator cannot be disabled or removed. Password
changes and disable/remove operations revoke affected live sessions.

When a name exists in `admin.cfg`, the managed record is authoritative and PAM
is not consulted for that name. PAM remains a compatibility fallback only when
no managed administrator with that name exists or no native administrator
store is configured.

## Online attack controls

Password verification is throttled by both source address and the pair of
source address plus administrator name. The source budget bounds attempts with
rotating names. The scoped principal budget prevents brute force against one
name without allowing a remote source to lock that name out for every other
source. Runtime throttle state is bounded and contains no credentials.

Session cookies are paired with CSRF tokens for unsafe methods. Managed
sessions record the administrator generation and become invalid after a
credential or enabled-state change. Logout invalidates only the presented
session.

## Local SSH authentication transport

A forked SSH service receives neither `admin.cfg`, a management key, nor the
general HTTP Admin API. Core publishes a narrow Unix `SOCK_SEQPACKET`
authentication socket. It exposes only the versioned JSON `authenticate`
operation, obtains peer identity through `SO_PEERCRED`, shares the same
managed-admin/PAM ordering and throttling as HTTP login, bounds message size
and receive/send time, never returns or logs passwords, and fails closed.

The fixed path is `/run/smithproxy/admin-auth.sock`, with mode `0660` inside
the Core-owned runtime directory. Non-primary tenants use
`/run/smithproxy/tenant-N/admin-auth.sock`. The path is deliberately not
configurable: Core and its local SSH consumer must resolve the same transport
without another mutable startup input.

Request:

```json
{"version":1,"operation":"authenticate","username":"alice","password":"..."}
```

Accepted response:

```json
{"version":1,"status":"accepted","identity":"alice","authentication_method":"password"}
```

Other stable status values are `rejected`, `throttled`, `unavailable`, and
`invalid_request`. A throttled response also carries `retry_after_seconds`.

### SSH CLI handoff

An optional `purpose: "cli"` on the authenticate request asks Core to issue
an opaque CLI capability after successful authentication. Existing consumers
that omit purpose receive the original response. `cli_ticket` is a 256-bit
random value, valid for 30 seconds, bound to the kernel caller UID and the
administrator generation observed before credential verification. The Core
store is capped at 256 pending entries and consumes a capability only once.
It cannot create an administrator.

SSH presents this capability over the public CLI Unix socket. The public
broker obtains the UID from `SO_PEERCRED`, while Core alone redeems the
capability and checks the current generation. SSH waits for a Core
acknowledgement before forwarding CLI traffic. Identity metadata alone never
bypasses login, and passwords never enter the CLI byte stream. The terminal
uses SSH mode without a second PAM prompt; enable-password behavior remains
unchanged. Generation validation also runs before CLI commands and during
idle checks. The SSH transport still has the documented libssh embedded-NUL
C-string limitation; this patch does not claim to resolve it.

### Local CLI handoff

`smithproxy-cli` uses the same Core-owned authentication socket but declares an
explicit `local` transport and supplies a fresh 256-bit per-process proof. The
issued capability is bound to the local component, the kernel UID and PID seen
by AuthSocket, and a digest of the proof. The public CLI broker obtains fresh
`SO_PEERCRED` values on its separate connection; Core requires every binding to
match before acknowledging or creating a full administrator session. A copied,
replayed, cross-process, or cross-transport handoff therefore fails closed.

The authentication and public CLI sockets are mode `0660`. Their owner and
group are the configured Core run-as identity and its primary group. Filesystem
admission permits a trusted operator-group member to attempt authentication but
does not grant a CLI session. Deployments without a dedicated run-as group
should use a narrow `sudo` policy. Passwords come only from `/dev/tty`; the
proof, ticket, and password are cleansed after use. Pending
ticket storage contains digests rather than wire credentials. Administrator
credential changes, disable/remove, and explicit logout revoke pending tickets
and matching active local CLI sessions. See [local-cli.md](local-cli.md).
