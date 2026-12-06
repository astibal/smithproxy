# Administrator Access Strategy

Status: normative architecture decision, 2026-12-05.

This document is the contract for administrator access work. It supersedes earlier
bootstrap designs based on administrator enrollment tokens, an open legacy
mode, or transport-specific first-login rules.

## Core invariants

- Administrator access is always authenticated. There is no open versus
  authenticated operating mode and no legacy authentication mode.
- Core owns administrator identity, password policy and persistent
  `admin.cfg`. Authentication frontends only present the Core decision.
- A native configuration always has an enabled administrator named `admin`.
- Fresh installation and upgrade create `admin.cfg` and `admin` when absent.
- The initial `admin` password is unset. Unset is an explicit credential state,
  not a valid empty-password verifier.
- Administrator enrollment tokens are not part of bootstrap, upgrade,
  first login or recovery.

## Missing and malformed administrator configuration

A missing `admin.cfg` is a supported offline recovery input, not a legacy mode.
At startup Core atomically creates a new `admin.cfg` containing only enabled
user `admin` with an unset password and emits a prominent recovery event.

Deleting `admin.cfg` therefore intentionally discards all configured
administrator identities and credentials. An operator able to modify the
native CFtar archive already controls the appliance configuration; this
recovery path does not grant a weaker actor new authority.

A present but malformed `admin.cfg` fails closed. It is never silently treated
as missing. The documented recovery is to stop the relevant instance, preserve
the archive for diagnosis, and deliberately remove `admin.cfg` or run the
recovery command.

## Password policy and first access

Password acceptability is decided by one standalone Core password-policy
component. The first rule is that a missing or empty password is not compliant.
Future strength, history or expiry rules belong in the same component.

Every login frontend follows the same result:

1. Core identifies the administrator and evaluates credential state.
2. An unset or otherwise non-compliant password returns
   `password_change_required` instead of opening a normal session.
3. The frontend collects a new password and confirmation over its protected
   interactive channel.
4. Core validates and atomically persists the new verifier.
5. Only then does Core create the administrator session.

No frontend implements its own password rules. A first login may originate
from any configured interface. Smithproxy does not add special loopback or
source-address restrictions; listener exposure and firewall policy remain the
appliance administrator's responsibility. Concurrent first-login attempts are
resolved by the atomic configuration write; no separate bootstrap state
machine is introduced.

Credential input validation is a separate boundary from password policy.
Before a username or password reaches authentication, policy evaluation or
persistence, shared validation must reject malformed encodings, prohibited
control data and unreasonable sizes consistently across every frontend.
Transport parsing and field whitelisting provide structural sanitation only;
they do not by themselves complete this validation requirement.

## Administrative transports

- Administrative frontends share the same Core authenticator and
  password-policy result.
- SSH administration uses the configured listener, conventionally port 2200.
- `sx_cli`/`smithproxy-cli` is a convenience client for the SSH administrative
  console. It may default to local address, port 2200 and user `admin`, while
  permitting explicit alternatives.
- The plaintext Telnet administrative listener is removed. No banner-only,
  first-login or compatibility state machine replaces it.
- Short-lived internal capabilities used to hand an already authenticated SSH
  session to Core are transport-security details. They are not administrator
  enrollment tokens and cannot create or recover an identity.

## Recovery command

`smithproxy --admin-recovery` is the supported convenience operation. It is
root-only and warns that all Smithproxy instances using the configuration
should be stopped before continuing.

Recovery preserves administrator names but invalidates every existing password
verifier. The `admin` account receives the password entered interactively, or
an unset password when the operator submits an empty value. Other accounts
receive unretained random-password verifiers and cannot log in until `admin`
assigns them new passwords. Restart naturally discards in-memory sessions and
transport tickets.

No recovery token, recovery-token verifier, secret or intermediate recovery
state is written to a configuration file, temporary file or sidecar file.

Deleting `admin.cfg` is the deliberately simpler destructive alternative: on
the next startup only `admin` is recreated with an unset password.

## Delivery rule

Implementation patches must converge toward this strategy and must not extend
the enrollment-token design. Because the migration spans multiple components,
intermediate patches must state which strategy invariants they implement and
must not claim the whole transition is complete.
