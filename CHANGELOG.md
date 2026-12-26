# Changelog

User-facing changes in Smithproxy. Entries summarize features, fixes, and
upgrade considerations rather than listing every commit.

This changelog supersedes [Release_Notes.md](Release_Notes.md). The entries for
0.9.49.9 and 0.9.50.0 are retrospective summaries reconstructed from Git history;
they bridge the documentation gap after 0.9.32 and are not exhaustive.
Older release notes remain available in the historical document.

## [Unreleased]

> [!WARNING]
> **MANUAL NETWORKING AND SYSTEMD CUTOVER REQUIRED WHEN ENABLING NETWORKD**
>
> NetworkD-enabled installations use **`smithproxy.service`** and a private
> network worker. Retire the legacy `sx-core@default`, `sx-network@default`
> and `sx-network-check@default` timer/service setup before activating it.
> Older installed files are retained; installation does not disable them.
> **Core can run without interception if `network.cfg` is absent or disabled.**
> Migration requires review and explicit activation. Preserve the previous
> binary, CFtar and service setup, and follow [the cutover guide](docs/networkd-cutover.md).

### Added
- Optional Linux NetworkD worker, built with `-DSMITHPROXY_NETWORKD=ON`.
  Core's privileged broker starts and recovers it, including after `--run-as`.
  The option defaults to OFF and the main proxy does not link libnftables.
- Native nftables interception, exact timed blackhole tuples, managed policy
  routing/sysctls and reconciliation after interface changes.
- Separate `network.cfg` in the existing CFtar, offline migration/validation,
  shared CLI editing and asynchronous configuration notifications.
- `diag network` status, stats, events, rule/routing diffs and lifecycle controls.
  `rules list` gives copyable definitions; `rules counters` adds live packet
  and byte counts, which reset when rules are replaced.

### Upgrade notes
- Enabled builds install `smithproxy.service`, `smithproxy-networkd` and
  `smithproxy-network-config`. They stop installing the legacy script and
  templated networking/Core units. There is no separate NetworkD systemd unit.
- `smithproxy.startup.cfg` remains available for migration/rollback. The worker
  receives validated configuration from Core and does not execute shell hooks.
- A migrated `network.cfg` is initially disabled. Enabling it requires TPROXY
  or REDIRECT listeners and explicit CLI activation followed by `save config`.
  CONNECT/SOCKS-only deployments need no network worker.
- Existing AppArmor profiles are preserved by installation. Review the NetworkD
  additions and retain deployment-specific permissions before reloading a profile.


## [0.9.53.0] - 2026-12-24

> [!IMPORTANT]
> **Last version supporting tenants**
>
> Smithproxy 0.9.53.0 is the last release that supports named tenants.
> The next release will remove this support. If you run any named tenant,
> pin your deployment to `0.9.53.0` until you have migrated it. This applies
> even if you run only one instance under a custom tenant name.

### Upgrade notes
- Back up each tenant's configuration and CFtar archive before upgrading.
  Keep the corresponding service definitions with the backups.
- Schema 1059 adds `align_crypto_params` to TLS profiles. The upgrade sets
  missing values to `false` and preserves explicit settings.

### Added
- TLS profiles can now mirror the upstream TLS version, cipher suite and
  certificate key type when possible. Optional EC server identities can
  coexist with the RSA identity.
- Use `show event detail <id>` to inspect bounded diagnostic traces for
  individual events. Runtime debug topics let operators narrow the output.

### Fixed
- Certificate generation uses the active CFtar workspace and keeps temporary
  workspace paths out of saved settings.
- Webhook logging limits payload dumps and throttles repeated warnings.
- The systemd Core unit now lets Core stop its brokers before systemd cleans
  up any remaining processes.

## [0.9.52.0] - 2026-12-20

### Added
- Core administrator management, session revocation, login throttling and SSH
  public key authentication. The CLI can manage keys and show SSH admission
  diagnostics.
- Source exports can include a build identity snapshot so that `show version`
  reports the release and commit IDs even when building without Git metadata.

### Fixed
- CFtar upgrades preserve the exact input bytes for backups and concurrent
  change detection. Valid archives with different member order, timestamps or
  padding no longer fail to save during startup.
- The CLI socket now lives in the tenant runtime directory so the broker can
  start when Smithproxy runs as an unprivileged user.
- Adding SSH keys preserves active sessions. Rejected key offers count once
  per unsuccessful connection.

### Upgrade notes
- Install the matching `smithproxy-cli` client and update scripts using the
  retired Telnet CLI or legacy enable password. Verify administrator access
  before switching over.
- Legacy `authorized_keys` and `password_authentication` settings are read
  and saved as `ssh_authorized_keys` and `ssh_password_authentication`.
  **Review local CLI and GUI access.** A migrated false value disables only
  SSH password login. Local CLI and GUI password login remain available.
- Source builds require PCRE2 development files for signature matching.

## [0.9.51.0] - 2026-12-05

### Added
- HTTP/3 inspection and TLS replacement pages, with QUIC and HTTP/3 details in
  session diagnostics, captures, and webhooks.
- JA4 client grouping and Neighbor fingerprint history, including HTTP/3 and
  QUIC metadata.
- Administrator enrollment with single-use GUI tokens and boot-scoped API
  credentials; maintenance commands for embedded templates and auxiliary
  CFtar configurations.
- Asynchronous Certificate Transparency log-list maintenance and optional
  synchronous webhook processing.

### Changed
- Use ngtcp2 as the default QUIC backend, with its source pinned as a submodule.
- Refresh `show status` with Git-derived build identity, library details, and
  a compact traffic ingress overview. Versions use tag distance (`+N`) and
  `-mod` for local modifications; commit IDs are displayed separately.
- Flush and rotate captures asynchronously with bounded queues; add explicit
  PCAP rotation and independently configurable capture metadata options.

### Fixed
- Preserve HTTP/3 responses after request half-close and recover metadata from
  fragmented resumed handshakes; improve QUIC ownership and wakeup handling.
- Preserve tenant configuration, custom resources, ownership, and runtime
  directory access through CFtar upgrades and atomic saves.
- Keep observed DNS data separate from routing and policy decisions, select
  routed TLS certificates using the original destination, and retain closed
  session diagnostics.

### Upgrade notes
- Configuration migration and its required backup depend on the configuration
  schema, not the product version. A version-only change no longer rewrites the
  configuration; a failed migration backup prevents startup.
- Saved version provenance and API version fields now use Git identity instead
  of the legacy hardcoded version. Consumers should accept `+N` and `-mod`.
- Remove the obsolete version-triggered PCAP quota conversion; the configured
  quota remains expressed in megabytes.

## [0.9.50.0] - 2026-11-10

### Added
- Native CFtar configuration archives and the `smithproxy-cftar` administration
  tool, including archive inspection, validation, download, restore, and migration
  of configuration resources such as PKI material, templates, and scripts.
- Configuration transactions in CLI and API, revision history, explicit save,
  and configuration lifecycle diagnostics.

### Changed
- Publish configuration updates atomically, serialize writers, and monitor
  external archive changes and restart requirements.

### Upgrade notes
- Legacy configuration is migrated into a native archive with a durable
  pre-upgrade backup. Legacy inputs are retired after successful native startup;
  review custom configuration paths and use archive-aware administration tools.

## [0.9.49.9] - 2026-11-10

Retrospective highlights since 0.9.32.

### Added
- Transparent QUIC interception and HTTP/3 decoding, an explicit HTTP CONNECT
  listener, and SSH MITM with channel forwarding and upstream host-key policies.
- JA4, JA4S, and JA4H fingerprints, richer session diagnostics, and configurable
  Neighbor history.
- Privilege-separated socket and file operations and communication brokers for
  CLI, API, and GRE export.
- Interface-role policy matching, network-change tracking, session policy
  revalidation, and outbound TLS SNI rewriting.
- Native QUIC capture, GRE traffic/PCAPNG export, and expanded webhook support
  for content replacement, directional injection, and external classification.

### Changed
- Replace the legacy CLI with libcli2 and add semantic color themes.
- Expand TLS, STARTTLS, DNS, HTTP, UDP, authentication, and transport lifecycle
  validation and fixes, with broader integration, stress, and sanitizer tests.

### Upgrade notes
- KTLS is opt-in (`settings/ssl_use_ktls`, default `false`).
- Authentication moves toward explicit proxy settings and an external PAM
  broker; the authentication daemon moves to Smithproxy Keyway. The obsolete
  captive portal identity backend, smithdog supervisor, and smithd backend are
  removed. Review deployments relying on those components before upgrading.

[Unreleased]: https://github.com/astibal/smithproxy/compare/0.9.53.0...master
[0.9.53.0]: https://github.com/astibal/smithproxy/compare/0.9.52.0...0.9.53.0
[0.9.52.0]: https://github.com/astibal/smithproxy/compare/0.9.51.0...0.9.52.0
[0.9.51.0]: https://github.com/astibal/smithproxy/compare/0.9.50.0...0.9.51.0
[0.9.50.0]: https://github.com/astibal/smithproxy/compare/0.9.49.9...0.9.50.0
[0.9.49.9]: https://github.com/astibal/smithproxy/compare/0.9.32...0.9.49.9
