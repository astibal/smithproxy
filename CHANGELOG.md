# Changelog

User-facing changes in Smithproxy. Entries summarize features, fixes, and
upgrade considerations rather than listing every commit.

This changelog supersedes [Release_Notes.md](Release_Notes.md). The entries for
0.9.49.9 and 0.9.50.0 are retrospective summaries reconstructed from Git history;
they bridge the documentation gap after 0.9.32 and are not exhaustive.
Older release notes remain available in the historical document.

## [Unreleased]

<a name="release-0-9-70-0"></a>

## [0.9.70.0] - 2026-12-27

> [!IMPORTANT]
> **Named tenants are no longer supported.**
>
> This affects every build. If you use even one named tenant, stay on
> `0.9.53.0` until you have migrated to separate instances.
>
> **NetworkD fundamentally changes networking and systemd services.**
>
> If you opt into NetworkD, a private worker replaces `sx_network`.
> You must switch services manually. Core can run without intercepting traffic
> until you enable networking. See [Changed](#networkd-0-9-70-0) and follow
> [Migrate to NetworkD](#migrate-to-networkd).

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

<a name="networkd-0-9-70-0"></a>

### Changed
- NetworkD builds install `smithproxy.service` in place of the templated Core
  and networking units and their check timer. Core starts `smithproxy-networkd`
  through the privileged broker and supervises it over a private socket.
  The worker applies nftables rules, policy routing and sysctls from
  `network.cfg` and Core's listener settings. It does not execute shell hooks.
- Remove named-tenant selection and tenant-specific configuration loading.
  The former default instance now uses `smithproxy.cfg`, `smithproxy.cftar`
  and `smithproxy.startup.cfg`. Smithproxy keeps recovery copies when it
  renames legacy default files and refuses to overwrite existing files.
  Legacy CFG-to-CFtar schema upgrades remain supported.
- Advance the Core configuration schema from 1059 to **1060** so GUI clients
  can identify the single-instance and separate networking configuration model.
  This marker does not create `network.cfg`, enable networking or change
  existing network settings. The CFtar archive format and the independent
  administrator and GUI configuration schemas are unchanged.

### Fixed
- Build and spawn the NetworkD worker on musl-based Linux distributions,
  closing unrelated inherited descriptors with portable POSIX spawn actions.
- Preserve atomic configuration filename promotion on musl.

### Upgrade notes
- Core requires a successful backup before upgrading the configuration schema.
- Builds without NetworkD retain the legacy networking setup. CONNECT/SOCKS-only
  deployments do not need a network worker.

### Migrate to NetworkD

Follow these steps for an existing `sx_network` installation with TPROXY or
REDIRECT enabled. Stop if a step fails. Installing the build or enabling
networking in the CLI does not disable the old systemd units.

1. **Plan a maintenance window.** [Build with NetworkD enabled](docs/networkd-cutover.md#1-prepare-and-preserve-the-current-deployment)
   in `build-networkd`. Back up the active CFtar, binaries, libraries, units
   and overrides. Record which units are enabled. Keep independent admin access.

2. **Isolate traffic and turn off the old services.** Run these commands
   for the units installed on your host. Stop any custom `sx_network` jobs too.

   ```sh
   sudo systemctl stop sx-network-check@default.timer sx-network-check@default.service
   sudo systemctl stop sx-core@default.service sx-network@default.service
   sudo systemctl disable sx-network-check@default.timer sx-core@default.service sx-network@default.service
   ```

3. **Install the new build.**

   ```sh
   sudo cmake --install build-networkd
   sudo systemctl daemon-reload
   sudo systemctl cat smithproxy.service
   ```

   Carry over any required Core options such as `-c` or `--run-as` to
   `smithproxy.service`. If you use AppArmor, [update and reload the profile](docs/networkd-cutover.md#3-install-and-review-confinement).

4. **Migrate the active archive while Core is stopped.** Use your actual
   CFtar path below. If it already contains `network.cfg`, set `archive`,
   skip to `--validate` and check whether networking is already enabled.

   ```sh
   archive=/etc/smithproxy/smithproxy.cftar
   sudo smithproxy-network-config --migration-preview "$archive"
   ```

   Review the interfaces, ports and bypasses. If they match your deployment,
   write the settings and validate the result.

   ```sh
   sudo smithproxy-network-config --migrate-config "$archive"
   sudo smithproxy-network-config --validate "$archive"
   ```

   Migration keeps `smithproxy.startup.cfg` and creates `network.cfg` with
   networking disabled.

5. **Start Core and log in** as a Smithproxy administrator.

   ```sh
   sudo systemctl start smithproxy.service
   sudo smithproxy-cli
   ```

6. **Enable networking in the Smithproxy CLI.** Review the settings first.

   ```text
   show config network
   configure network
   set enabled true
   save config
   end
   ```

   Saving queues the change. With TPROXY or REDIRECT enabled, Core starts
   NetworkD automatically and the worker applies the rules. **No Core restart
   or separate NetworkD service is required.**

7. **Verify interception before restoring traffic.** In the same CLI, wait
   for `RUNNING` and `Configuration: settled`. Check the rules and routing.

   ```text
   diag network status
   diag network check
   diag network rules list
   diag network routing list
   ```

   Look for `Interception table: OK`. Routing and sysctls may report
   `unmanaged` if NetworkD does not manage them. Send a test connection
   through each required path and confirm it reaches Smithproxy.
   If a check fails, inspect `diag network events` and keep traffic
   isolated while you fix the issue or [roll back](docs/networkd-cutover.md#6-roll-back-as-one-consistent-deployment).

8. **Enable the new service at boot.** Back in the shell, run
   `sudo systemctl enable smithproxy.service`, then restore normal traffic.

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

[Unreleased]: https://github.com/astibal/smithproxy/compare/0.9.70.0...master
[0.9.70.0]: https://github.com/astibal/smithproxy/compare/0.9.53.0...0.9.70.0
[0.9.53.0]: https://github.com/astibal/smithproxy/compare/0.9.52.0...0.9.53.0
[0.9.52.0]: https://github.com/astibal/smithproxy/compare/0.9.51.0...0.9.52.0
[0.9.51.0]: https://github.com/astibal/smithproxy/compare/0.9.50.0...0.9.51.0
[0.9.50.0]: https://github.com/astibal/smithproxy/compare/0.9.49.9...0.9.50.0
[0.9.49.9]: https://github.com/astibal/smithproxy/compare/0.9.32...0.9.49.9
