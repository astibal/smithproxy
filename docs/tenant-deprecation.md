# Upgrading to a single Smithproxy instance

Smithproxy now runs one default instance. The existing default systemd
units and the compatibility argument `--tenant-name default` still work.
Named instances and port offsets are no longer supported. The SIFT
tenant identifier is independent and remains available.

Before installing, back up the configuration directory and check
`/etc/smithproxy/smithproxy.tenants.cfg` and custom service invocations.
The installer does not check the registry. Move any named instances to
isolated deployments before upgrading. Verify their policies, listeners
and routing before retiring the old instances.

A CMake install leaves existing files in place. On normal startup without
an explicit path, the core and sx_network prefer the canonical configuration.
A broken archive or retirement marker blocks fallback to an older policy.

If only the historical default instance exists, the core normalizes its
filenames before running the usual format and schema upgrades. The original
bytes are copied to a sidecar before each rename.

| Historical file | Active name | Backup |
| --- | --- | --- |
| smithproxy.default.cftar | smithproxy.cftar | smithproxy.cftar.default.cftar.bak |
| smithproxy.default.cfg | smithproxy.cfg | smithproxy.cftar.default.cfg.bak |
| smithproxy.default.startup.cfg | smithproxy.startup.cfg | smithproxy.cftar.default.startup.cfg.bak |

The native archive already contains its startup document. A standalone
startup file is moved only with a legacy CFG. If both startup names exist,
resolve the conflict manually. A pre-existing backup also blocks a rename.
Inspect the names and backups before retrying an interrupted operation.
Renaming occurs before semantic validation, so retain the backups until
startup and traffic have been verified.

Use `smithproxy --config-check-only` and `sx_network check default` for
read-only checks. An explicit `--config-file` bypasses filename normalization.
