# SSH CLI transport

Build with `-DUSE_LIBSSH=Y` (the default). SSH CLI uses the server API of
libssh, independently of the existing plaintext listener. SSH is disabled
until explicitly configured. Listener changes take effect after restart.

The host key has one fixed location in the native CFtar archive:
`pki/admin/ssh/hostkeys/ed25519`, separate from the MITM identity under
`pki/mitm/ssh/hostkeys/`. Provision an unencrypted Ed25519 private key in that
resource and keep it across restarts. Missing, malformed, encrypted or RSA keys
are rejected. The archive key is imported through an anonymous memory file;
no private-key copy is extracted to disk.

There is no host-key path setting or filesystem fallback. Generate an Ed25519
key once during provisioning and import it at the fixed archive path:

```sh
umask 077
ssh-keygen -t ed25519 -N '' -f /secure/provisioning/admin-ed25519
smithproxy-cftar resource import /etc/smithproxy/smithproxy.cftar \
    pki/admin/ssh/hostkeys/ed25519 /secure/provisioning/admin-ed25519
```

Startup requires the provisioned key; it never silently replaces a missing or
invalid identity. Preserve the archive identity across restarts.

Add this group inside the existing `settings.cli` configuration:

```text
ssh = {
    enabled = TRUE;
    address = "127.0.0.1"; // Or "::1" for IPv6 loopback.
    port = 2200;
    bind_interface = ""; // Optional device name, e.g. "lo".
};
```

The effective port is `port + tenant_index`: 2200 for the default instance,
2201 for tenant index 1, and so on. Tenant selection uses the existing
Smithproxy tenant configuration. `address` accepts a numeric IPv4 or IPv6
address; use `127.0.0.1` for a local-only trial.

SSH currently supplies encrypted transport with access parity to the existing
open CLI: printable credentials are accepted without verifying identity.
This change deliberately adds encryption without introducing a different access
policy for SSH.
Authentication and further access hardening are deferred to a subsequent change.
The default listener is therefore loopback-only (`127.0.0.1`).
There is no login-policy switch and no embedded username or password. Full
identity verification will be integrated separately. The known libssh C-string
limitation for embedded NUL in credentials remains open.
Existing core CLI policies (`admin.group` and `cli.enable_password`) still apply.

Restart Smithproxy with the updated configuration, then connect interactively:

```sh
ssh -tt -p 2200 -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no "$USER@127.0.0.1"
```

Verify the displayed host fingerprint against the public key corresponding to the provisioned private key.
Try `help`, `diag sys cli stats`, command history, and `quit`. Two clients can
connect independently. The existing plaintext CLI remains available as before.
Each connection supports one session channel and interactive shell/PTY;
remote commands (`ssh host command`), SFTP, forwarding and additional channels
are rejected.

When using an external CLI broker (`--comm-cli`), configure SSH on that broker:

```sh
smithproxy-cli-broker --comm-cli /path/to/core.sock \
    --config /etc/smithproxy/smithproxy.cftar \
    --ssh-port 2200 --tenant-index 0
```

The default SSH address is `127.0.0.1`; `--ssh-address ::1` selects IPv6
loopback. IPv4 and IPv6 use the same address option and family-aware socket
creation. Explicit wildcard addresses expose the unauthenticated CLI to the network. The broker's plaintext address/port options remain independent.

Both `settings.cli.bind_interface` and `settings.cli.ssh.bind_interface` accept
an optional Linux device name. They use `SO_BINDTODEVICE` before binding the
address and port. An invalid name or insufficient permission fails startup;
there is no unbound fallback. The standalone broker exposes these independently
as `--bind-interface` and `--ssh-bind-interface`. The plaintext internal broker
also accepts `settings.cli.address` (IPv4); its default remains `127.0.0.1`.

Binding a device does not enter a different network namespace: the process must
already run in the namespace containing that device. IPv6 `::1` accepts only
IPv6 loopback; it does not also accept connections to `127.0.0.1`.

Transport regression tests (Python Paramiko and an OpenSSH client required):

```sh
python3 tests/cli/ssh_broker_transport.py /path/to/smithproxy-cli-broker
```

The default-port test uses loopback ports 2200 and 2201 and is skipped if either is occupied. The suite
covers tenant coexistence, host keys, multiple clients, input filtering, bans,
shutdown, rekey and unsupported channel requests. One credential-NUL test is
explicitly marked as an expected failure pending authentication work.
