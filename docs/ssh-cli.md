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

SSH verifies username and password against the Core-owned administrative
SOCK_SEQPACKET socket. The built-in broker resolves the endpoint from
`admin.cfg` (including tenant defaults and the startup environment override).
Wrong credentials, malformed replies, unavailable service and timeouts deny
login. The Core managed-administrator/PAM policy and throttling remain authoritative;
the SSH listener also retains its per-IP failure budget. No credentials are embedded.

An accepted CLI-purpose login returns a random, single-use capability, bound
to the caller's Unix UID and administrator generation, valid for 30 seconds.
Core stores at most 256 pending capabilities. SSH connects to the public CLI
Unix listener and presents the capability, never the password. The broker
forwards the kernel UID; Core consumes the capability, checks the current
administrator generation and acknowledges before SSH forwards terminal data.
Changing/disabling an administrator invalidates pending capabilities and live
SSH CLI sessions at the next command or idle check. The second CLI PAM login
is skipped, but the existing `cli.enable_password` policy is unchanged.

The public Unix listener recognizes a reserved binary SSH bootstrap prefix
sent immediately after connect. Legacy Unix clients remain supported; clients
waiting for the prompt incur a maximum 200 ms bootstrap detection delay.
Incomplete SSH prefixes have a one-second deadline. Late or invalid bootstrap
cannot grant a session: SSH requires an explicit Core acknowledgement.
TCP plaintext clients cannot select authenticated SSH mode.

SSH authentication is polled without blocking the shared SSH event loop.
Authentication requests expire after three seconds. The auth endpoint's kernel
UID must match the expected Core UID. External brokers currently require the
same UID as Core (the built-in broker knows the configured Core run-as UID).
The existing printable-ASCII credential policy remains. libssh exposes
passwords as C strings; embedded NUL truncation remains a known limitation,
covered by an expected-failure regression test. Enrollment and user public-key
authentication are not part of this patch. SSH remains disabled by default,
with a loopback-only default address.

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
    --cli-socket /path/to/public-cli.sock \
    --ssh-cli-socket /path/to/public-cli.sock \
    --ssh-auth-socket /run/smithproxy/admin-auth.sock \
    --ssh-port 2200 --tenant-index 0
```

The default SSH address is `127.0.0.1`; `--ssh-address ::1` selects IPv6
loopback. IPv4 and IPv6 use the same address option and family-aware socket
creation. Explicit wildcard addresses expose the SSH listener to the network. The broker's plaintext address/port options remain independent.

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
