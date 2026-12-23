"""Run in an isolated network namespace with loopback up and TCP 443 free."""
from contextlib import contextmanager
from pathlib import Path
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

import starttls_socks_integration as fixture

SOURCE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SOURCE / "tests/sslca"))
from server_pairs import provision, sxyca


def identities(root):
    certs, ca = provision(root)

    for name in ("cl-cert.pem", "cl-key.pem", "portal-cert.pem", "portal-key.pem"):
        shutil.copyfile(SOURCE / "etc/certs/default" / name, certs / name)

    return certs, ca


@contextmanager
def proxy(binary, root, certs, block_tls13, dupe=True, ticket_mode=None, listener=None):
    port = fixture.free_port()
    cfg = root / "smithproxy.cfg"
    fixture.make_config(SOURCE / "etc/smithproxy.cfg", cfg, SOURCE, root, port)
    text = cfg.read_text().replace(str(SOURCE / "etc/certs/default"), str(certs))
    text = text.replace('ca_bundle_path = "/etc/ssl/certs/";',
                        f'ca_bundle_file = "{certs}/ca-cert.pem";')
    enabled = "TRUE" if dupe else "FALSE"
    text = text.replace("align_crypto_params = FALSE;", f"align_crypto_params = {enabled};", 1)
    text = text.replace("inspect = TRUE;", "inspect = TRUE; ct_enable = FALSE; "
                        "sni_based_cert = TRUE; ip_based_cert = TRUE;", 1)
    text = text.replace("settings = {", 'settings = { certs_ctlog = ""; certs_ctlog_url = "";', 1)

    if ticket_mode in ("tickets", "no_tickets", "independent"):
        # The local origin has no OCSP responder. Use the same isolated
        # certificate policy as the P8 TLS profile matrix for positive cases.
        text = text.replace("ocsp_stapling = TRUE;", "ocsp_stapling = FALSE;", 1)

    if ticket_mode == "no_tickets":
        text = text.replace("right_disable_reuse = FALSE;", "right_disable_reuse = TRUE;", 1)

    if block_tls13:
        text = text.replace("left_use_pfs = TRUE;", "left_use_pfs = FALSE;", 1)

    if listener:
        text = listener(text, port)

    cfg.write_text(re.sub(r"(?m)^\s*sni_filter_bypass\s*=.*$", "sni_filter_bypass = [];", text))
    env = dict(os.environ, SMITHPROXY_PID_FILE=str(root / "proxy.pid"))
    command = [binary, "--config-file", cfg, "--debug", "--admin-auth-socket", root / "auth.sock",
               "--cli-socket", root / "cli.sock"]

    with (root / "log").open("w") as log:
        proc = subprocess.Popen(command, cwd=SOURCE, env=env, stdout=log, stderr=subprocess.STDOUT)

        try:
            fixture.wait_for_listener(proc, port)
            yield port
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=45)


def origin(listener, context, results, reject, clean_shutdown):
    with listener.accept()[0] as raw:
        raw.settimeout(8)

        with context.wrap_socket(raw, server_side=True) as tls:
            results.append((tls.version(), tls.cipher()[0], tls.session_reused))
            try:
                request = tls.recv(4096)
            except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
                if reject:
                    return
                raise

            if not request:
                return

            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")

            if clean_shutdown:
                tls.unwrap().close()


def relay(listener, connect):
    """Bridge the local OpenSSL process to an already negotiated tunnel."""
    with listener.accept()[0] as client, connect() as remote:
        while True:
            ready = select.select([client, remote], [], [], 8)[0]

            if not ready:
                return

            for source in ready:
                data = source.recv(65536)

                if not data:
                    return

                target = remote if source is client else client
                target.sendall(data)


def origin_context(certs, suffix, version, curve):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = context.minimum_version = version
    context.load_cert_chain(certs / f"srv-cert{suffix}.pem", certs / f"srv-key{suffix}.pem")
    context.set_ecdh_curve(curve)
    return context


def probe(port, certs, suffix, version, custom, reject=False, *, groups=None, ticket_case=None):
    origin_curve, offered, expected_group = groups or ("prime256v1", "X25519:P-256:P-384", "P-256")

    if ticket_case:
        context, alpn, expect_reuse = ticket_case
    else:
        context = origin_context(certs, suffix, version, origin_curve)

    results = []

    with socket.socket() as server, socket.socket() as local:
        for sock, target in [(server, 443), (local, 0)]:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", target))
            sock.settimeout(8)
            sock.listen()

        command = ["openssl", "s_client", "-connect", f"127.0.0.1:{local.getsockname()[1]}",
                   "-CAfile", certs / "ca-cert.pem", "-verify_return_error", "-verify_hostname",
                   "localhost", "-servername", "localhost", "-groups", offered, "-ign_eof"]

        if ticket_case:
            command += ["-alpn", alpn, "-tls1_2" if version == ssl.TLSVersion.TLSv1_2 else "-tls1_3"]

        if reject and version == ssl.TLSVersion.TLSv1_2:
            # The RSA origin remains reachable, but the client did not
            # offer the ECDSA counterpart needed by the SNI identity.
            command += ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384"]

        with ThreadPoolExecutor(max_workers=2) as workers:
            serving = workers.submit(origin, server, context, results, reject, ticket_case is not None)
            forwarding = workers.submit(relay, local, lambda: fixture.socks_connect(
                port, 443, fixture.ADDRESSES["ipv4-ip"]))
            reply = subprocess.run(command, input=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                                   timeout=12, capture_output=True)
            serving.result(timeout=10)
            forwarding.result(timeout=10)

    output = (reply.stdout + reply.stderr).decode(errors="replace")
    assert len(results) == 1, (suffix, version, len(results))
    protocol, cipher, reused = results[0]

    if ticket_case:
        assert reused == expect_reuse, (protocol, offered, alpn, reused, expect_reuse)

    if reject:
        assert reply.returncode != 0 and "200 OK" not in output
        print("PASS incompatible offer rejected", protocol, flush=True)
        return

    assert "200 OK" in output and "Verify return code: 0" in output, (suffix, version, reply.returncode)
    expected_cipher = cipher
    rsa_only = (certs / "rsa-only").exists()

    if (custom or rsa_only) and protocol == "TLSv1.2":
        auth = "ECDSA" if custom and isinstance(custom.public_key(), ec.EllipticCurvePublicKey) else "RSA"
        expected_cipher = re.sub(r"^ECDHE-(RSA|ECDSA)-", f"ECDHE-{auth}-", cipher)

    assert f"{protocol}, Cipher is {expected_cipher}" in output, (protocol, expected_cipher)
    leaf = x509.load_pem_x509_certificate(reply.stdout[reply.stdout.index(b"-----BEGIN CERTIFICATE"):])
    pair = "" if rsa_only else suffix
    expected = custom or sxyca.load_certificate(str(certs / f"srv-cert{pair}.pem"))
    if custom:
        assert custom == leaf
    else:
        assert expected.public_key().public_numbers() == leaf.public_key().public_numbers()

    details = [x for x in output.splitlines() if "Temp Key:" in x or "group:" in x or "signature type:" in x]
    names = ("prime256v1", "P-256", "secp256r1") if expected_group == "P-256" else (expected_group,)
    assert any(name in line for name in names for line in details), details
    signature = "rsa_pss"

    if isinstance(leaf.public_key(), ec.EllipticCurvePublicKey):
        signature = "ecdsa"
    elif isinstance(leaf.public_key(), ed25519.Ed25519PublicKey):
        signature = "ed25519"
    assert any(signature in line.lower().replace("-", "_") for line in details), details
    print("PASS", suffix or "rsa", protocol, cipher, expected_cipher, *details, flush=True)
    return leaf.serial_number


def check_tickets(port, certs, version, enabled):
    # Reuse the origin context across connections. Every downstream client is
    # fresh, so the origin's own session_reused flag measures only the right leg.
    context = origin_context(certs, "", version, "prime256v1")
    original = "X25519:P-256:P-384"

    def check(expected, groups=original, alpn="http/1.1"):
        probe(port, certs, "", version, None,
              groups=("prime256v1", groups, "P-256"), ticket_case=(context, alpn, expected))

    check(False)
    check(enabled)

    if enabled:
        check(False, groups="X25519:P-256")
        check(False, alpn="http/1.1,h2")
        check(True)
        check(True)

        # A restarted origin rejects the old ticket and issues its own.
        context = origin_context(certs, "", version, "prime256v1")
        check(False)
        check(True)


def run(binary, mode):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        certs, ca = identities(root)
        custom = None

        proxy_certs = certs

        if mode == "incomplete":
            # Keep the origin keys intact. Damage only the copy migrated by SX.
            proxy_certs = root / "incomplete"
            shutil.copytree(certs, proxy_certs)
            (proxy_certs / "srv-cert-ec256.pem").unlink()
            shutil.copyfile(certs / "srv-key-ec256.pem", proxy_certs / "srv-key-ec384.pem")
            (certs / "rsa-only").touch()

        if mode == "ed25519":
            # Other algorithm families must negotiate a local signature too.
            directory = certs / "sni/localhost"
            directory.mkdir(parents=True)
            custom_key = ed25519.Ed25519PrivateKey.generate()
            subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
            csr = x509.CertificateSigningRequestBuilder().subject_name(subject).add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(custom_key, None)
            custom = sxyca.sign_csr(ca[0], csr, "srv", cacert=ca[1])
            with os.fdopen(os.open(directory / "key.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as pem:
                pem.write(custom_key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            sxyca.save_certificate(custom, str(directory / "cert.pem"))

        if mode in ("sni", "ip"):
            directory = certs / ("sni/localhost" if mode == "sni" else "ip/127.0.0.1")
            directory.mkdir(parents=True)
            custom_key = sxyca.generate_ec_key() if mode == "sni" else sxyca.generate_rsa_key(2048)
            csr = sxyca.generate_csr(custom_key, "srv", sans_dns=["localhost"])
            custom = sxyca.sign_csr(ca[0], csr, "srv", cacert=ca[1])
            sxyca.save_key(custom_key, str(directory / "key.pem"))
            sxyca.save_certificate(custom, str(directory / ("fullchain.pem" if mode == "sni" else "cert.pem")))

        print("MODE", mode, flush=True)

        with proxy(binary, root, proxy_certs, mode == "policy", dupe=mode != "independent",
                   ticket_mode=mode) as port:
            if mode in ("tickets", "no_tickets", "missing_staple"):
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    check_tickets(port, certs, version, mode == "tickets")
                return

            if mode == "independent":
                # Disjoint groups work only when each leg negotiates independently.
                probe(port, certs, "", ssl.TLSVersion.TLSv1_3, None, groups=("prime256v1", "X448", "X448"))
                return

            if mode == "generated":
                # The origin selects X448 even though the client prefers X25519.
                probe(port, certs, "", ssl.TLSVersion.TLSv1_3, None, groups=("X448", "X25519:X448", "X448"))

            if mode == "policy":
                probe(port, certs, "", ssl.TLSVersion.TLSv1_3, None, reject=True)
                return

            for suffix in ("", "-ec256", "-ec384"):
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    if mode == "ed25519" and version == ssl.TLSVersion.TLSv1_2:
                        continue

                    first = probe(port, certs, suffix, version, custom)
                    assert first == probe(port, certs, suffix, version, custom)

            if mode == "sni":
                probe(port, certs, "", ssl.TLSVersion.TLSv1_2, custom, reject=True)

        # Count a single sink. The console may duplicate the file output.
        lines = (root / "messages.default.log").read_text(errors="replace").splitlines()
        warnings = [line for line in lines if "TLS identity differs" in line]

        expected = {"generated": 0, "sni": 2, "ip": 1, "incomplete": 1, "ed25519": 1}
        assert len(warnings) == expected[mode], warnings
        print("LOG", mode, len(warnings))


if __name__ == "__main__":
    for case in ("tickets", "no_tickets", "missing_staple", "independent", "ed25519", "generated", "sni", "ip", "incomplete", "policy"):
        run(Path(sys.argv[1]).resolve(), case)
