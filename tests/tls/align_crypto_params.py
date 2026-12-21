"""Loopback integration tests for independent and aligned TLS negotiation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from functools import partial
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Barrier

from cryptography import x509

import selection_socks as sx
import starttls_socks_integration as fixture

sys.path.insert(0, str(sx.SOURCE / "tests/cli"))
sys.path.insert(0, str(sx.SOURCE / "tests/integration"))
from authenticated_cli import AuthenticatedCli
from cftar_fixture import publish_config


TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3


def configure(path, text, port):
    """Use one real listener per process. Keep the fixture's single TCP policy."""
    if path == "socks5":
        return text

    settings = {
        "accept_socks": "FALSE",
        "socks_workers": "-1",
    }

    if path == "connect":
        settings.update(accept_http_connect="TRUE", http_connect_port=f'"{port}"',
                        http_connect_workers="1")
    else:
        settings.update(plaintext_workers="-1", udp_workers="-1", ssl_workers="1")

        if path == "redirect":
            settings.update(accept_redirect="TRUE", ssl_port=f'"{port - 1000}"')
        else:
            settings.update(accept_tproxy="TRUE", ssl_port=f'"{port}"')

    for name, value in settings.items():
        text, count = re.subn(rf"(?m)^(\s*{name}\s*=\s*)[^;]+;", rf"\g<1>{value};", text, count=1)
        assert count, name

    return text


@contextmanager
def route(path, port):
    if path not in ("redirect", "tproxy"):
        yield
        return

    # Only the relay binds 127.0.0.2 or fd00::2. The proxy connection to the
    # origin must never be redirected back into the listener.
    if path == "redirect":
        hook = "type nat hook output priority dstnat"
        action4 = action6 = f"redirect to :{port}"
    else:
        hook = "type filter hook prerouting priority mangle"
        action4 = f"tproxy ip to 127.0.0.1:{port} accept"
        action6 = f"tproxy ip6 to [::1]:{port} accept"

    rules = f"""
    table inet alignment {{
        chain input_tls {{
            {hook};
            ip saddr 127.0.0.2 ip daddr 127.0.0.1 tcp dport 443 {action4}
            ip6 saddr fd00::2 ip6 daddr ::1 tcp dport 443 {action6}
        }}
    }}
    """
    subprocess.run(["nft", "-f", "-"], text=True, input=rules, check=True)

    try:
        yield
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "alignment"], check=True)


@dataclass(frozen=True)
class Tunnel:
    path: str
    port: int
    ipv6: bool = False
    source: str = "127.0.0.1"

    def __call__(self):
        if self.path == "socks5":
            addr = fixture.ADDRESSES["ipv6-ip" if self.ipv6 else "ipv4-ip"]
            return fixture.socks_connect(self.port, 443, addr)

        if self.path == "connect":
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=8,
                                            source_address=(self.source, 0))
            authority = "[::1]:443" if self.ipv6 else "127.0.0.1:443"
            sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
            head = fixture.recv_until(sock, b"\r\n\r\n")
            assert head.split()[1] == b"200", head[:100]
            return sock

        host, source = ("::1", "fd00::2") if self.ipv6 else ("127.0.0.1", "127.0.0.2")
        return socket.create_connection((host, 443), timeout=8, source_address=(source, 0))


@contextmanager
def listener(port, ipv6=False):
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(10)
        sock.bind(("::1" if ipv6 else "127.0.0.1", port))
        sock.listen()
        yield sock


@dataclass(frozen=True)
class Offer:
    version: ssl.TLSVersion
    groups: str = "X25519:P-256:P-384"
    alpn: str = "http/1.1"
    bits: int = 256
    signature: str = "rsa_pss_rsae_sha256"
    flexible: bool = False

    @property
    def cipher(self):
        digest = 256 if self.bits == 128 else 384

        if self.version == TLS12:
            return f"ECDHE-RSA-AES{self.bits}-GCM-SHA{digest}"

        return f"TLS_AES_{self.bits}_GCM_SHA{digest}"

    def arguments(self):
        # Keep the CA signature schemes available for chain verification.
        schemes = self.signature + ":ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384"

        if self.flexible:
            # Offer both versions and prefer AES-256. A restricted origin
            # selects TLS 1.2 and AES-128, which must also win downstream.
            suites = f"{Offer(TLS12).cipher}:{self.cipher}"
            options = ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3", "-cipher", suites]
        elif self.version == TLS12:
            options = ["-tls1_2", "-cipher", self.cipher]
        else:
            options = ["-tls1_3", "-ciphersuites", self.cipher]

        return [*options, "-groups", self.groups, "-sigalgs", schemes, "-alpn", self.alpn]


def client(connect, certs, tag, offer):
    """Each OpenSSL invocation starts without a downstream session."""
    with listener(0) as local, ThreadPoolExecutor(1) as pool:
        forwarding = pool.submit(sx.relay, local, connect)
        command = ["openssl", "s_client", "-connect", f"127.0.0.1:{local.getsockname()[1]}",
                   "-CAfile", certs / "ca-cert.pem", "-verify_return_error", "-verify_hostname",
                   "localhost", "-servername", "localhost", "-ign_eof", *offer.arguments()]
        request = f"GET /{tag} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        reply = subprocess.run(command, input=request.encode(), timeout=12, capture_output=True)
        forwarding.result(timeout=10)

    output = (reply.stdout + reply.stderr).decode(errors="replace")
    # Keep failure diagnostics free of OpenSSL session dumps.
    fields = ("Cipher is", "Temp Key:", "group:", "signature type:", "signing digest:", "ALPN protocol:", "error:")
    summary = [line for line in output.splitlines() if any(token in line for token in fields)]
    assert "HTTP/1.1 200 OK" in output and f"\r\n\r\n{tag}" in output, summary
    assert "Verify return code: 0" in output, summary
    leaf = x509.load_pem_x509_certificate(reply.stdout[reply.stdout.index(b"-----BEGIN CERTIFICATE"):])
    original = sx.sxyca.load_certificate(str(certs / "srv-cert.pem"))
    assert leaf != original, "unexpected passthrough to the origin"
    return summary


def record_signature(tls, direction, version, content_type, message, data):
    """Observe only the scheme ID on the test origin's own signed messages."""
    if direction != "write" or content_type != 22:  # TLS handshake
        return

    if message == 15:  # TLS 1.3 CertificateVerify, after the handshake header
        offset = 4
    elif message == 12 and data[4] == 3:  # TLS 1.2 ECDHE ServerKeyExchange
        # Skip NamedCurve and the length-prefixed EC point.
        offset = 8 + data[7]
    else:
        return

    tls.origin_signature = int.from_bytes(data[offset:offset + 2], "big")


@dataclass(frozen=True)
class Negotiated:
    protocol: str
    cipher: str
    reused: bool
    alpn: str
    signature: int | None


def serve(server, context, ready=None):
    with server.accept()[0] as raw:
        raw.settimeout(10)
        with context.wrap_socket(raw, server_side=True) as tls:
            request = fixture.recv_until(tls, b"\r\n\r\n")
            tag = request.split()[1].decode().removeprefix("/")
            result = Negotiated(tls.version(), tls.cipher()[0], tls.session_reused,
                                tls.selected_alpn_protocol(), getattr(tls, "origin_signature", None))

            # Keep concurrent requests in flight until every handshake completes.
            if ready:
                ready.wait()

            tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(tag)}\r\nConnection: close\r\n\r\n{tag}".encode())
            tls.unwrap().close()
            return tag, result


@dataclass(frozen=True)
class Case:
    connect: Tunnel
    offer: Offer
    reused: bool
    aligned: bool


def exchange(connect, certs, context, cases, *, aligned=True):
    batch = {tag: Case(connect, offer, reused, aligned)
             for tag, (offer, reused) in cases.items()}
    run_batch(certs, context, batch)


def run_batch(certs, context, cases):
    """Correlate concurrent requests by their HTTP path, never by accept order."""
    ipv6 = next(iter(cases.values())).connect.ipv6
    assert all(case.connect.ipv6 == ipv6 for case in cases.values())
    ready = Barrier(len(cases), timeout=6) if len(cases) > 1 else None

    with listener(443, ipv6) as server, ThreadPoolExecutor(2 * len(cases)) as pool:
        origins = [pool.submit(serve, server, context, ready) for _ in cases]
        clients = {tag: pool.submit(client, case.connect, certs, tag, case.offer)
                   for tag, case in cases.items()}
        downstream = {tag: future.result() for tag, future in clients.items()}
        upstream = dict(future.result() for future in origins)

    assert upstream.keys() == cases.keys(), upstream

    for tag, case in cases.items():
        offer = case.offer
        actual = upstream[tag]
        details = downstream[tag]
        assert actual.reused == case.reused, (tag, actual, case.reused)
        assert actual.alpn == "http/1.1", (tag, actual)
        expected_version = "TLSv1.2" if offer.version == TLS12 else "TLSv1.3"
        assert any(f"{expected_version}, Cipher is {offer.cipher}" in line for line in details), details
        assert any("ALPN protocol: http/1.1" in line for line in details), details

        if case.aligned:
            assert (actual.protocol, actual.cipher) == (expected_version, offer.cipher), (tag, actual)

            # Resumed sessions carry no new origin signature. The proxy must
            # still select the matching scheme for the fresh client handshake.
            schemes = {"rsa_pss_rsae_sha256": 0x0804, "rsa_pss_rsae_sha384": 0x0805}
            expected = None if actual.reused else schemes[offer.signature]
            assert actual.signature == expected, (tag, actual, expected)
            # Older s_client output splits the signature type and digest.
            digest = offer.signature.split("_")[-1].upper()
            exact = any(offer.signature in line for line in details)
            split = ("Peer signature type: RSA-PSS" in details and
                     f"Peer signing digest: {digest}" in details)
            assert exact or split, details
            group = ("prime256v1", "P-256", "secp256r1")
        else:
            assert actual.protocol != expected_version and actual.cipher != offer.cipher, (tag, actual)
            group = (offer.groups,)

        key_lines = [line for line in details if "Temp Key:" in line or "group:" in line]
        assert any(name in line for line in key_lines for name in group), details
        print("PASS", tag, actual, flush=True)


def resumption(connect, certs, origin, mode):
    """Offer the same client's own session back, measuring each leg separately."""
    client = ssl.create_default_context(cafile=str(certs / "ca-cert.pem"))
    client.minimum_version = client.maximum_version = origin.maximum_version
    client.set_alpn_protocols(["http/1.1"])
    session = None
    observations = []

    with listener(443, connect.ipv6) as server, ThreadPoolExecutor(1) as pool:
        for _ in range(3):
            serving = pool.submit(serve, server, origin)

            with connect() as raw, client.wrap_socket(raw, server_hostname="localhost", session=session) as tls:
                tls.sendall(b"GET /repeat HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                response = bytearray()

                while chunk := tls.recv(4096):
                    response.extend(chunk)

                assert response.endswith(b"\r\n\r\nrepeat")
                session = tls.session
                left = tls.session_reused
                tls.unwrap().close()

            tag, right = serving.result()
            assert tag == "repeat"
            observations.append((left, right.reused))

    # Alignment forces a fresh downstream selection. Without it either leg
    # can resume unless that leg was explicitly disabled in the TLS policy.
    warm = (mode == "independent", mode != "no_tickets")
    assert observations == [(False, False), warm, warm], (mode, observations)
    print("RESUMPTION", mode, origin.maximum_version.name, observations, flush=True)


def incompatible(connect, certs, origin):
    """The same disjoint versions that work independently must fail in aligned mode."""
    client = ssl.create_default_context(cafile=str(certs / "ca-cert.pem"))
    other = TLS13 if origin.maximum_version == TLS12 else TLS12
    client.minimum_version = client.maximum_version = other

    with listener(443, connect.ipv6) as server, ThreadPoolExecutor(1) as pool:
        serving = pool.submit(serve, server, origin)

        try:
            with connect() as raw, client.wrap_socket(raw, server_hostname="localhost"):
                raise AssertionError("disjoint TLS versions unexpectedly negotiated")
        except (ssl.SSLError, ConnectionResetError):
            pass

        # A timeout, proxy startup error or unrelated rejection is not a pass.
        failure = serving.exception()
        assert isinstance(failure, ssl.SSLError) and failure.reason == "UNSUPPORTED_PROTOCOL", failure
        print("PASS disjoint versions", other.name, origin.maximum_version.name, flush=True)


def make_origin(certs, version):
    ctx = sx.origin_context(certs, "", version, "prime256v1")
    ctx.set_alpn_protocols(["http/1.1"])
    ctx._msg_callback = record_signature
    return ctx


def independent_offer(version):
    # This offer can only succeed if the two legs negotiate independently.
    other = TLS13 if version == TLS12 else TLS12
    return Offer(other, groups="X448", bits=128)


def matrix(connect, certs, version, mode):
    origin = partial(make_origin, certs, version)

    resumption(connect, certs, origin(), mode)
    context = origin()
    a = Offer(version)

    if mode == "independent":
        # Disjoint versions and groups force a visible difference. Identical
        # negotiations by chance would not prove the switch actually works.
        independent = independent_offer(version)
        check = partial(exchange, connect, certs, context, aligned=False)
        check({"independent": (independent, False)})

        # A different downstream offer cannot fragment the ordinary upstream cache.
        check({"independent-other": (replace(independent, groups="X25519"), True)})
        return

    check = partial(exchange, connect, certs, context)
    check({"A-cold": (a, False)})
    check({"A-repeat": (a, mode == "tickets")})

    if mode == "no_tickets":
        return

    incompatible(connect, certs, origin())

    if not connect.ipv6:
        # Keep the very same origin SSLContext and SNI. Only the destination
        # address changes, so an incorrectly shared ticket would be accepted.
        other = partial(exchange, replace(connect, ipv6=True), certs, context)
        other({"other-address": (a, False)})
        other({"other-address-repeat": (a, True)})
        check({"original-address": (a, True)})

    # Change one input at a time on the same origin, port, SNI and policy.
    # B must be cold, then both A and B must retain their own warm entry.
    variants = {
        "groups": replace(a, groups="X25519:P-256"),
        "alpn": replace(a, alpn="http/1.1,h2"),
        "cipher": replace(a, bits=128),
        "signature": replace(a, signature="rsa_pss_rsae_sha384"),
    }

    for name, b in variants.items():
        check({name + "-cold": (b, False)})
        check({"A-" + name: (a, True), name + "-warm": (b, True)})

    if version == TLS12:
        restricted = origin()
        broad = Offer(TLS12, bits=128, flexible=True)
        restricted.set_ciphers(broad.cipher)
        exchange(connect, certs, restricted, {"origin-selection": (broad, False)})
        exchange(connect, certs, restricted, {"selection-resumed": (broad, True)})

    else:
        # Both clients share a single dual-version endpoint. Repeat in reverse
        # order to catch accidental sharing or eviction between protocol versions.
        dual = origin()
        dual.minimum_version = TLS12
        pair = partial(exchange, connect, certs, dual)
        pair({"old-cold": (Offer(TLS12), False), "new-cold": (a, False)})
        pair({"new-warm": (a, True), "old-warm": (Offer(TLS12), True)})

    # Replace the server's session keys without touching the proxy cache.
    restarted = origin()
    exchange(connect, certs, restarted, {"restart": (a, False)})
    exchange(connect, certs, restarted, {"renewal": (a, True)})


def mixed_profiles(text, port):
    """Only the client source address selects the profile. Keep one destination."""
    text = configure("connect", text, port)
    text = text.replace("address_objects = {", '''address_objects = {
    independent_client = { type = 0; cidr = "127.0.0.2/32"; }
''', 1)

    # Clone all options so the profiles differ solely in alignment.
    start = text.index("    default = {", text.index("tls_profiles = {"))
    end = text.index("\n    }", start) + len("\n    }")
    profile = text[start:end].replace("default = {", "independent = {", 1)
    profile = profile.replace("align_crypto_params = TRUE", "align_crypto_params = FALSE")
    text = text[:end] + "\n" + profile + text[end:]

    # Put the more specific source rule before the existing catch-all.
    start = text.index('    {\n        proto = "tcp";', text.index("policy = ("))
    end = text.index("\n    }", start) + len("\n    }")
    rule = text[start:end].replace('src = [ "any", "any6" ]', 'src = [ "independent_client" ]')
    rule = rule.replace('tls_profile = "default"', 'tls_profile = "independent"')
    return text[:start] + rule + ",\n" + text[start:]


def mixed_clients(connect, certs, version):
    origin = make_origin(certs, version)
    other = replace(connect, source="127.0.0.2")

    # Identical Python client settings on both sources. OFF must start cold
    # even with ON warm, then resume on both legs. ON only resumes upstream.
    resumption(connect, certs, origin, "tickets")
    resumption(other, certs, origin, "independent")

    # The narrower offer gets a new ON entry. OFF keeps its existing ticket.
    on = Case(connect, Offer(version, bits=128), reused=False, aligned=True)
    off = Case(other, independent_offer(version), reused=True, aligned=False)
    run_batch(certs, origin, {"on-cold": on})
    run_batch(certs, origin, {"on-warm": replace(on, reused=True), "off-warm": off})


def reload_profile(binary, root, connect, certs, version):
    origin = make_origin(certs, version)
    check = partial(exchange, connect, certs, origin)
    offer = Offer(version, bits=128)
    check({"on-cold": (offer, False)})
    check({"on-warm": (offer, True)})

    # Publish only the profile edit. Keep the daemon, origin SSLContext and
    # endpoint alive so a restart cannot disguise a ticket cache collision.
    cfg = root / "smithproxy.cfg"
    tool = binary.with_name("smithproxy-cftar")
    with AuthenticatedCli(binary.with_name("smithproxy-cli"), root / "auth.sock",
                          root / "cli.sock") as cli:
        original = subprocess.check_output([tool, "get", cfg.with_suffix(".cftar"), cfg.name], text=True)
        disabled, changes = re.subn(r"(align_crypto_params\s*=\s*)true", r"\g<1>false",
                                    original, flags=re.IGNORECASE)
        assert changes == 1, changes

        def reload_config(text):
            cfg.write_text(text)
            publish_config(binary, cfg)
            result = cli.command_ok("execute reload")
            assert "Configuration file reloaded" in result and "with some errors" not in result, result

        reload_config(disabled)
        check({"off-cold": (independent_offer(version), False)}, aligned=False)
        check({"off-warm": (independent_offer(version), True)}, aligned=False)

        reload_config(original)
        check({"on-restored": (offer, True)})
        check({"on-repeat": (offer, True)})
        incompatible(connect, certs, origin)


def run(binary, path):
    if path in ("mixed", "reload"):
        setup = mixed_profiles if path == "mixed" else partial(configure, "connect")

        for version in (TLS12, TLS13):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                certs, _ = sx.identities(root)

                with sx.proxy(binary, root, certs, False, ticket_mode="tickets", listener=setup) as port:
                    connect = Tunnel("connect", port)

                    if path == "mixed":
                        mixed_clients(connect, certs, version)
                    else:
                        reload_profile(binary, root, connect, certs, version)
        return

    if path == "identities":
        for mode in ("missing_staple", "ed25519", "generated", "sni", "ip", "incomplete", "policy"):
            sx.run(binary, mode)
        return

    for mode in ("tickets", "no_tickets", "independent"):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            certs, _ = sx.identities(root)
            print("PATH", path, mode, flush=True)

            with sx.proxy(binary, root, certs, False, dupe=mode != "independent",
                          ticket_mode=mode, listener=partial(configure, path)) as port:
                with route(path, port):
                    for ipv6 in (False, True):
                        connect = Tunnel(path, port, ipv6)
                        print("ORIGIN", "IPv6" if ipv6 else "IPv4", flush=True)

                        for version in (TLS12, TLS13):
                            matrix(connect, certs, version, mode)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("these tests require Python assertions")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--path", required=True,
                        choices=["socks5", "connect", "redirect", "tproxy", "identities", "mixed", "reload"])
    parser.add_argument("--parent-net", help=argparse.SUPPRESS)
    args = parser.parse_args()
    network = os.readlink("/proc/self/ns/net")

    if args.parent_net is None:
        # Do not bind a host port or touch host routing, even under parallel CTest.
        command = ["unshare", "--net"]

        if os.geteuid() != 0:
            command.append("--map-root-user")

        os.execvp("unshare", [*command, sys.executable, *sys.argv, "--parent-net", network])

    loopback_only = [name for _, name in socket.if_nameindex()] == ["lo"]

    if network == args.parent_net or not loopback_only:
        raise RuntimeError("expected an isolated loopback namespace")

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    if args.path in ("redirect", "tproxy"):
        subprocess.run(["ip", "-6", "addr", "add", "fd00::2/128", "dev", "lo", "nodad"], check=True)

    run(args.binary.resolve(), args.path)
