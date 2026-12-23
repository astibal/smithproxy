#!/usr/bin/env python3
"""Test native OUTPUT redirects with real non-root clients in a private netns.

Requires root so client UIDs can differ from the daemon. Never modifies the
caller's network namespace. Proxy sockets are fixtures, not Smithproxy itself.
"""
from broker_fixture import broker, request
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def probe(family, transport, target, port, listener_port, uid, expected):
    """Assert delivery to the selected listener, or absence for an exempt UID."""
    with socket.socket(family, transport) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('0.0.0.0' if family == socket.AF_INET else '::', listener_port))
        listener.settimeout(1)
        if transport == socket.SOCK_STREAM:
            listener.listen()
        code = '''import socket,sys
s=socket.socket(int(sys.argv[1]),int(sys.argv[2]));s.settimeout(2)
try:
 s.connect((sys.argv[3],int(sys.argv[4])));s.sendall(b'redirect-probe')
except OSError: pass
'''
        client = subprocess.Popen([sys.executable, '-c', code, str(family),
                                   str(transport), target, str(port)], user=uid, group=uid)
        delivered = False
        try:
            if transport == socket.SOCK_STREAM:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(2)
                    delivered = connection.recv(32) == b'redirect-probe'
            else:
                delivered = listener.recv(32) == b'redirect-probe'
        except socket.timeout:
            pass
        finally:
            client.wait(timeout=4)
        assert delivered == expected, (target, port, uid, expected, delivered)
        print(f'PASS {target}:{port} uid={uid} redirected={delivered}', flush=True)


def isolated(build):
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'uplink', 'type', 'dummy')
    run('ip', 'link', 'set', 'uplink', 'up')
    run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'uplink')
    run('ip', '-6', 'addr', 'add', '2001:db8:1::1/64', 'dev', 'uplink', 'nodad')
    run('ip', 'route', 'add', 'default', 'dev', 'uplink')
    run('ip', '-6', 'route', 'add', 'default', 'dev', 'uplink')
    with tempfile.TemporaryDirectory(prefix='sx-redirect-') as directory:
        root = Path(directory)
        (root / 'main').write_text('settings={accept_tproxy=false;accept_redirect=true;};')
        (root / 'startup').write_text('')
        (root / 'network').write_text('network={redirect_tcp_port=18080;'
            'redirect_tls_port=18443;redirect_dns_port=18053;'
            'redirect_exempt_uids=[12346];redirect_exempt_lan=true;};')
        run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'main'),
            '--startup', str(root / 'startup'), '--file', f'network.cfg={root / "network"}',
            '--output', str(root / 'config.cftar'))
        with broker(build, root / 'config.cftar') as channel:
            for family, target, lan in ((socket.AF_INET, '198.51.100.2', '10.1.2.3'),
                                       (socket.AF_INET6, '2001:db8:2::2', 'fd00::2')):
                for transport, port, listener in ((socket.SOCK_STREAM, 80, 18080),
                        (socket.SOCK_STREAM, 443, 18443),
                        (socket.SOCK_STREAM, 23456, 18080),
                        (socket.SOCK_DGRAM, 53, 18053)):
                    probe(family, transport, target, port, listener, 12345, True)
                for uid in (0, 12346):
                    probe(family, socket.SOCK_STREAM, target, 80, 18080, uid, False)
                probe(family, socket.SOCK_STREAM, lan, 80, 18080, 12345, False)
                assert request(channel, 6) == 0
                probe(family, socket.SOCK_STREAM, target, 80, 18080, 12345, False)
                probe(family, socket.SOCK_DGRAM, target, 53, 18053, 12345, False)
                assert request(channel, 7) == 0
                probe(family, socket.SOCK_STREAM, target, 80, 18080, 12345, True)
                probe(family, socket.SOCK_DGRAM, target, 53, 18053, 12345, True)

if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Root is required for distinct client UIDs')
    if len(sys.argv) == 2:
        raise SystemExit(subprocess.run(['unshare', '--net', sys.executable, __file__,
            sys.argv[1], os.readlink('/proc/self/ns/net')]).returncode)
    assert len(sys.argv) == 3 and os.readlink('/proc/self/ns/net') != sys.argv[2]
    isolated(Path(sys.argv[1]).resolve())
