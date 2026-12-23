#!/usr/bin/env python3
"""Verify kernel-generated FIN/RST after closing actual transparent TCP sockets.

The accepting sockets use the same IP_TRANSPARENT model as Smithproxy; this does
not add an automatic proxy/Spider blackhole action. Every network change is made
inside a fresh namespace.
"""
from broker_fixture import broker
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from transparent_test import run, line, send, stop, listener_socket


def client():
    print(os.getpid(), flush=True)
    sys.stdin.readline()
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'set', 'client0', 'up')
    run('ip', 'addr', 'add', '192.0.2.2/24', 'dev', 'client0')
    run('ip', '-6', 'addr', 'add', '2001:db8:1::2/64', 'dev', 'client0', 'nodad')
    run('ip', 'route', 'add', 'default', 'via', '192.0.2.1')
    run('ip', '-6', 'route', 'add', 'default', 'via', '2001:db8:1::1')
    print('ready', flush=True)
    for request in sys.stdin:
        family, target, expected = request.split()
        with socket.socket(int(family), socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            connection.connect((target, 80))
            connection.sendall(b'hello')
            assert connection.recv(3) == b'ack'
            print(connection.getsockname()[1], flush=True)
            assert sys.stdin.readline().strip() == 'closed'
            try:
                data = connection.recv(32)
                result = 'fin' if data == b'' else 'unexpected-data'
            except ConnectionResetError:
                result = 'rst'
            except socket.timeout:
                result = 'blocked'
            assert result == expected, (result, expected)
        print('done', flush=True)


def blackhole(endpoint, family, source, target, port, operation):
    """Require a matching success ACK before the caller closes the socket."""
    source_bytes = socket.inet_pton(family, source).ljust(16, b'\0')
    target_bytes = socket.inet_pton(family, target).ljust(16, b'\0')
    payload = struct.pack('!IHHIBBHHHI16s16s', 0x53584e44, 1, operation, 81,
        4 if family == socket.AF_INET else 6, 6, 1, port, 80,
        60000 if operation == 10001 else 0, source_bytes, target_bytes)
    control = endpoint
    control.sendall(payload)
    answer = control.recv(145)
    assert len(answer) == 144
    assert struct.unpack('!IHHI', answer[:12]) == (0x53584e44, 1, 0, 81), answer


def isolated(build):
    peer = None
    try:
        run('ip', 'link', 'set', 'lo', 'up')
        peer = subprocess.Popen(['unshare', '--net', sys.executable, __file__, '--client'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        pid = int(line(peer))
        run('ip', 'link', 'add', 'proxy0', 'type', 'veth', 'peer', 'name', 'client0')
        run('ip', 'link', 'set', 'client0', 'netns', str(pid))
        run('ip', 'link', 'set', 'proxy0', 'up')
        run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'proxy0')
        run('ip', '-6', 'addr', 'add', '2001:db8:1::1/64', 'dev', 'proxy0', 'nodad')
        send(peer, 'start')
        assert line(peer) == 'ready'
        with tempfile.TemporaryDirectory(prefix='sx-blackhole-close-') as directory:
            root = Path(directory)
            (root / 'main').write_text('settings={accept_tproxy=true;accept_redirect=false;plaintext_port=18080;};')
            (root / 'startup').write_text('')
            (root / 'network').write_text('network={interfaces=["proxy0"];};')
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'main'),
                '--startup', str(root / 'startup'), '--file', f'network.cfg={root / "network"}',
                '--output', str(root / 'config.cftar'))
            with broker(build, root / 'config.cftar') as control:
                for family, source, target in ((socket.AF_INET, '192.0.2.2', '198.51.100.10'),
                         (socket.AF_INET6, '2001:db8:1::2', '2001:db8:2::10')):
                    for teardown in ('fin', 'rst'):
                        for protected in (False, True):
                            with listener_socket(socket.SOCK_STREAM, 18080) as listener:
                                send(peer, f'{int(family)} {target} {"blocked" if protected else teardown}')
                                accepted, _ = listener.accept()
                                with accepted:
                                    accepted.settimeout(3)
                                    assert accepted.getsockname()[1] == 80
                                    assert accepted.recv(5) == b'hello'
                                    accepted.sendall(b'ack')
                                    port = int(line(peer))
                                    if protected:
                                        blackhole(control, family, source, target, port, 10001)
                                    if teardown == 'rst':
                                        accepted.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                                send(peer, 'closed')
                                assert line(peer) == 'done'
                                if protected:
                                    blackhole(control, family, source, target, port, 10002)
                                print(f'PASS family={family} close={teardown} blackhole={protected}', flush=True)
    finally:
        stop(peer)


if __name__ == '__main__':
    if sys.argv[1:] == ['--client']:
        client()
    elif len(sys.argv) == 2:
        raise SystemExit(subprocess.run(['unshare', '--user', '--map-root-user', '--net',
            sys.executable, __file__, sys.argv[1], os.readlink('/proc/self/ns/net')]).returncode)
    else:
        assert len(sys.argv) == 3 and os.readlink('/proc/self/ns/net') != sys.argv[2]
        isolated(Path(sys.argv[1]).resolve())
