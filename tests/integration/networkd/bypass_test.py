#!/usr/bin/env python3
"""Verify bidirectional bypass forwarding through a real three-namespace router."""
from broker_fixture import broker, request
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from transparent_test import run, line, send, stop


def endpoint(server):
    """Configure one isolated endpoint and exchange real TCP or UDP payloads."""
    print(os.getpid(), flush=True)
    sys.stdin.readline()
    subnet = 2 if server else 1
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'set', 'edge', 'up')
    run('ip', 'addr', 'add', f'192.0.{subnet}.2/24', 'dev', 'edge')
    run('ip', '-6', 'addr', 'add', f'2001:db8:{subnet}::2/64', 'dev', 'edge', 'nodad')
    run('ip', 'route', 'add', 'default', 'via', f'192.0.{subnet}.1')
    run('ip', '-6', 'route', 'add', 'default', 'via', f'2001:db8:{subnet}::1')
    print('ready', flush=True)
    for request in sys.stdin:
        family, transport = map(int, request.split())
        with socket.socket(family, transport) as connection:
            connection.settimeout(4)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if server:
                connection.bind(('0.0.0.0' if family == socket.AF_INET else '::', 19090))
                if transport == socket.SOCK_STREAM:
                    connection.listen()
                print('listening', flush=True)
                if transport == socket.SOCK_STREAM:
                    child, _ = connection.accept()
                    with child:
                        child.settimeout(4)
                        assert child.recv(32) == b'bypass-request'
                        child.sendall(b'bypass-response')
                else:
                    data, address = connection.recvfrom(32)
                    assert data == b'bypass-request'
                    connection.sendto(b'bypass-response', address)
            else:
                target = '192.0.2.2' if family == socket.AF_INET else '2001:db8:2::2'
                connection.connect((target, 19090))
                connection.sendall(b'bypass-request')
                assert connection.recv(32) == b'bypass-response'
            print('done', flush=True)


def isolated(build):
    peers = []
    try:
        run('ip', 'link', 'set', 'lo', 'up')
        for subnet, role in ((1, '--client'), (2, '--server')):
            peer = subprocess.Popen(['unshare', '--net', sys.executable, __file__, role],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            peers.append(peer)
            pid = int(line(peer))
            interface = f'router{subnet}'
            run('ip', 'link', 'add', interface, 'type', 'veth', 'peer', 'name', 'edge')
            run('ip', 'link', 'set', 'edge', 'netns', str(pid))
            run('ip', 'link', 'set', interface, 'up')
            run('ip', 'addr', 'add', f'192.0.{subnet}.1/24', 'dev', interface)
            run('ip', '-6', 'addr', 'add', f'2001:db8:{subnet}::1/64', 'dev', interface, 'nodad')
            send(peer, 'start')
            assert line(peer) == 'ready'
        with tempfile.TemporaryDirectory(prefix='sx-bypass-') as directory:
            root = Path(directory)
            (root / 'main').write_text('settings={accept_tproxy=true;accept_redirect=false;};')
            (root / 'startup').write_text('')
            (root / 'network').write_text('''network={interfaces=["*"];tcp_all=true;udp_all=true;
                bypass=(
                    {source="192.0.1.2";destination="192.0.2.2";port=19090;},
                    {source="2001:db8:1::2";destination="2001:db8:2::2";port=19090;}
                );};''')
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'main'),
                '--startup', str(root / 'startup'), '--file', f'network.cfg={root / "network"}',
                '--output', str(root / 'config.cftar'))
            with broker(build, root / 'config.cftar') as channel:
                for family in (socket.AF_INET, socket.AF_INET6):
                    for transport in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        command = f'{int(family)} {int(transport)}'
                        send(peers[1], command)
                        assert line(peers[1]) == 'listening'
                        send(peers[0], command)
                        assert line(peers[0]) == 'done'
                        assert line(peers[1]) == 'done'
                        print(f'PASS bidirectional bypass family={family} transport={transport}', flush=True)
    finally:
        for peer in peers:
            stop(peer)


if __name__ == '__main__':
    if sys.argv[1:] in (['--client'], ['--server']):
        endpoint(sys.argv[1] == '--server')
    elif len(sys.argv) == 2:
        raise SystemExit(subprocess.run(['unshare', '--user', '--map-root-user', '--net',
            sys.executable, __file__, sys.argv[1], os.readlink('/proc/self/ns/net')]).returncode)
    else:
        assert len(sys.argv) == 3 and os.readlink('/proc/self/ns/net') != sys.argv[2]
        isolated(Path(sys.argv[1]).resolve())
