#!/usr/bin/env python3
"""Close the actual Smithproxy process after a blackhole ACK, in three netns."""
from broker_fixture import broker
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from transparent_test import run, line, send, stop
from blackhole_socket_test import blackhole

SOURCE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SOURCE / 'tests/cli'))
from process_test_support import replace_or_add_setting


def endpoint(server):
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
        family, protected = map(int, request.split())
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            if server:
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                connection.bind(('0.0.0.0' if family == 2 else '::', 80))
                connection.listen()
                print('listening', flush=True)
                accepted, _ = connection.accept()
                with accepted:
                    accepted.settimeout(5)
                    assert b'GET /' in accepted.recv(4096)
                    accepted.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n')
                    assert sys.stdin.readline().strip() == 'closed'
            else:
                target = '192.0.2.2' if family == 2 else '2001:db8:2::2'
                connection.connect((target, 80))
                connection.sendall(b'GET / HTTP/1.1\r\nHost: lab\r\nConnection: keep-alive\r\n\r\n')
                data = b''
                while b'\r\n\r\n' not in data:
                    chunk = connection.recv(4096)
                    assert chunk, 'proxy closed before response'
                    data += chunk
                assert b'200 OK' in data
                print(connection.getsockname()[1], flush=True)
                assert sys.stdin.readline().strip() == 'closed'
                connection.settimeout(2)
                try:
                    data = connection.recv(32)
                    assert data == b''
                    closed = True
                except ConnectionResetError:
                    closed = True
                except socket.timeout:
                    closed = False
                assert closed != bool(protected), (closed, protected)
            print('done', flush=True)


def isolated(build):
    peers = []
    proxy = None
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
        with tempfile.TemporaryDirectory(prefix='sx-blackhole-proxy-') as directory:
            root = Path(directory)
            with tarfile.open(build / 'defaults/smithproxy.cftar') as archive:
                payload = {entry.name: archive.extractfile(entry).read()
                           for entry in archive.getmembers() if entry.isfile()}
            config = payload['smithproxy.cfg'].decode()
            for key, value in {'accept_tproxy':'TRUE;', 'accept_redirect':'FALSE;',
                    'accept_socks':'FALSE;', 'accept_http_connect':'FALSE;', 'accept_api':'FALSE;',
                    'plaintext_workers':'1;', 'ssl_workers':'1;',
                    'log_file':'"";', 'log_console':'TRUE;'}.items():
                config = replace_or_add_setting(config, key, value)
            payload['smithproxy.cfg'] = config.encode()
            payload['network.cfg'] = b'network={interfaces=["router1"];};'
            command = [str(build / 'smithproxy-cftar'), 'create', '--output', str(root / 'config.cftar')]
            for index, (name, data) in enumerate(payload.items()):
                if name == 'manifest.json':
                    continue
                path = root / f'input-{index}'
                path.write_bytes(data)
                flag = '--config' if name == 'smithproxy.cfg' else '--startup' if name == 'smithproxy.startup.cfg' else '--file'
                command += [flag, str(path) if flag != '--file' else f'{name}={path}']
            run(*command)
            with broker(build, root / 'config.cftar') as control, (root / 'proxy.log').open('w+') as log:
                for family in (2, 10):
                    for protected in (False, True):
                        proxy = subprocess.Popen([build / 'smithproxy', '--no-pidfile', '-c', root / 'config.cftar'],
                                                 stdout=log, stderr=log)
                        for _ in range(100):
                            assert proxy.poll() is None, 'proxy failed to start'
                            if ':50080' in run('ss', '-lnt'):
                                break
                            time.sleep(.1)
                        else:
                            raise AssertionError('proxy listener not ready')
                        send(peers[1], f'{family} {int(protected)}')
                        assert line(peers[1]) == 'listening'
                        send(peers[0], f'{family} {int(protected)}')
                        port = int(line(peers[0]))
                        source = '192.0.1.2' if family == 2 else '2001:db8:1::2'
                        target = '192.0.2.2' if family == 2 else '2001:db8:2::2'
                        if protected:
                            blackhole(control, family, source, target, port, 10001)
                        stop(proxy)
                        proxy = None
                        send(peers[0], 'closed')
                        assert line(peers[0]) == 'done'
                        send(peers[1], 'closed')
                        assert line(peers[1]) == 'done'
                        if protected:
                            blackhole(control, family, source, target, port, 10002)
                        print(f'PASS actual proxy shutdown family={family} blackhole={protected}', flush=True)
    finally:
        stop(proxy)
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
