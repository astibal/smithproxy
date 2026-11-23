#!/usr/bin/env python3
"""Exercise Networkd-generated TPROXY rules across real veth ingress.

Creates isolated user/network namespaces before changing networking. Networkd installs policy
routes and sysctls inside the fixture; host networking is never changed.
The listeners emulate proxy sockets, not the complete Smithproxy application.
"""
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile


def run(*args):
    """Run a fixture command, retaining useful stderr on failure."""
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def line(process):
    """Bound child coordination so failed networking cannot hang the test."""
    ready, _, _ = select.select([process.stdout], [], [], 5)
    if not ready:
        raise AssertionError('client response timed out')
    answer = process.stdout.readline().strip()
    if not answer:
        raise AssertionError('client exited unexpectedly')
    return answer


def send(process, message):
    """Submit one line to the client namespace worker."""
    process.stdin.write(message + '\n')
    process.stdin.flush()


def client():
    """Connect to nonlocal targets from the other end of a veth pair."""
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
        fields = request.split()
        family, transport, destination, port = fields[:4]
        hold = len(fields) == 5 and fields[4] == 'hold'
        with socket.socket(int(family), int(transport)) as connection:
            connection.settimeout(3)
            connection.connect((destination, int(port)))
            connection.sendall(b'networkd-probe')
            if int(transport) == socket.SOCK_STREAM:
                assert connection.recv(32) == b'ack'
                if hold:
                    print('held', flush=True)
                    assert sys.stdin.readline().strip() == 'continue'
                    connection.sendall(b'existing-after-pause')
                    assert connection.recv(32) == b'ack'
        print('done', flush=True)


def stop(process):
    """Reap a fixture process even after a failed assertion."""
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def listener_socket(transport, port):
    """Mirror the proxy's dual-stack transparent listener options."""
    listener = socket.socket(socket.AF_INET6, transport)
    listener.settimeout(4)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    listener.setsockopt(socket.IPPROTO_IP, 19, 1)  # IP_TRANSPARENT
    listener.setsockopt(socket.IPPROTO_IPV6, 75, 1)  # IPV6_TRANSPARENT
    listener.bind(('::', port))
    if transport == socket.SOCK_STREAM:
        listener.listen()
    return listener


def probe(peer, family, target, transport, destination_port, listener_port, pause=None):
    """Check real delivery and optionally continue an established TCP flow while paused."""
    with listener_socket(transport, listener_port) as listener:
        suffix = ' hold' if pause else ''
        send(peer, f'{family} {transport} {target} {destination_port}{suffix}')
        if transport == socket.SOCK_STREAM:
            accepted, _ = listener.accept()
            with accepted:
                accepted.settimeout(3)
                assert accepted.getsockname()[1] == destination_port
                assert accepted.recv(32) == b'networkd-probe'
                accepted.sendall(b'ack')
                if pause:
                    assert line(peer) == 'held'
                    pause()
                    send(peer, 'continue')
                    assert accepted.recv(32) == b'existing-after-pause'
                    accepted.sendall(b'ack')
        else:
            assert listener.recv(32) == b'networkd-probe'
        assert line(peer) == 'done'
    print(f'PASS {target}:{destination_port} -> {listener_port}', flush=True)


def no_udp_delivery(peer, family, target, listener_port):
    """Prove that an excluded flow does not reach a ready transparent listener."""
    with listener_socket(socket.SOCK_DGRAM, listener_port) as listener:
        listener.settimeout(0.3)
        send(peer, f'{family} {socket.SOCK_DGRAM} {target} 53')
        assert line(peer) == 'done'
        try:
            packet = listener.recv(32)
        except socket.timeout:
            return
        raise AssertionError(f'excluded UDP flow reached listener: {packet!r}')


def isolated(build):
    """Install fixture routes, start the daemon, and test listener selection."""
    peer = None
    daemon = None
    with tempfile.TemporaryDirectory(prefix='sx-networkd-transparent-') as directory:
        root = Path(directory)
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
            (root / 'main.cfg').write_text('''settings = {
                accept_tproxy = true; accept_redirect = false;
                plaintext_port = 18080; ssl_port = 18443;
                udp_port = 18053; dtls_port = 18444;
            };
            networking = { interfaces = ["proxy0"]; dtls_ports = [4444]; };
            ''')
            (root / 'startup.cfg').write_text('# Isolated fixture\n')
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'main.cfg'),
                '--startup', str(root / 'startup.cfg'), '--output', str(root / 'config.cftar'))
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier, \
                    (root / 'daemon.log').open('w+') as log:
                notifier.bind(str(root / 'notify'))
                notifier.settimeout(5)
                daemon = subprocess.Popen([build / 'smithproxy-networkd', root / 'config.cftar',
                                           root / 'control'], stdout=log, stderr=log,
                                          env={**os.environ, 'NOTIFY_SOCKET': str(root / 'notify')})
                try:
                    assert b'READY=1' in notifier.recv(1024)
                    for family, target in ((socket.AF_INET, '198.51.100.10'),
                                           (socket.AF_INET6, '2001:db8:2::10')):
                        for transport, destination_port, listener_port in (
                                (socket.SOCK_STREAM, 80, 18080),
                                (socket.SOCK_STREAM, 443, 18443),
                                (socket.SOCK_STREAM, 23456, 18080),
                                (socket.SOCK_DGRAM, 53, 18053),
                                (socket.SOCK_DGRAM, 4444, 18444)):
                            probe(peer, family, target, transport, destination_port, listener_port)
                    def control(command):
                        run(str(build / 'smithproxy-networkd'), command, str(root / 'control'))

                    for family, target in ((socket.AF_INET, '198.51.100.10'),
                                           (socket.AF_INET6, '2001:db8:2::10')):
                        probe(peer, family, target, socket.SOCK_STREAM, 80, 18080,
                              pause=lambda: control('--pause'))
                        no_udp_delivery(peer, family, target, 18053)
                        control('--resume')
                        probe(peer, family, target, socket.SOCK_DGRAM, 53, 18053)
                    print('PASS pause blocks new UDP while established TCP survives; resume restores delivery')

                    original = (root / 'main.cfg').read_text()
                    def tenant(ranges):
                        # Publish a new archive atomically, then await the reload ACK.
                        (root / 'main.cfg').write_text(original.replace('dtls_ports = [4444];',
                            'dtls_ports = [4444]; tenant_index=3; tenant_ranges=['+ranges+'];'))
                        run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'main.cfg'),
                            '--startup', str(root / 'startup.cfg'), '--output', str(root / 'pending'))
                        (root / 'pending').replace(root / 'config.cftar')
                        control('--reload')

                    tenant('"192.0.2.0/24", "2001:db8:1::/64"')
                    for family, target in ((socket.AF_INET, '198.51.100.10'),
                                           (socket.AF_INET6, '2001:db8:2::10')):
                        probe(peer, family, target, socket.SOCK_STREAM, 443, 18446)
                        probe(peer, family, target, socket.SOCK_DGRAM, 53, 18056)
                    tenant('"203.0.113.0/24", "2001:db8:99::/64"')
                    no_udp_delivery(peer, socket.AF_INET, '198.51.100.10', 18056)
                    no_udp_delivery(peer, socket.AF_INET6, '2001:db8:2::10', 18056)
                    print('PASS tenant ranges and listener offsets over real IPv4/IPv6 ingress')
                finally:
                    stop(daemon)
                    daemon = None
                    log.seek(0)
                    print(log.read(), end='')
        finally:
            stop(daemon)
            stop(peer)


def main():
    if sys.argv[1:] == ['--client']:
        client()
        return
    build = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 2:
        original = os.readlink('/proc/self/ns/net')
        result = subprocess.run(['unshare', '--user', '--map-root-user', '--net',
                                 sys.executable, __file__, str(build), '--isolated', original])
        raise SystemExit(result.returncode)
    if (len(sys.argv) != 4 or sys.argv[2] != '--isolated'
            or os.readlink('/proc/self/ns/net') == sys.argv[3]):
        raise SystemExit('A fresh network namespace is required')
    isolated(build)


if __name__ == '__main__':
    main()
