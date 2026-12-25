#!/usr/bin/env python3
import json
import re
import struct
"""Exercise Networkd-generated TPROXY rules across real veth ingress.

Creates isolated user/network namespaces before changing network. Networkd installs policy
routes and sysctls inside the fixture; host network is never changed.
The listeners emulate proxy sockets, not the complete Smithproxy application.
"""
from archive_fixture import separate_network
from broker_fixture import broker, request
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
    """Bound child coordination so failed network cannot hang the test."""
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


def connect_peer(name):
    '''Create a fresh ingress link and client namespace.'''
    peer = None
    try:
        peer = subprocess.Popen(['unshare', '--net', sys.executable, __file__, '--client'],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        pid = int(line(peer))
        run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'client0')
        run('ip', 'link', 'set', 'client0', 'netns', str(pid))
        run('ip', 'link', 'set', name, 'up')
        run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', name)
        run('ip', '-6', 'addr', 'add', '2001:db8:1::1/64', 'dev', name, 'nodad')
        send(peer, 'start')
        assert line(peer) == 'ready'
        return peer
    except Exception:
        stop(peer)
        raise


def isolated(build):
    """Install fixture routes, start the daemon, and test listener selection."""
    peer = None
    with tempfile.TemporaryDirectory(prefix='sx-networkd-transparent-') as directory:
        root = Path(directory)
        try:
            run('ip', 'link', 'set', 'lo', 'up')
            peer = connect_peer('proxy0')
            (root / 'main.cfg').write_text('''settings = {
                accept_tproxy = true; accept_redirect = false;
                plaintext_port = 18080; ssl_port = 18443;
                udp_port = 18053; dtls_port = 18444;
            };
            network = { interfaces = ["proxy0"]; dtls_ports = [4444]; };
            ''')
            # Exercise the actual legacy-to-network.cfg migration before traffic.
            (root / 'legacy-main.cfg').write_text((root / 'main.cfg').read_text().replace(
                'network = { interfaces = ["proxy0"]; dtls_ports = [4444]; };', ''))
            (root / 'startup.cfg').write_text(
                "SMITH_INTERFACE='proxy0 ut+'\nSMITH_DTLS_PORTS='4444'\n"
                "SMITH_TCP_TPROXY=18080\nSMITH_TLS_TPROXY=18443\n"
                "SMITH_UDP_TPROXY=18053\nSMITH_DTLS_TPROXY=18444\n")
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'legacy-main.cfg'),
                '--startup', str(root / 'startup.cfg'), '--output', str(root / 'config.cftar'))
            run(str(build / 'smithproxy-network-config'), '--migrate-config', str(root / 'config.cftar'))
            with broker(build, root / 'config.cftar') as channel:
                for family, target in ((socket.AF_INET, '198.51.100.10'),
                                       (socket.AF_INET6, '2001:db8:2::10')):
                    for transport, destination_port, listener_port in (
                            (socket.SOCK_STREAM, 80, 18080),
                            (socket.SOCK_STREAM, 443, 18443),
                            (socket.SOCK_STREAM, 23456, 18080),
                            (socket.SOCK_DGRAM, 53, 18053),
                            (socket.SOCK_DGRAM, 4444, 18444)):
                        probe(peer, family, target, transport, destination_port, listener_port)
                # Read chain-only JSON to avoid Noble's table flag serializer.
                live = json.loads(subprocess.check_output(
                    ['nft', '-j', 'list', 'chain', 'inet', 'smithproxy_networkd', 'prerouting']))
                counts = [expr['counter']['packets'] for item in live['nftables'] if 'rule' in item
                          for expr in item['rule']['expr'] if 'counter' in expr]
                assert counts and any(value > 0 for value in counts), counts
                assert request(channel, 5) == 0, 'packet counts caused false rule drift'
                print('PASS live rule packet counters and stable drift check after traffic')

                def rules_report(operation):
                    assert request(channel, operation) == 0
                    size, = struct.unpack('!I', channel.recv(4))
                    assert 0 < size <= 512 * 1024
                    data = bytearray()
                    while len(data) < size:
                        part = channel.recv(32768)
                        assert part
                        data.extend(part)
                    return data.decode()

                plain = rules_report(101)
                counted = rules_report(112)
                assert 'counter packets' not in plain and ' bytes ' not in plain
                assert re.search(r'counter packets [1-9][0-9]* bytes [1-9][0-9]*', counted), counted
                # Reading counters must not reset them or alter subsequent output flags.
                assert rules_report(101) == plain
                assert request(channel, 5) == 0
                print('PASS separate clean rules and nonzero counter report after traffic')

                def control(command):
                    assert request(channel, {'--pause': 6, '--resume': 7}[command]) == 0

                for family, target in ((socket.AF_INET, '198.51.100.10'),
                                       (socket.AF_INET6, '2001:db8:2::10')):
                    probe(peer, family, target, socket.SOCK_STREAM, 80, 18080,
                          pause=lambda: control('--pause'))
                    no_udp_delivery(peer, family, target, 18053)
                    control('--resume')
                    probe(peer, family, target, socket.SOCK_DGRAM, 53, 18053)
                print('PASS pause blocks new UDP while established TCP survives; resume restores delivery')

                # Keep the broker and its configuration alive across link replacement.
                for name in ('ut2s', 'other0', 'ut2s', 'ut2_1s'):
                    stop(peer)
                    peer = None
                    peer = connect_peer(name)
                    if name == 'other0':
                        no_udp_delivery(peer, socket.AF_INET, '198.51.100.10', 18053)
                    else:
                        probe(peer, socket.AF_INET, '198.51.100.10', socket.SOCK_DGRAM, 53, 18053)
                print('PASS dynamic tunnel creation, exclusion and recreation without reload')

        finally:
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
