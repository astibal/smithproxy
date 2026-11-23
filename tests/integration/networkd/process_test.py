#!/usr/bin/env python3
"""Exercise real nftables only inside an isolated user/network namespace.

python3 process_test.py BUILD_DIRECTORY (creates its own isolated namespaces)
"""
import os
import sys
import subprocess
import tempfile
import time
import socket
import struct
import json
from pathlib import Path
build = Path(sys.argv[1]).resolve()
# Enter a fresh namespace before any firewall operation; compare it to our parent.
if len(sys.argv) == 2:
    parent_namespace = os.readlink('/proc/self/ns/net')
    result = subprocess.run(['unshare', '--user', '--map-root-user', '--net',
                             sys.executable, __file__, str(build), '--isolated', parent_namespace])
    raise SystemExit(result.returncode)
if len(sys.argv) != 4 or sys.argv[2] != '--isolated' or os.readlink('/proc/self/ns/net') == sys.argv[3]:
    raise SystemExit('Integration test requires a fresh network namespace')
subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
root = Path(tempfile.mkdtemp(prefix='sx-networkd-'))
(root / 'main.cfg').write_text('settings={accept_tproxy=true;accept_redirect=true;};networking={interfaces=["*"];};')
(root / 'startup.cfg').write_text('# Networkd integration fixture\n')
subprocess.run([build / 'smithproxy-cftar', 'create', '--config', root / 'main.cfg', '--startup', root / 'startup.cfg', '--output', root / 'config.cftar'], check=True)
log = open(root / 'daemon.log', 'w+')
notifier = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
notifier.bind(str(root / 'notify.sock'))
notifier.settimeout(3)
daemon_env = {**os.environ, 'NOTIFY_SOCKET': str(root / 'notify.sock')}
p = subprocess.Popen([build / 'smithproxy-networkd', root / 'config.cftar', root / 'control.sock'], stdout=log, stderr=log, env=daemon_env)
try:
    for i in range(100):
        if p.poll() is not None:
            raise RuntimeError('daemon exited')
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            sock.settimeout(2)
            sock.connect(str(root / 'control.sock'))
            break
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(0.05)
    else:
        raise RuntimeError('socket not ready')

    def request(op, src=None, dst=None, port=443):
        """Exchange one correlated wire record and return the daemon status."""
        if src is None:
            payload = (0, 0, 0, 0, 0, 0, b'\x00' * 16, b'\x00' * 16)
        else:
            payload = (4, 6, 1, 12345, port, 60000 if op == 10001 else 0, socket.inet_aton(src) + b'\x00' * 12, socket.inet_aton(dst) + b'\x00' * 12)
        sock.send(struct.pack('!IHHIBBHHHI16s16s', 0x53584E44, 1, op, 42, *payload))
        response = sock.recv(1024)
        assert len(response) == 144
        magic, version, status, rid = struct.unpack('!IHHI', response[:12])
        assert (magic, version, rid) == (0x53584E44, 1, 42)
        return (status, response[16:].split(b'\x00')[0])
    assert b'READY=1' in notifier.recv(1024)
    subprocess.run(['nft', 'list', 'table', 'inet', 'smithproxy_networkd'], check=True, stdout=subprocess.DEVNULL)
    assert request(3)[0] == 0
    print('ping OK', flush=True)

    def ip(*args):
        """Configure virtual interfaces within the isolated test namespace."""
        subprocess.run(['ip', *args], check=True)
    ip('link', 'add', 'wire0', 'type', 'veth', 'peer', 'name', 'wire1')
    ip('link', 'set', 'wire0', 'up')
    ip('link', 'set', 'wire1', 'up')
    ip('addr', 'add', '192.0.2.254/24', 'dev', 'wire0')
    ip('route', 'add', '198.51.100.0/24', 'dev', 'wire0')
    mac = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show', 'wire1']))[0]['address']
    ip('neigh', 'replace', '198.51.100.2', 'lladdr', mac, 'nud', 'permanent', 'dev', 'wire0')
    # A netlink address event must add interception for the newly selected interface.
    for _ in range(50):
        rules = subprocess.check_output(['nft', 'list', 'table', 'inet', 'smithproxy_networkd'], text=True)
        if 'iifname "wire0"' in rules:
            break
        time.sleep(0.05)
    else:
        raise AssertionError('topology change did not regenerate interception rules')

    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    capture.bind(('wire1', 0))
    capture.settimeout(0.2)
    output = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

    def send_teardown(flags):
        """Emit a valid TCP FIN or RST with nonlocal endpoints through OUTPUT."""
        source = socket.inet_aton('192.0.2.1')
        destination = socket.inet_aton('198.51.100.2')
        tcp = struct.pack('!HHIIBBHHH', 12345, 443, 1, 0, 80, flags, 1024, 0, 0)
        pseudo = source + destination + struct.pack('!BBH', 0, 6, len(tcp))
        total = sum(struct.unpack('!%dH' % ((len(pseudo) + len(tcp)) // 2), pseudo + tcp))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        tcp = tcp[:16] + struct.pack('!H', ~total & 65535) + tcp[18:]
        header = struct.pack('!BBHHHBBH4s4s', 69, 0, 40, 7, 0, 64, 6, 0, source, destination)
        try:
            output.sendto(header + tcp, ('198.51.100.2', 0))
        except PermissionError:
            pass

    def observed():
        """Check actual transmission on the peer, independently of send return values."""
        try:
            return capture.recv(4096)
        except socket.timeout:
            return None
    for flag in (1, 4):
        send_teardown(flag)
        assert observed() is not None, 'capture baseline missing'
    assert request(10001, '192.0.2.1', '198.51.100.2')[0] == 0
    for flag in (1, 4):
        send_teardown(flag)
        assert observed() is None, 'FIN/RST escaped after ACK'
    print('FIN and RST blocked after ACK', flush=True)
    data = json.loads(subprocess.check_output(['nft', '-j', 'list', 'set', 'inet', 'smithproxy_networkd_blackhole', 'blocked4']))
    print('committed set:', data, flush=True)
    assert request(10001, '127.0.0.1', '198.51.100.2')[0] != 0
    assert request(10001, '0.0.0.0', '198.51.100.2')[0] != 0
    def change_config(placement):
        """Replace the CFtar snapshot atomically, as a config writer would."""
        (root / 'main.cfg').write_text('settings={accept_tproxy=true;accept_redirect=true;};networking={interfaces=["*"];placement="' + placement + '";};')
        pending = root / 'pending.cftar'
        subprocess.run([build / 'smithproxy-cftar', 'create', '--config', root / 'main.cfg', '--startup', root / 'startup.cfg', '--output', pending], check=True)
        pending.replace(root / 'config.cftar')

    change_config('after')
    subprocess.run([build / 'smithproxy-networkd', '--reload', root / 'control.sock'], check=True)
    assert request(4)[0] == 0
    send_teardown(4)
    assert observed() is None, 'reload discarded blackhole'
    change_config('invalid')
    reload_result = subprocess.run([build / 'smithproxy-networkd', '--reload', root / 'control.sock'], capture_output=True)
    assert reload_result.returncode != 0
    assert request(4)[0] != 0
    send_teardown(4)
    assert observed() is None, 'failed reload discarded blackhole'
    change_config('after')
    ip('addr', 'add', '198.51.100.2/32', 'dev', 'wire1')
    assert request(10001, '192.0.2.1', '198.51.100.2')[0] != 0
    ip('addr', 'del', '198.51.100.2/32', 'dev', 'wire1')
    assert request(10002, '192.0.2.1', '198.51.100.2')[0] == 0
    send_teardown(4)
    assert observed() is not None, 'remove did not restore traffic'
    assert request(10001, '192.0.2.1', '198.51.100.2')[0] == 0
    sock.close()
    p.terminate()
    p.wait(timeout=5)
    p = subprocess.Popen([build / 'smithproxy-networkd', root / 'config.cftar', root / 'control.sock'], stdout=log, stderr=log, env=daemon_env)
    for i in range(100):
        assert p.poll() is None, 'restart failed'
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            sock.settimeout(2)
            sock.connect(str(root / 'control.sock'))
            break
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(0.05)
    else:
        raise RuntimeError('restart socket not ready')
    assert b'READY=1' in notifier.recv(1024)
    subprocess.run(['nft', 'list', 'table', 'inet', 'smithproxy_networkd'], check=True, stdout=subprocess.DEVNULL)
    assert request(3)[0] == 0
    data = json.loads(subprocess.check_output(['nft', '-j', 'list', 'set', 'inet', 'smithproxy_networkd_blackhole', 'blocked4']))
    assert len(next((item['set'] for item in data['nftables'] if 'set' in item))['elem']) == 2
    assert request(10002, '192.0.2.1', '198.51.100.2')[0] == 0
    print('ACK/FIN/RST/validation/reload/remove/restart OK', flush=True)
finally:
    p.terminate()
    p.wait(timeout=5)
    log.seek(0)
    print(log.read())
    print('fixture:', root)
