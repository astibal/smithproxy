#!/usr/bin/env python3
"""Test Networkd host prerequisites, conflicts and lifecycle in a fresh namespace."""
from service_validation_test import spawn, request
import os
from pathlib import Path
import socket
import struct
import time
import subprocess
import sys
import tempfile


def run(*args, success=True):
    result = subprocess.run(args, text=True, capture_output=True, timeout=10)
    if success and result.returncode:
        raise AssertionError(f'{args}: {result.stderr}')
    return result


def isolated(build):
    run('ip', 'link', 'set', 'lo', 'up')
    with tempfile.TemporaryDirectory(prefix='networkd-host-') as directory:
        root = Path(directory)
        (root / 'startup').write_text('# fixture\n')

        channel = None
        docs = ()

        def archive(extra=''):
            nonlocal docs
            docs = (b'settings={accept_tproxy=true;accept_redirect=false;};',
                    ('network={enabled=true;interfaces=["*"];'+extra+'};').encode())

        def control(command, success=True):
            op = {'--check': 5, '--pause': 6, '--resume': 7, '--reload': 4}[command]
            status = request(channel, op, *(docs if op == 4 else ()))
            assert (status == 0) == success, (command, status)
            return status

        def report(op):
            assert request(channel, op) == 0
            size, = struct.unpack('!I', channel.recv(4))
            assert 0 < size <= 512 * 1024
            data = bytearray()
            while len(data) < size:
                part = channel.recv(32768)
                assert part
                data.extend(part)
            return data.decode()

        def routes(family):
            return run('ip', family, 'route', 'show', 'table', '100', success=False).stdout

        def start(expect_success=True):
            nonlocal channel
            channel, process = spawn(build / 'smithproxy-networkd')
            control('--reload', expect_success)
            if not expect_success:
                stop(process)
            return process

        def stop(process):
            channel.close()
            assert process.wait(timeout=5) == 0

        # Reproduce H2's two independent high-bit selectors at a shared priority.
        tunnels = [('0x20000', '10002'), ('0x1020000', '10258')]
        for mark, table in tunnels:
            run('ip', '-4', 'route', 'add', 'default', 'dev', 'lo', 'table', table)
            run('ip', '-4', 'rule', 'add', 'priority', '29800', 'fwmark',
                mark + '/0xffff0000', 'lookup', table)
        baseline = run('ip', '-4', 'rule', 'show').stdout

        archive()
        process = start()
        try:
            for family in ('-4', '-6'):
                assert 'local default dev lo' in routes(family)
                policy = run('ip', family, 'rule', 'show').stdout.splitlines()
                assert any(line.startswith('29100:') and 'fwmark 0x1/0x1 lookup 100' in line
                           for line in policy), policy
            # TunTom alone selects its own table. The low TPROXY bit takes precedence.
            for mark, table in tunnels:
                for bit, expected_table in [(0, table), (1, '100')]:
                    combined = hex(int(mark, 16) | bit)
                    route = run('ip', '-4', 'route', 'get', '198.51.100.1', 'mark', combined).stdout
                    assert ('table ' + expected_table + ' ') in route, route
            for name, expected in [('ipv4/ip_forward', 1), ('ipv4/ip_nonlocal_bind', 1),
                                   ('ipv6/conf/all/forwarding', 1), ('ipv6/ip_nonlocal_bind', 1),
                                   ('ipv4/tcp_syn_retries', 3)]:
                assert int(Path('/proc/sys/net', name).read_text()) == expected
            control('--check')
            # Enable tracing only on the private diagnostic endpoint.
            assert report(120) == '\n'
            control('--reload')
            trace = report(120)
            assert 'routing\tIPv4 policy rule: already present' in trace, trace
            assert 'nft\trules unchanged' in trace, trace
            run('ip', 'link', 'add', 'sxdiag0', 'type', 'dummy')
            run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'sxdiag0')
            run('ip', 'link', 'set', 'sxdiag0', 'up')
            for _ in range(40):
                time.sleep(.1)
                trace += report(120)
                if 'transaction committed in' in trace: break
            assert 'RTM_NEWLINK sxdiag0' in trace, trace
            assert 'selected sxdiag0' in trace and 'transaction committed in' in trace, trace
            assert report(121) == '\n'
            run('ip', 'link', 'del', 'sxdiag0')
            print('PASS worker debug, route reuse, topology change, transaction timing and disable')
            assert 'owned' in report(105)
            assert 'IPv6 rule priority 29100' in report(106)
            assert 'possible overlap' in report(107)
            assert 'conflict' not in report(108)
            assert 'net/ipv4/ip_forward' in report(109)
            assert 'Sysctls: OK' in report(110)
            run('ip', '-4', 'rule', 'add', 'priority', '29100', 'fwmark', '2', 'lookup', '10002')
            assert '+ conflict:' in report(108)
            run('ip', '-4', 'rule', 'del', 'priority', '29100', 'fwmark', '2', 'lookup', '10002')
            assert 'conflict' not in report(108)
            control('--pause')
            rules = run('nft', 'list', 'table', 'inet', 'smithproxy_networkd').stdout
            assert 'socket transparent' in rules and 'tproxy to' not in rules
            control('--reload')
            assert 'tproxy to' not in run('nft', 'list', 'table', 'inet', 'smithproxy_networkd').stdout
            control('--resume')
            # Removing a prerequisite is detectable; reload repairs only the missing entry.
            run('ip', '-6', 'route', 'del', 'local', 'default', 'dev', 'lo', 'table', '100')
            assert '- missing: IPv6 route' in report(108)
            assert not routes('-6')
            assert control('--check', success=False) != 0
            control('--reload')
            control('--check')
            archive('mark=2;mask=3;')
            assert control('--reload', success=False) != 0
            control('--check')
        finally:
            stop(process)
        assert not run('nft', 'list', 'tables').stdout.strip()
        assert not routes('-4') and not routes('-6'), 'owned routes leaked'
        for family in ('-4', '-6'):
            assert '29100:' not in run('ip', family, 'rule', 'show').stdout
        assert run('ip', '-4', 'rule', 'show').stdout == baseline
        print('PASS H2 policy routing coexistence and cleanup')
        print('PASS managed routes, sysctls, check, pause/resume, repair, cleanup')

        archive()
        docs = (docs[0], b'network={enabled=true;placement="after";interfaces=["enp1s0","enp2s0","ut+"];};')
        process = start()
        try:
            rules = run('nft', 'list', 'table', 'inet', 'smithproxy_networkd').stdout
            assert 'iifname "ut*"' in rules and 'iifname "enp1s0"' in rules
        finally:
            stop(process)
        print('PASS mixed interface names and tunnel prefix')
        archive()
        # A conflict in the second family must be detected before any first-family mutation.
        run('ip', '-6', 'route', 'add', 'blackhole', '2001:db8::/32', 'table', '100')
        start(False)
        assert not routes('-4') and 'blackhole' in routes('-6')
        run('ip', '-6', 'route', 'del', 'blackhole', '2001:db8::/32', 'table', '100')
        run('ip', 'rule', 'add', 'priority', '29100', 'from', '192.0.2.0/24', 'table', '100')
        start(False)
        assert '192.0.2.0/24' in run('ip', 'rule', 'show').stdout
        assert not routes('-4') and not routes('-6')
        run('ip', 'rule', 'del', 'priority', '29100', 'from', '192.0.2.0/24', 'table', '100')
        print('PASS foreign table and rule preservation')

        # Failing nftables commit must roll back freshly created policy routing.
        tracked = ['ipv4/ip_forward', 'ipv4/ip_nonlocal_bind',
                   'ipv6/conf/all/forwarding', 'ipv6/ip_nonlocal_bind']
        for key in tracked:
            Path('/proc/sys/net', key).write_text('0')
        Path('/proc/sys/net/ipv4/tcp_syn_retries').write_text('6')
        tracked.append('ipv4/tcp_syn_retries')
        previous = {key: Path('/proc/sys/net', key).read_text() for key in tracked}
        run('nft', 'add', 'table', 'inet', 'smithproxy_networkd')
        start(False)
        assert not routes('-4') and not routes('-6')
        run('nft', 'delete', 'table', 'inet', 'smithproxy_networkd')
        assert all(Path('/proc/sys/net', key).read_text() == value for key, value in previous.items())
        print('PASS routing and tracked sysctl rollback after firewall rejection')

        # Replacing an owned entry with an identical untagged one transfers
        # ownership to the operator. Never delete the replacement on shutdown.
        process = start()
        try:
            for family in ('-4', '-6'):
                run('ip', family, 'rule', 'del', 'priority', '29100')
                run('ip', family, 'rule', 'add', 'priority', '29100', 'fwmark', '1/1', 'lookup', '100')
                run('ip', family, 'route', 'replace', 'local', 'default', 'dev', 'lo',
                    'table', '100', 'proto', 'static')
        finally:
            stop(process)
        for family in ('-4', '-6'):
            assert '29100:' in run('ip', family, 'rule', 'show').stdout
            assert 'local default dev lo' in routes(family)
            run('ip', family, 'rule', 'del', 'priority', '29100')
            run('ip', family, 'route', 'del', 'local', 'default', 'dev', 'lo', 'table', '100')
        print('PASS administrator replacements survive shutdown')

        for family in ('-4', '-6'):
            run('ip', family, 'route', 'add', 'local', 'default', 'dev', 'lo', 'table', '100')
            run('ip', family, 'rule', 'add', 'priority', '29100', 'fwmark', '1/1', 'lookup', '100')
        process = start()
        try:
            control('--check')
        finally:
            stop(process)
        assert routes('-4') and routes('-6'), 'borrowed routes removed'
        for family in ('-4', '-6'):
            assert '29100:' in run('ip', family, 'rule', 'show').stdout
        print('PASS borrowed route/rule preservation')


def main():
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
