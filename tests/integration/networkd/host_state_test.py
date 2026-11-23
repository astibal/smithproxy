#!/usr/bin/env python3
"""Test Networkd host prerequisites, conflicts and lifecycle in a fresh namespace."""
import os
from pathlib import Path
import socket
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

        def archive(extra=''):
            (root / 'config').write_text('settings={accept_tproxy=true;accept_redirect=false;};'
                'networking={interfaces=["*"];'+extra+'};')
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'config'),
                '--startup', str(root / 'startup'), '--output', str(root / 'pending'))
            (root / 'pending').replace(root / 'config.cftar')

        def control(command, success=True):
            return run(str(build / 'smithproxy-networkd'), command, str(root / 'control'), success=success)

        def routes(family):
            return run('ip', family, 'route', 'show', 'table', '100', success=False).stdout

        def start(expect_success=True):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.bind(str(root / 'notify'))
                notify.settimeout(3)
                process = subprocess.Popen([build / 'smithproxy-networkd', root / 'config.cftar',
                    root / 'control'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env={**os.environ, 'NOTIFY_SOCKET': str(root / 'notify')})
                try:
                    if expect_success:
                        try:
                            assert b'READY=1' in notify.recv(1024)
                        except Exception:
                            process.terminate()
                            raise AssertionError(process.communicate(timeout=3)[1])
                    else:
                        _, error = process.communicate(timeout=3)
                        assert process.returncode != 0, 'conflicting state accepted'
                        print('expected rejection:', error.strip())
                finally:
                    (root / 'notify').unlink()
                return process

        def stop(process):
            process.terminate()
            _, error = process.communicate(timeout=5)
            assert process.returncode == 0, error
            assert not error, error

        archive()
        process = start()
        try:
            for family in ('-4', '-6'):
                assert 'local default dev lo' in routes(family)
            for name, expected in [('ipv4/ip_forward', 1), ('ipv4/ip_nonlocal_bind', 1),
                                   ('ipv6/conf/all/forwarding', 1), ('ipv6/ip_nonlocal_bind', 1),
                                   ('ipv4/tcp_syn_retries', 3)]:
                assert int(Path('/proc/sys/net', name).read_text()) == expected
            control('--check')
            control('--pause')
            rules = run('nft', 'list', 'table', 'inet', 'smithproxy_networkd').stdout
            assert 'socket transparent' in rules and 'tproxy to' not in rules
            control('--reload')
            assert 'tproxy to' not in run('nft', 'list', 'table', 'inet', 'smithproxy_networkd').stdout
            control('--resume')
            # Removing a prerequisite is detectable; reload repairs only the missing entry.
            run('ip', '-6', 'route', 'del', 'local', 'default', 'dev', 'lo', 'table', '100')
            assert control('--check', success=False).returncode != 0
            control('--reload')
            control('--check')
            archive('mark=2;mask=3;')
            assert control('--reload', success=False).returncode != 0
            control('--check')
        finally:
            stop(process)
        assert not routes('-4') and not routes('-6'), 'owned routes leaked'
        for family in ('-4', '-6'):
            assert '10000:' not in run('ip', family, 'rule', 'show').stdout
        print('PASS managed routes, sysctls, check, pause/resume, repair, cleanup')

        archive()
        # A conflict in the second family must be detected before any first-family mutation.
        run('ip', '-6', 'route', 'add', 'blackhole', '2001:db8::/32', 'table', '100')
        start(False)
        assert not routes('-4') and 'blackhole' in routes('-6')
        run('ip', '-6', 'route', 'del', 'blackhole', '2001:db8::/32', 'table', '100')
        run('ip', 'rule', 'add', 'priority', '10000', 'from', '192.0.2.0/24', 'table', '100')
        start(False)
        assert '192.0.2.0/24' in run('ip', 'rule', 'show').stdout
        assert not routes('-4') and not routes('-6')
        run('ip', 'rule', 'del', 'priority', '10000', 'from', '192.0.2.0/24', 'table', '100')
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

        for family in ('-4', '-6'):
            run('ip', family, 'route', 'add', 'local', 'default', 'dev', 'lo', 'table', '100')
            run('ip', family, 'rule', 'add', 'priority', '10000', 'fwmark', '1/1', 'lookup', '100')
        process = start()
        try:
            control('--check')
        finally:
            stop(process)
        assert routes('-4') and routes('-6'), 'borrowed routes removed'
        for family in ('-4', '-6'):
            assert '10000:' in run('ip', family, 'rule', 'show').stdout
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
