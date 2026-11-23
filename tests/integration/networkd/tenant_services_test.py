#!/usr/bin/env python3
"""Exercise host/tenant ownership with real nftables, routing and veth traffic.

All mutations happen after entering a fresh user/network namespace. Systemd
units are checked separately; process tests never activate host services.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from transparent_test import run, line, send, probe, stop, no_udp_delivery


def isolated(build):
    """Default shutdown must leave host prerequisites and named traffic intact."""
    run('ip', 'link', 'set', 'lo', 'up')
    peer = None
    processes = {}
    logs = []
    with tempfile.TemporaryDirectory(prefix='networkd-tenants-') as directory:
        root = Path(directory)
        (root / 'startup').write_text('# isolated fixture\n')
        (root / 'smithproxy.tenants.cfg').write_text(
            '3;blue;192.0.2.0/24;2001:db8:1::/64\n'
            '7;green;203.0.113.0/24;2001:db8:3::/64\n')

        def archive(name='', extra='', tproxy=True):
            config = ('settings={accept_tproxy='+str(tproxy).lower()+';accept_redirect=false;'
                      'plaintext_port=18080;ssl_port=18443;udp_port=18053;dtls_port=18444;quic_workers=1;};'
                      'networking={interfaces=["proxy0"];'+extra+'};')
            (root / 'config').write_text(config)
            target = root / ('smithproxy' + ('.'+name if name else '') + '.cftar')
            run(str(build / 'smithproxy-cftar'), 'create', '--config', str(root / 'config'),
                '--startup', str(root / 'startup'), '--output', str(root / 'pending'))
            (root / 'pending').replace(target)

        def control(name, command, success=True):
            result = subprocess.run([build / 'smithproxy-networkd', command, root / (name+'.sock')],
                                    capture_output=True, text=True, timeout=5)
            assert (result.returncode == 0) == success, result.stderr
            return result

        def start(name, success=True):
            notify_path = root / (name+'.notify')
            log = (root / (name+'.log')).open('w+')
            logs.append(log)
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.bind(str(notify_path)); notify.settimeout(5)
                arguments = ['--host', str(root / 'smithproxy.cftar')] if name == 'host' else ['--tenant', name, str(root)]
                p = subprocess.Popen([str(build / 'smithproxy-networkd'), *arguments, str(root / (name+'.sock'))],
                                     stdout=log, stderr=log,
                                     env={**os.environ, 'NOTIFY_SOCKET': str(notify_path)})
                try:
                    if success:
                        assert b'READY=1' in notify.recv(1024)
                        processes[name] = p
                    else:
                        assert p.wait(timeout=5) != 0, 'invalid configuration admitted'
                except Exception:
                    stop(p); log.seek(0)
                    raise AssertionError(log.read())
                finally:
                    notify_path.unlink()
                return p

        def halt(name):
            p = processes.pop(name)
            stop(p)
            assert p.returncode == 0

        def routing():
            return [run('ip', family, 'route', 'show', 'table', '100') for family in ('-4','-6')]

        def traffic():
            for family, target in ((socket.AF_INET,'198.51.100.10'),
                                   (socket.AF_INET6,'2001:db8:2::10')):
                probe(peer, family, target, socket.SOCK_STREAM, 80, 18083)
                probe(peer, family, target, socket.SOCK_DGRAM, 53, 18056)
                probe(peer, family, target, socket.SOCK_DGRAM, 443, 446)

        try:
            # A separate namespace supplies genuine ingress, not locally generated packets.
            script = Path(__file__).with_name('transparent_test.py')
            peer = subprocess.Popen(['unshare','--net',sys.executable,str(script),'--client'],
                                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
            pid = int(line(peer))
            run('ip','link','add','proxy0','type','veth','peer','name','client0')
            run('ip','link','set','client0','netns',str(pid))
            run('ip','link','set','proxy0','up')
            run('ip','addr','add','192.0.2.1/24','dev','proxy0')
            run('ip','-6','addr','add','2001:db8:1::1/64','dev','proxy0','nodad')
            send(peer,'start'); assert line(peer)=='ready'
            archive(); archive('blue'); archive('green')
            hashes = {p:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.glob('*.cftar')}
            start('blue',False)
            assert 'smithproxy_networkd' not in run('nft','list','ruleset')
            start('host')
            assert 'smithproxy_networkd' not in run('nft','list','ruleset'), 'host published tenant rules'
            start('default'); start('blue'); start('green')
            control('host','--pause',False)
            traffic()
            baseline_routes = routing()
            baseline_rules = run('ip','rule','show')
            rules = json.loads(run('nft','-j','list','table','inet','smithproxy_networkd_t3'))
            for _ in range(3):
                for name in ('default','blue','green'):
                    control(name,'--reload'); control(name,'--check')
            assert json.loads(run('nft','-j','list','table','inet','smithproxy_networkd_t3')) == rules, 'peer priorities churned'
            halt('default')
            assert routing()==baseline_routes and run('ip','rule','show')==baseline_rules
            control('blue','--check'); control('green','--check'); traffic()
            print('PASS default stop preserves host routes, sibling rules and IPv4/IPv6 TCP/UDP/QUIC delivery',flush=True)
            start('default'); traffic()
            halt('blue')
            # Default never takes over a registered tenant just because its daemon stopped.
            no_udp_delivery(peer,socket.AF_INET,'198.51.100.10',18053)
            no_udp_delivery(peer,socket.AF_INET6,'2001:db8:2::10',18053)
            start('blue'); traffic()
            assert all(hashlib.sha256(p.read_bytes()).hexdigest()==digest for p,digest in hashes.items())
            print('PASS restart isolation, stable hook priorities, no archive writes and no default takeover',flush=True)

            # Failed tenant reload/start cannot roll back shared prerequisites.
            archive('blue','mark=2;mask=3;')
            control('blue','--reload',False); traffic()
            halt('blue'); start('blue',False)
            assert routing()==baseline_routes
            archive('blue'); start('blue')
            # Simulate prerequisite drift: only the host is allowed to repair it.
            run('ip','-6','route','del','local','default','dev','lo','table','100')
            control('blue','--reload',False)
            control('host','--reload'); control('blue','--check'); traffic()
            print('PASS conflicting tenant policy rejected; only host repairs shared route drift',flush=True)
            for name in ('default','blue','green'): halt(name)
            assert routing()==baseline_routes, 'last tenant removed shared state'
            control('host','--check')
            halt('host')
            for family in ('-4','-6'):
                result=subprocess.run(['ip',family,'route','show','table','100'],capture_output=True,text=True)
                assert not result.stdout.strip(), 'host-owned routes leaked on clean stop'
            # Host must prepare prerequisites even when the default proxy is CONNECT-only.
            archive(tproxy=False)
            start('host'); start('blue'); traffic()
            halt('blue'); halt('host')
            print('PASS host outlives all tenants and ignores default proxy accept_tproxy setting',flush=True)
        finally:
            for name in list(processes)[::-1]:
                stop(processes.pop(name))
            stop(peer)
            for log in logs:
                log.seek(0)
                diagnostic=log.read()
                if diagnostic: print(diagnostic,end='')
                log.close()


if __name__=='__main__':
    build=Path(sys.argv[1]).resolve()
    if len(sys.argv)==2:
        original=os.readlink('/proc/self/ns/net')
        raise SystemExit(subprocess.call(['unshare','--user','--map-root-user','--net',sys.executable,
                                         __file__,str(build),'--isolated',original]))
    if len(sys.argv)!=4 or sys.argv[2]!='--isolated' or os.readlink('/proc/self/ns/net')==sys.argv[3]:
        raise SystemExit('fresh network namespace required')
    isolated(build)
