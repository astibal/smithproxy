#!/usr/bin/env python3
"""Cross-product migration/real-packet matrix, confined to fresh network namespaces."""
from broker_fixture import broker
import itertools
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time
from transparent_test import run, line, send, stop, listener_socket


def client():
    print(os.getpid(), flush=True)
    sys.stdin.readline()
    for args in [('link','set','lo','up'), ('link','set','client0','up'),
                 ('addr','add','192.0.2.2/24','dev','client0'),
                 ('-6','addr','add','2001:db8:1::2/64','dev','client0','nodad'),
                 ('route','add','default','via','192.0.2.1'),
                 ('-6','route','add','default','via','2001:db8:1::1')]:
        run('ip', *args)
    print('ready', flush=True)
    for request in sys.stdin:
        family, transport, target, port = request.split()
        try:
            with socket.socket(int(family), int(transport)) as stream:
                stream.settimeout(.4)
                stream.connect((target, int(port)))
                stream.sendall(b'matrix')
                if int(transport) == socket.SOCK_STREAM:
                    assert stream.recv(3) == b'ack'
            print('sent', flush=True)
        except OSError:
            print('blocked', flush=True)


def probe(peer, family, transport, target, port, listener_port, expected):
    with listener_socket(transport, listener_port) as listener:
        send(peer, f'{family} {transport} {target} {port}')
        ready = bool(select.select([listener], [], [], 2 if expected else .5)[0])
        assert ready == expected, (family, transport, port, listener_port, expected, ready)
        if ready:
            if transport == socket.SOCK_STREAM:
                stream, _ = listener.accept()
                with stream:
                    assert stream.recv(6) == b'matrix'
                    stream.sendall(b'ack')
            else:
                assert listener.recv(6) == b'matrix'
        result = line(peer)
        if expected:
            assert result == 'sent', result


def isolated(build, report):
    rows = []
    route_change = os.environ.get('NETWORKD_MATRIX_ROUTE_CHANGE') == '1'
    peer = None
    with tempfile.TemporaryDirectory(prefix='networkd-matrix-') as directory:
        root = Path(directory)
        def archive(name, startup):
            (root/'main').write_text('settings={accept_redirect=false;plaintext_port=18080;'
                'ssl_port=18443;udp_port=18053;dtls_port=18444;};')
            (root/'startup').write_text(startup)
            pending = root/'pending'
            run(str(build/'smithproxy-cftar'),'create','--config',str(root/'main'),
                '--startup',str(root/'startup'),'--output',str(pending))
            run(str(build/'smithproxy-network-config'),'--migrate-config',str(pending))
            pending.replace(root/name)
            # Recovery belongs to the temporary input, not the active daemon generation.
            (root/'pending.previous.bak.cftar').unlink()

        try:
            run('ip','link','set','lo','up')
            peer = subprocess.Popen(['unshare','--net',sys.executable,__file__,'--client'],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
            pid = line(peer)
            for args in [('link','add','proxy0','type','veth','peer','name','client0'),
                         ('link','set','client0','netns',pid),('link','set','proxy0','up'),
                         ('addr','add','192.0.2.1/24','dev','proxy0'),
                         ('-6','addr','add','2001:db8:1::1/64','dev','proxy0','nodad'),
                         ('link','add','uplink0','type','dummy'),('link','set','uplink0','up'),
                         ('addr','add','203.0.113.1/24','dev','uplink0'),
                         ('-6','addr','add','2001:db8:3::1/64','dev','uplink0','nodad'),
                         ('route','add','default','dev','uplink0'),
                         ('-6','route','add','default','dev','uplink0')]:
                run('ip',*args)
            send(peer,'start'); assert line(peer)=='ready'
            base = ('SMITH_TCP_TPROXY=18080\nSMITH_TLS_TPROXY=18443\n'
                    'SMITH_UDP_TPROXY=18053\nSMITH_DTLS_TPROXY=18444\n')
            combinations = itertools.product(
                ['*', '-', '+', 'proxy0'] if route_change else [None, '*', '-', '+', 'proxy0', 'uplink0'],
                [0] if route_change else [0, 1],
                [0] if route_change else [0, 1], [False] if route_change else [False, True])
            for selector, tcp_all, udp_all, extras in combinations:
                case = dict(selector=selector,tcp_all=tcp_all,udp_all=udp_all,extras=extras)
                startup = base + f'SMITH_TCP_PORTS_ALL={tcp_all}\nSMITH_UDP_PORTS_ALL={udp_all}\n'
                if selector is not None: startup += f"SMITH_INTERFACE='{selector}'\n"
                if extras: startup += "SMITH_TCP_PORTS='80 18081'\nSMITH_UDP_PORTS='53 18054'\nSMITH_DTLS_PORTS='4444'\n"
                archive('smithproxy.cftar', startup)
                if route_change:
                    run('ip', 'route', 'replace', 'default', 'dev', 'uplink0')
                    run('ip', '-6', 'route', 'replace', 'default', 'dev', 'uplink0')
                with broker(build, root/'smithproxy.cftar'):
                    selected = selector not in ('+','uplink0')
                    if route_change:
                        # Change topology after READY: the monitor must rebuild selection.
                        run('ip', 'route', 'replace', 'default', 'dev', 'proxy0')
                        run('ip', '-6', 'route', 'replace', 'default', 'dev', 'proxy0')
                        time.sleep(1.1)
                        selected = selector not in (None, '-', 'uplink0')
                        case['route_changed_after_ready'] = True
                    for family,target in ((socket.AF_INET,'198.51.100.10'),(socket.AF_INET6,'2001:db8:2::10')):
                        for transport,port,listener,enabled in [
                            (socket.SOCK_STREAM,80,18080,True),
                            (socket.SOCK_STREAM,443,18443,True),
                            (socket.SOCK_STREAM,18081,18080,extras or tcp_all),
                            (socket.SOCK_STREAM,23456,18080,tcp_all),
                            (socket.SOCK_DGRAM,53,18053,True),
                            (socket.SOCK_DGRAM,18054,18053,extras or udp_all),
                            (socket.SOCK_DGRAM,23457,18053,udp_all),
                            (socket.SOCK_DGRAM,4444,18444 if extras else 18053,extras or udp_all)]:
                            probe(peer,family,transport,target,port,listener,bool(selected and enabled))
                    case['status']='PASS'; rows.append(case)
                    print(json.dumps(case),flush=True)
                    Path(report).write_text(json.dumps(rows,indent=2))
            print(f'PASS {len(rows)} migration/traffic combinations, {len(rows)*16} packet probes',flush=True)
        finally:
            stop(peer)


if __name__ == '__main__':
    if sys.argv[1:] == ['--client']:
        client()
    elif len(sys.argv)==3:
        build, report = map(lambda p:str(Path(p).resolve()),sys.argv[1:])
        raise SystemExit(subprocess.run(['unshare','--user','--map-root-user','--net',
            sys.executable,__file__,build,report,'--isolated',os.readlink('/proc/self/ns/net')]).returncode)
    elif len(sys.argv)==5 and sys.argv[3]=='--isolated' and os.readlink('/proc/self/ns/net')!=sys.argv[4]:
        isolated(Path(sys.argv[1]),sys.argv[2])
    else:
        raise SystemExit('Usage: migration_matrix_test.py BUILD REPORT_JSON (isolated namespaces only)')
