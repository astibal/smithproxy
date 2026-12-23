#!/usr/bin/env python3
"""Exercise literal legacy inputs and verify rejection leaves archives untouched."""
from pathlib import Path
import json
import subprocess
import sys
import tarfile
import tempfile

build = Path(sys.argv[1]).resolve()
report = Path(sys.argv[2])
cases = []


def case(name, startup, accepted, fragments=()):
    cases.append((name, startup, accepted, fragments))


case('empty-defaults', '', True, ('interfaces = ["-"]',))
case('comments-crlf', '# legacy\r\n\r\nSMITH_INTERFACE="*" # all\r\n', True,
     ('interfaces = ["*"]',))
case('last-assignment-wins', 'SMITH_TCP_PORTS_ALL=0\nSMITH_TCP_PORTS_ALL=1\n', True,
     ('tcp_all = true',))
case('explicit-interfaces', "SMITH_INTERFACE='eth0 eth1'", True,
     ('interfaces = ["eth0", "eth1"]',))
for key, output in [('TCP', 'tcp_ports'), ('TLS', 'tls_ports'), ('UDP', 'udp_ports'),
                    ('DTLS', 'dtls_ports')]:
    case(f'{key}-empty', f"SMITH_{key}_PORTS=''", True, (f'{output} = []',))
    case(f'{key}-boundaries', f"SMITH_{key}_PORTS='1 65535'", True,
         (f'{output} = [1, 65535]',))
    for invalid in ('0', '65536', '-1', '08', '1:10', 'http', '1,2', '999999999999999'):
        case(f'{key}-invalid-{invalid}', f"SMITH_{key}_PORTS='{invalid}'", False)
for key in ('SMITH_TCP_PORTS_ALL', 'SMITH_UDP_PORTS_ALL', 'SMITH_IPV6_UDP_BYPASS',
            'REDIRECT_EXEMPT_LAN', 'SMITH_RUN_SOCKS'):
    for invalid in ('2', '-1', 'true', ''):
        case(f'{key}-invalid-{invalid}', f"{key}='{invalid}'", False)
case('ipv6-bypass', 'SMITH_IPV6_UDP_BYPASS=1', True, ('ipv6_udp = false',))
case('ipv6-enabled', 'SMITH_IPV6_UDP_BYPASS=0', True, ('ipv6_udp = true',))
case('empty-interface', "SMITH_INTERFACE=''", False)
case('oversized-startup', ('# short comment\n' * 70000), False)
case('numeric-uids', "REDIRECT_EXEMPT_USERS='0 1000'", True,
     ('redirect_exempt_uids = [0, 1000]',))
case('named-uid', "REDIRECT_EXEMPT_USERS='root'", False)
case('absolute-redirect', 'REDIRECT_TCP_PORT=12345', True, ('redirect_tcp_port = 12345',))
for text in ('SURPRISE=1', 'export SMITH_TCP_PORTS_ALL=1', 'SMITH_TCP_PORTS_ALL = 1',
             'SMITH_TCP_PORTS_ALL=1; true', 'if true; then\nfi',
             'source /etc/passwd', 'SMITH_INTERFACE="$HOME"',
             'SMITH_INTERFACE="`id`"', 'SMITH_INTERFACE="$(id)"',
             'SMITH_INTERFACE=eth*', 'SMITH_TCP_PORTS_ALL=1\\\n',
             'SMITH_TCP_TPROXY=12345', 'SMITH_QUIC_PORTS="443 444"',
             'DIVERT_FWMARK=0', 'DIVERT_FWMASK=0', 'DIVERT_IP_RULE=0',
             "BYPASS_CONNECTIONS='bad'", "BYPASS_CONNECTIONS='192.0.2.1;198.51.100.1;0'",
             "BYPASS_CONNECTIONS='192.0.2.1;198.51.100.1;65536'",
             "BYPASS_CONNECTIONS='192.0.2.1;2001:db8::1;443'",
             '#' + 'x' * 4096):
    case(f'rejected-{len(cases)}', text, False)
case('bypass-v4', "BYPASS_CONNECTIONS='192.0.2.1;198.51.100.1;443'", True)
case('bypass-v6', "BYPASS_CONNECTIONS='2001:db8::1;2001:db8::2;443'", True)

rows = []
with tempfile.TemporaryDirectory(prefix='networkd-input-matrix-') as tmp:
    root = Path(tmp)
    main, startup = root / 'main', root / 'startup'
    main.write_text('settings={};\n')
    for number, (name, source, accepted, fragments) in enumerate(cases):
        startup.write_text(source)
        archive = root / f'{number}.cftar'
        subprocess.run([build / 'smithproxy-cftar', 'create', '--config', main,
                        '--startup', startup, '--output', archive], check=True,
                       capture_output=True, timeout=15)
        before = archive.read_bytes()
        result = subprocess.run([build / 'smithproxy-network-config', '--migrate-config', archive],
                                capture_output=True, text=True, timeout=15)
        try:
            assert (result.returncode == 0) == accepted, result.stderr
            backup = Path(str(archive) + '.previous.bak.cftar')
            if accepted:
                assert backup.read_bytes() == before
                with tarfile.open(archive) as tar:
                    converted = tar.extractfile('network.cfg').read().decode()
                    assert tar.extractfile('smithproxy.startup.cfg').read().decode() == source
                for fragment in fragments:
                    assert fragment in converted, (fragment, converted)
                subprocess.run([build / 'smithproxy-network-config', '--validate-config', archive],
                               check=True, capture_output=True, timeout=15)
            else:
                assert archive.read_bytes() == before
                assert not backup.exists()
            rows.append(dict(name=name, accepted=accepted, status='PASS'))
        except Exception as error:
            rows.append(dict(name=name, accepted=accepted, status='FAIL', error=str(error)))
            raise
        finally:
            report.write_text(json.dumps(rows, indent=2) + '\n')
        print('PASS', name, flush=True)
print(f'PASS {len(rows)} input scenarios')
