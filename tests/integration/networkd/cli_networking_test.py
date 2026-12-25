#!/usr/bin/env python3
"""Exercise the shared configuration CLI and event collection with real isolated processes."""
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SOURCE / 'tests/cli'))
from authenticated_cli import AuthenticatedCli
from process_test_support import replace_or_add_setting


def require(text, needle):
    assert needle in text, (needle, text)


def contents(path):
    """Read the native archive's logical files for preservation checks."""
    with tarfile.open(path) as archive:
        return {entry.name: archive.extractfile(entry).read()
                for entry in archive.getmembers() if entry.isfile()}


def main():
    build = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 2:
        raise SystemExit(subprocess.run(['unshare', '--user', '--map-root-user', '--net',
            sys.executable, __file__, str(build), '--isolated', os.readlink('/proc/self/ns/net')]).returncode)
    assert len(sys.argv) == 4 and sys.argv[2] == '--isolated'
    assert os.readlink('/proc/self/ns/net') != sys.argv[3]
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    absent = os.environ.get('SX_TEST_NO_NETWORKING') == '1'
    explicit = os.environ.get('SX_TEST_CONNECT_ONLY') == '1'
    payload = contents(build / 'defaults/smithproxy.cftar')
    with tempfile.TemporaryDirectory(prefix='sx-networkd-save-') as directory:
        root = Path(directory)
        archive = root / 'config.cftar'
        auth, console = root / 'auth.sock', root / 'cli.sock'

        def connect():
            if not auth.is_socket() or not console.is_socket():
                raise FileNotFoundError()
            return AuthenticatedCli(build / 'smithproxy-cli', auth, console)

        with socket.socket() as available:
            available.bind(('127.0.0.1', 0))
            port = available.getsockname()[1]
        config = payload['smithproxy.cfg'].decode()
        for key, value in {
            'accept_tproxy': 'FALSE;', 'accept_redirect': 'FALSE;' if explicit else 'TRUE;',
            'accept_socks': 'FALSE;', 'accept_http_connect': 'TRUE;' if explicit else 'FALSE;', 'accept_api': 'FALSE;',
            'enable_password': '"networkd-test";', 'port': f'{port};',
            'log_file': '"";', 'log_console': 'TRUE;',
            'sslkeylog_file': f'"{root}/sslkeylog.%s.log";',
            'write_payload_dir': f'"{root}/payload";',
        }.items():
            config = replace_or_add_setting(config, key, value)
        config = config.replace('/var/smithproxy/data', str(root / 'data'))
        network = ('network={interfaces=["*"];placement="after";'
                   'enabled=true;'
                   'tcp_all=true;udp_all=false;tcp_ports=[80];future_feature={marker="preserve-me";ports=[1234,5678];};};\n')
        (root / 'main').write_text(config)
        (root / 'network').write_text(network)
        (root / 'startup').write_bytes(payload['smithproxy.startup.cfg'])
        command = [build / 'smithproxy-cftar', 'create', '--config', root / 'main',
                   '--startup', root / 'startup', '--output', archive,
                   '--file', f'network.cfg={root / "network"}']
        if absent:
            command = command[:-2]
        for index, (name, value) in enumerate(payload.items()):
            if name in {'manifest.json', 'smithproxy.cfg', 'smithproxy.startup.cfg'}:
                continue
            resource = root / f'resource-{index}'
            resource.write_bytes(value)
            command.extend(['--file', f'{name}={resource}'])
        subprocess.run(command, check=True, capture_output=True)


        def children(parent):
            for path in Path(f'/proc/{parent}/task').glob('*/children'):
                try:
                    yield from path.read_text().split()
                except (FileNotFoundError, ProcessLookupError):
                    continue  # The task exited while enumerating /proc.

        def child_pid():
            for pid in children(process.pid):
                try:
                    if Path(f'/proc/{pid}/comm').read_text().strip() != 'sx_priv_broker':
                        continue
                    for child in children(pid):
                        if Path(f'/proc/{child}/exe').resolve() == build / 'smithproxy-networkd':
                            return int(child)
                except (FileNotFoundError, ProcessLookupError):
                    continue  # Broker or worker exited during discovery.
            return None

        def logged(needle):
            for _ in range(80):
                if needle in cli.command_ok('show event list'): return
                time.sleep(.1)
            raise AssertionError((needle,cli.command('show event list')[-1600:]))

        with (root / 'proxy.log').open('w+') as log:
            process = subprocess.Popen([build / 'smithproxy', '--no-pidfile', '-c', archive, '--admin-auth-socket', auth, '--cli-socket', console],
                cwd=root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                env={**os.environ, 'SMITHPROXY_PID_FILE': str(root / 'proxy.pid')})
            try:
                for _ in range(200):
                    if process.poll() is not None:
                        raise AssertionError('proxy exited before CLI startup')
                    try:
                        cli = connect()
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise AssertionError('CLI did not start')
                try:
                    if absent or explicit:
                        require(cli.command_ok('diag network status'), 'DISABLED')
                        cli.command_failed('diag network rules list')
                        assert not child_pid()
                    if absent:
                        require(cli.command_failed('configure network'), 'unavailable')
                        cli.command_ok('configure engine')
                        cli.command_ok('end')
                        assert 'network.cfg' not in contents(archive)
                        print('PASS absent document leaves the engine usable')
                        return
                    if explicit:
                        time.sleep(2.2)
                        assert process.poll() is None and not child_pid()
                        assert not subprocess.check_output(['nft', 'list', 'tables']).strip()
                        print('PASS explicit CONNECT only, no child or firewall state')
                        return

                    logged('network applied')
                    assert child_pid()
                    assert not (root / 'networkd.sock').exists()
                    print('PASS private NetworkD child and event forwarding', flush=True)
                    if os.environ.get('SX_TEST_DIAGNOSTICS') == '1':
                        before = archive.read_bytes()
                        def diag(action, expected):
                            result = cli.command_ok('diag network ' + action)
                            require(result, expected)
                            return result

                        # Compare the reported mode with kernel state in this fresh namespace.
                        table = 'smithproxy_networkd_blackhole'
                        listing = subprocess.check_output(['nft', '-j', 'list', 'table', 'inet', table])
                        flags = next(item['table'].get('flags', []) for item in json.loads(listing)['nftables']
                                     if 'table' in item)
                        mode = 'owner,persist' if 'persist' in flags else 'ordinary (compatibility)'
                        diag('status', 'Blackhole table: ' + mode)
                        print('PASS blackhole ownership mode:', mode, flush=True)

                        status = cli.command_ok('diag network status')
                        stats = cli.command_ok('diag network stats')
                        assert 'Worker counters' not in status and 'Worker counters' in stats
                        assert 'Monitoring interfaces' in status and 'Monitoring interfaces' not in stats
                        assert '\n\n' in status
                        plain = cli.command_ok('diag network rules list')
                        assert 'counter packets' not in plain and ' bytes ' not in plain
                        counted = cli.command_ok('diag network rules counters')
                        require(counted, 'counter packets')
                        require(counted, ' bytes ')

                        cli.command_ok('debug level 8')
                        cli.command_ok('debug term 8')
                        for topic in ('network', 'network.nft', 'network.interfaces', 'network.ipc',
                                      'network.health', 'network.routing', 'network.lifecycle'):
                            require(cli.command_ok('debug set ' + topic + ' 8'), 'debug level:')
                        trace_output = ''
                        for action, expected in [
                            ('status', 'RUNNING'), ('interfaces', 'Applied interfaces'),
                            ('stats', 'Firewall transactions'), ('events', 'network applied'),
                            ('rules generated', 'create table inet'), ('rules list', 'smithproxy_networkd'),
                            ('rules counters', 'counter packets'),
                            ('rules check', 'OK'), ('rules diff', 'OK'), ('check', 'OK'),
                            ('routing list', 'unmanaged'), ('sysctl check', 'unmanaged'),
                            ('reload', 'applied'), ('rebuild', 'rebuilt'), ('pause', 'paused')]:
                            trace_output += diag(action, expected)
                        # Worker traces arrive asynchronously through the Core log target.
                        # Debug output can arrive with any preceding command.
                        output = trace_output
                        for _ in range(25):
                            time.sleep(.2)
                            output += cli.command_ok('diag network stats')
                            if 'transaction committed in' in output: break
                        require(output, 'transaction committed in')
                        # Keep the producer terminal subscribed while inspecting history
                        # through a quiet session. Live logs can arrive with any command.
                        observer = connect()
                        try:
                            observer.command_ok('debug term 0')
                            history = observer.command_ok('diag network events')
                            require(history, 'network applied')
                            assert 'transaction committed in' not in history, history
                        finally:
                            observer.close()
                        print('PASS worker trace delivered to live CLI separately from event history')
                        previous = child_pid()
                        os.kill(previous, signal.SIGKILL)
                        for _ in range(100):
                            if child_pid() not in (None, previous): break
                            time.sleep(.1)
                        assert child_pid() not in (None, previous)
                        diag('status', 'PAUSED')
                        diag('resume', 'resumed')
                        diag('stop', 'stopped')
                        time.sleep(2.5)
                        diag('status', 'STOPPED')
                        cli.command_failed('diag network reload')
                        assert not child_pid()
                        assert not subprocess.check_output(['nft', 'list', 'tables']).strip()
                        diag('start', 'applied')
                        old = child_pid()
                        diag('restart', 'applied')
                        assert child_pid() and old != child_pid()
                        diag('status', 'RUNNING')
                        assert process.poll() is None and archive.read_bytes() == before
                        print('PASS diagnostic CLI, pause across crash, manual stop, start and restart')
                        return

                    # The optional bypass collection is navigable even when absent
                    # from the stored document. Failed edits never create a revision.
                    untouched = archive.read_bytes()
                    for document in ('admin', 'gui'):
                        cli.command_ok('configure ' + document)
                        cli.command_ok('end')
                    full = cli.command_ok('show config full')
                    require(full, 'separate network.cfg')
                    assert full.count('future_feature') == 1
                    assert 'future_feature' not in cli.command_ok('show config engine')
                    cli.command_ok('configure network')
                    require(cli.command_ok('show'), 'future_feature')
                    cli.command_ok('edit bypass')
                    require(cli.command_ok('where'), 'network.bypass')
                    initial_revisions = cli.command_ok('show config revision')
                    for invalid in (
                        'add', 'add 192.0.2.0/24 198.51.100.0/24',
                        'add 192.0.2.0/24 198.51.100.0/24 0',
                        'add 192.0.2.0/24 198.51.100.0/24 65536',
                        'add 192.0.2.0/33 198.51.100.0/24 443',
                        'add 192.0.2.0/24 2001:db8::/64 443',
                        'add invalid 198.51.100.0/24 443',
                    ):
                        cli.command_failed(invalid)
                    assert cli.command_ok('show config revision') == initial_revisions
                    assert archive.read_bytes() == untouched
                    print('PASS missing bypass collection, invalid tuples and unchanged revision', flush=True)

                    cli.command_ok('add 192.0.2.0/24 198.51.100.0/24 443')
                    cli.command_ok('add 2001:db8:1::/64 2001:db8:2::/64 53')
                    cli.command_ok('edit 0')
                    cli.command_ok('set port 8443')
                    cli.command_ok('set source 192.0.2.128/25')
                    cli.command_failed('set destination 2001:db8::/64')
                    cli.command_failed('set port 0')
                    cli.command_failed('set surprise true')
                    cli.command_ok('end')
                    assert archive.read_bytes() == untouched
                    require(cli.command_ok('save config'), 'NetworkD configuration queued')
                    persisted = contents(archive)['network.cfg']
                    assert b'192.0.2.128/25' in persisted and b'8443' in persisted
                    assert b'2001:db8:1::/64' in persisted
                    assert Path(str(archive) + '.previous.bak.cftar').read_bytes() == untouched
                    print('PASS IPv4/IPv6 bypass add/edit, validation, save and queued partner notification', flush=True)

                    before_remove = cli.command_ok('show config network')
                    require(before_remove, '192.0.2.128')
                    cli.command_failed('remove [0] [99]')
                    assert cli.command_ok('show config network') == before_remove
                    cli.command_ok('remove [0] [1]')
                    require(cli.command_ok('save config'), 'NetworkD configuration queued')
                    assert b'192.0.2.128/25' not in contents(archive)['network.cfg']
                    cli.command_ok('end')
                    cli.command_ok('end')
                    print('PASS atomic multi-entry removal and empty bypass collection', flush=True)

                    baseline = contents(archive)
                    before = archive.read_bytes()
                    cli.command_ok('configure engine')
                    cli.command_ok('edit network')
                    cli.command_ok('set tcp_all false')
                    require(cli.command_ok('show config revision'), 'set network.tcp_all')
                    assert archive.read_bytes() == before
                    cli.command_failed('set tcp_ports 0')
                    require(cli.command_failed('set misspelled true'), 'unknown')
                    require(cli.command_failed('set control_socket x'), 'restart-only')
                    cli.command_ok('set interfaces *')
                    cli.command_ok('set tcp_syn_retries 4')
                    hints = cli.command('set tcp_all ?')
                    cli.command('\x15')
                    require(hints, 'true')
                    require(hints, 'false')
                    cli.command_ok('set tcp_ports 80,443,12345')
                    cli.command_ok('toggle tcp_ports 443')
                    cli.command_ok('toggle tcp_ports 8080,8443')
                    require(cli.command_ok('show'), '8080')
                    cli.command_ok('toggle tcp_ports 8080,8443')
                    cli.command_ok('toggle tcp_ports 443')
                    cli.command_ok('toggle udp_ports 5353')
                    require(cli.command_ok('show'), '5353')
                    cli.command_ok('toggle udp_ports 5353')
                    require(cli.command_ok('save config'), 'NetworkD configuration queued')
                    assert Path(str(archive) + '.previous.bak.cftar').read_bytes() == before
                    updated = contents(archive)
                    assert b'future_feature' in updated['network.cfg']
                    section = rb'(?m)^\s*network\s*[:=]'
                    assert re.search(section, updated['network.cfg'])
                    assert not re.search(section, updated['smithproxy.cfg'])
                    for name, value in baseline.items():
                        if name not in {'network.cfg', 'smithproxy.cfg'}:
                            assert updated[name] == value, name
                    print('PASS configure engine/edit network/set, validation and atomic publication', flush=True)

                    # All sessions use the same running revision, just like settings.
                    peer = connect()
                    try:
                        peer.command_ok('configure network')
                        peer.command_ok('set udp_all true')
                        cli.command_ok('set tcp_all true')
                        peer.command_ok('save config')
                        saved = contents(archive)['network.cfg']
                        assert re.search(rb'udp_all\s*=\s*true', saved)
                        assert re.search(rb'tcp_all\s*=\s*true', saved)
                    finally:
                        peer.close()
                    print('PASS concurrent sessions preserve both edits in the shared revision', flush=True)

                    cli.command_ok('set udp_all false')
                    previous = child_pid()
                    os.kill(previous, signal.SIGTERM)
                    require(cli.command_ok('save config'), 'NetworkD configuration queued')
                    cli.command_ok('end')
                    cli.command_ok('end')
                    logged('daemon restarted; event sequence reset')
                    print('PASS durable save with asynchronous notification, retry and collector restart', flush=True)

                    unchanged = archive.read_bytes()
                    assert child_pid() and child_pid() != previous
                    cli.command_ok('configure engine')
                    cli.command_ok('edit network')
                    cli.command_ok('set tcp_all false')
                    assert archive.read_bytes() == unchanged
                    cli.command_ok('end')
                    cli.command_ok('edit settings')
                    cli.command_ok('set policy_fail_open true')
                    cli.command_ok('end')
                    cli.command_ok('end')
                    assert archive.read_bytes() == unchanged
                    require(cli.command_ok('save config'), 'config saved successfully')
                    both = contents(archive)
                    assert re.search(rb'tcp_all\s*=\s*false', both['network.cfg'])
                    assert re.search(rb'policy_fail_open\s*=\s*true', both['smithproxy.cfg'])
                    assert Path(str(archive) + '.previous.bak.cftar').read_bytes() == unchanged
                    print('PASS settings and network saved together with one exact recovery copy', flush=True)

                    # A committed disable must reap the child and release interception.
                    cli.command_ok('configure engine')
                    cli.command_ok('edit network')
                    cli.command_ok('set enabled false')
                    cli.command_ok('save config')
                    cli.command_ok('end')
                    cli.command_ok('end')
                    for _ in range(80):
                        if not child_pid():
                            break
                        time.sleep(.1)
                    assert not child_pid()
                    tables = subprocess.check_output(['nft', 'list', 'tables'], text=True)
                    assert 'table inet smithproxy_networkd\n' not in tables
                    print('PASS disabling network releases interception', flush=True)

                    # External edits are rejected, even before the monitor polls.
                    cli.command_ok('configure engine')
                    cli.command_ok('edit network')
                    cli.command_ok('set tcp_all true')
                    saved_bytes = archive.read_bytes()
                    archive.write_bytes(saved_bytes + b'\0' * 512)
                    external_bytes = archive.read_bytes()
                    require(cli.command_failed('save config'), 'error writing config')
                    assert archive.read_bytes() == external_bytes
                    archive.write_bytes(saved_bytes)
                    print('PASS external writer is not overwritten', flush=True)
                finally:
                    cli.close()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=10)
                if sys.exc_info()[0]:
                    log.seek(0)
                    print(log.read())
    print('PASS network CLI and automatic event collection')


if __name__ == '__main__':
    main()
