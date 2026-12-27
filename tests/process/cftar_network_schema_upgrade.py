#!/usr/bin/env python3
"""Verify the schema 1060 boundary without activating or rewriting networking."""

import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time

from cftar_schema_upgrade import AuthenticatedCli, contents, current_schema
from process_test_support import replace_or_add_setting


def create_fixture(binary, defaults, root, state):
    """Keep networking independent of the Core schema being upgraded."""
    payload = contents(defaults)
    config = payload['smithproxy.cfg'].decode()
    config = re.sub(r'\*_internal_\*\s*[:=]\s*\{[^}]*\}\s*;?', '', config)
    config += '\n*_internal_* = { schema = 1059; version = "network-schema-test"; };\n'

    for name, value in {
        'accept_tproxy': 'FALSE;', 'accept_redirect': 'FALSE;',
        'accept_socks': 'FALSE;', 'accept_http_connect': 'FALSE;', 'accept_api': 'FALSE;',
        'log_file': '"";', 'log_console': 'TRUE;',
        'sslkeylog_file': f'"{root}/sslkeylog.%s.log";',
        'write_payload_dir': f'"{root}/payload";',
    }.items():
        config = replace_or_add_setting(config, name, value)

    payload['smithproxy.cfg'] = config.replace('/var/smithproxy/data', str(root / 'data')).encode()
    # Unknown root configurations and fields must survive the schema-only save.
    payload['custom.cfg'] = b'custom = { marker = "preserve-me"; };\n'
    payload.pop('network.cfg', None)

    if state != 'absent':
        payload['network.cfg'] = (
            'network = { enabled = ' + state + '; interfaces = ["*"]; '
            'tcp_all = false; udp_all = true; tls_ports = [443, 8443]; '
            'future_feature = { marker = "preserve-me"; }; };\n').encode()

    archive = root / 'smithproxy.cftar'
    main, startup = root / 'main.cfg', root / 'startup.cfg'
    main.write_bytes(payload['smithproxy.cfg'])
    startup.write_bytes(payload['smithproxy.startup.cfg'])
    command = [str(binary.with_name('smithproxy-cftar')), 'create',
               '--config', str(main), '--startup', str(startup), '--output', str(archive)]

    for index, (name, value) in enumerate(payload.items()):
        if name in {'manifest.json', 'smithproxy.cfg', 'smithproxy.startup.cfg'}:
            continue

        resource = root / f'resource-{index}'
        resource.write_bytes(value)
        command += ['--file', f'{name}={resource}']

    subprocess.run(command, check=True, capture_output=True)
    return archive


def boot(binary, archive, root, label, inspect=False):
    """Wait for real CLI readiness and always stop the complete process group."""
    auth, console = root / 'auth.sock', root / 'cli.sock'

    with (root / f'{label}.log').open('w+') as log:
        process = subprocess.Popen(
            [str(binary), '--no-pidfile', '--no-api', '--no-gui', '-c', str(archive),
             '--admin-auth-socket', str(auth), '--cli-socket', str(console)],
            cwd=root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

        try:
            deadline = time.monotonic() + 20

            while process.poll() is None and time.monotonic() < deadline:
                if auth.is_socket() and console.is_socket():
                    with AuthenticatedCli(binary.with_name('smithproxy-cli'), auth, console,
                                          password_is_set=not inspect) as cli:
                        if inspect:
                            shown = cli.command_ok('show config engine')
                            assert re.search(rf'schema\s*=\s*{current_schema()}\b', shown), shown
                    return

                time.sleep(.1)

            log.seek(0)
            raise AssertionError('Core did not reach CLI readiness:\n' + log.read())
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)

                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)


def run_case(binary, defaults, state):
    with tempfile.TemporaryDirectory(prefix=f'network-schema-{state}-') as temporary:
        root = Path(temporary)
        archive = create_fixture(binary, defaults, root, state)
        before, previous = archive.read_bytes(), contents(archive)
        backup = Path(str(archive) + '.network-schema-test.bak.cftar')
        result = subprocess.run([str(binary), '-o', '-c', str(archive)], cwd=root,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        assert archive.read_bytes() == before, 'check-only modified the archive'
        assert not backup.exists(), 'check-only created a backup'

        # A marker-only upgrade still requires the exact durable input backup.
        backup.mkdir()
        result = subprocess.run([str(binary), '--no-pidfile', '-c', str(archive)], cwd=root,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode != 0, 'startup ignored a failed migration backup'
        assert 'cannot back up configuration' in result.stdout + result.stderr
        assert archive.read_bytes() == before, 'backup failure changed the archive'
        backup.rmdir()

        boot(binary, archive, root, 'upgrade', inspect=True)
        upgraded = contents(archive)
        assert backup.read_bytes() == before, 'migration backup differs from input'
        assert re.search(rb'schema\s*=\s*' + str(current_schema()).encode() + rb'\b',
                         upgraded['smithproxy.cfg'])
        assert ('network.cfg' in upgraded) == ('network.cfg' in previous)

        for name, value in previous.items():
            if name not in {'manifest.json', 'smithproxy.cfg', 'admin.cfg'}:
                assert upgraded[name] == value, f'changed independent resource: {name}'

        saved = archive.read_bytes()
        backups = {path.name: path.read_bytes() for path in root.glob('*.bak.cftar')}
        boot(binary, archive, root, 'restart')
        assert archive.read_bytes() == saved, 'current-schema restart rewrote the archive'
        assert backups == {path.name: path.read_bytes() for path in root.glob('*.bak.cftar')}
        print(f'PASS: 1059 schema boundary, network.cfg={state}, read-only check, '
              'backup failure, exact backup, resource preservation, live schema and restart')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--native-archive', required=True, type=Path)
    args = parser.parse_args()

    for state in ('absent', 'false', 'true'):
        # No interception listeners: even the explicit opt-in cannot touch the host firewall.
        run_case(args.binary.resolve(), args.native_archive.resolve(), state)


if __name__ == '__main__':
    main()
