#!/usr/bin/env python3
"""Old native archives upgrade resources atomically, without legacy files."""
import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SOURCE / 'tests/cli'))
from authenticated_cli import AuthenticatedCli
from process_test_support import replace_or_add_setting

PREFIX = 'templates/replacement/en/'


def current_schema():
    header = (SOURCE / 'src/service/cfgapi/cfgapi.hpp').read_text()
    match = re.search(r'SCHEMA_VERSION\s*=\s*(\d+)', header)
    assert match, 'cannot determine current configuration schema'
    return int(match[1])


def contents(archive):
    with tarfile.open(archive) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def legacy_tls_profiles(config):
    # Stock profiles predate alignment. Some installations already saved a
    # value explicitly while testing the new feature on the previous schema.
    config, removed = re.subn(r'\balign_crypto_params\s*=\s*false\s*;', '', config, flags=re.I)
    assert removed == 2, 'expected disabled alignment in default and bypass'
    profiles = '''
        opted_in = { inspect = TRUE; align_crypto_params = TRUE; }
        opted_out = { inspect = TRUE; align_crypto_params = FALSE; }
        minimal = { inspect = TRUE; }
    '''
    return re.sub(r'(tls_profiles\s*[:=]\s*\{)', lambda m: m[1] + profiles, config, count=1)


def check_tls_profiles(config):
    for name in ('default', 'bypass', 'minimal', 'opted_in', 'opted_out'):
        profile = re.search(rf'\b{name}\s*[:=]\s*\{{([^}}]*)', config)
        assert profile, name
        values = re.findall(r'\balign_crypto_params\s*=\s*(\w+)', profile[1].lower())
        assert values == ['true' if name == 'opted_in' else 'false'], (name, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--native-archive', required=True, type=Path)
    parser.add_argument('--schema', '--from-schema', dest='schema', type=int, default=1050)
    args = parser.parse_args()
    binary = args.binary.resolve()
    tool = binary.with_name('smithproxy-cftar')
    provenance = subprocess.check_output([str(binary), '--version'], text=True).split()[0]
    with tempfile.TemporaryDirectory(prefix='cftar-schema-upgrade-') as temporary:
        root = Path(temporary)
        archive = root / 'old.cftar'
        payload = contents(args.native_archive)
        defaults = {name[len(PREFIX):]: value for name, value in payload.items() if name.startswith(PREFIX)}
        NEW = set(defaults)
        auth_socket = root / 'admin-auth.sock'
        cli_socket = root / 'cli.sock'
        config = payload['smithproxy.cfg'].decode()
        config = legacy_tls_profiles(config)
        config = re.sub(r'\*_internal_\*\s*[:=]\s*\{[^}]*\}\s*;?', '', config)
        # Equal product identity must not suppress a required schema backup.
        config += f'\n*_internal_* : {{ schema = {args.schema}; version = "{provenance}"; }};\n'
        for name, value in {
            'accept_tproxy': 'FALSE;', 'accept_redirect': 'FALSE;',
            'accept_socks': 'FALSE;', 'accept_http_connect': 'FALSE;', 'accept_api': 'FALSE;',
            'custom_cert_fallback_dir': f'"{root}/external";',
            'log_file': '"";', 'log_console': 'TRUE;',
            'sslkeylog_file': f'"{root}/sslkeylog.%s.log";',
            'write_payload_dir': f'"{root}/payload";',
        }.items():
            config = replace_or_add_setting(config, name, value)
        config = config.replace('/var/smithproxy/data', str(root / 'data'))
        # Preserve an explicit opt-in, while migration supplies the absent flags.
        capture_options = r'(captures\s*[:=]\s*\{.*?options\s*[:=]\s*\{)(.*?)(\})'
        config, changed = re.subn(capture_options,
            lambda m: m[1] + ' metadata = TRUE; ' + m[3], config, count=1, flags=re.S)
        assert changed == 1, 'fixture has no captures.options group'
        (root / 'config').write_text(config)
        (root / 'startup').write_bytes(payload['smithproxy.startup.cfg'])
        command = [str(tool), 'create', '--config', str(root / 'config'),
                   '--startup', str(root / 'startup'), '--output', str(archive)]
        for index, (name, value) in enumerate(payload.items()):
            if name in {'manifest.json', 'smithproxy.cfg', 'smithproxy.startup.cfg'}:
                continue
            if name.startswith(PREFIX) and name[len(PREFIX):] in NEW:
                # Preserve one already customized fragment during upgrade.
                if name == PREFIX + 'tls_reason.txt':
                    value = b'<p>custom reason {{ message }}</p>'
                elif args.schema < 1054:
                    # Later archives already contain the complete template set.
                    continue
            path = root / f'resource-{index}'
            path.write_bytes(value)
            command += ['--file', f'{name}={path}']
        subprocess.run(command, check=True, capture_output=True)
        external = root / 'external/sni/external.test'
        external.mkdir(parents=True)
        (external / 'cert.pem').write_bytes(payload['pki/ca/default/srv-cert.pem'])
        (external / 'key.pem').write_bytes(payload['pki/ca/default/srv-key.pem'])
        before = archive.read_bytes()
        previous = contents(archive)
        env = {**os.environ, 'SMITHPROXY_PID_FILE': str(root / 'proxy.pid')}
        check = [str(binary), '-o', '-c', str(archive)]
        result = subprocess.run(check, cwd=root, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        assert archive.read_bytes() == before, 'check-only wrote schema/resources'
        assert not list(root.glob('*.bak.cftar')), 'check-only created a backup'
        # A failed durable backup must prevent schema mutation/publication.
        blocked_backup = Path(str(archive) + f'.{provenance}.bak.cftar')
        blocked_backup.mkdir()
        failed = subprocess.run([str(binary), '--no-pidfile', '-c', str(archive)],
                                cwd=root, env=env, capture_output=True, text=True, timeout=30)
        assert failed.returncode != 0, 'startup continued after backup failure'
        assert 'cannot back up configuration' in failed.stdout + failed.stderr
        assert archive.read_bytes() == before, 'backup failure rewrote the archive'
        blocked_backup.rmdir()

        def boot(label, action=None):
            with (root / f'{label}.log').open('w+') as log:
                process = subprocess.Popen([
                    str(binary), '--no-pidfile', '-c', str(archive),
                    '--admin-auth-socket', str(auth_socket),
                    '--cli-socket', str(cli_socket),
                ],
                                           cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
                try:
                    deadline = time.monotonic() + 20
                    while process.poll() is None and time.monotonic() < deadline:
                        try:
                            if not auth_socket.is_socket() or not cli_socket.is_socket():
                                raise FileNotFoundError
                            if action:
                                action()
                            return
                        except OSError:
                            time.sleep(.1)
                    log.seek(0)
                    raise AssertionError('daemon did not reach admin socket readiness:\n' + log.read())
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()

        def first_boot():
            initial_admin = contents(archive)['admin.cfg']
            assert re.search(rb'name\s*=\s*"admin"', initial_admin)
            assert re.search(rb'enabled\s*=\s*true', initial_admin, re.I)
            assert b'password_verifier' not in initial_admin

            # Inspect the live settings before any manual save or reload.
            with AuthenticatedCli(binary.with_name('smithproxy-cli'), auth_socket, cli_socket) as cli:
                check_tls_profiles(cli.command_ok('show config tls_profiles'))

        boot('upgrade', first_boot)
        migration_backup = Path(str(archive) + f'.{provenance}.bak.cftar')
        assert migration_backup.is_file(), 'schema migration backup is missing'
        assert migration_backup.read_bytes() == before, 'backup does not preserve original archive'
        upgraded = contents(archive)
        assert 'admin.cfg' in upgraded, 'startup did not create admin.cfg'
        check_tls_profiles(upgraded['smithproxy.cfg'].decode().split('tls_profiles', 1)[1])
        expected_schema = str(current_schema()).encode()
        assert re.search(
            rb'schema\s*=\s*' + expected_schema + rb'\b',
            upgraded['smithproxy.cfg'])
        assert b'enable_password' not in upgraded['smithproxy.cfg']
        assert b'certs_ctlog_url' in upgraded['smithproxy.cfg']
        options = re.search(rb'captures\s*[:=]\s*\{.*?options\s*[:=]\s*\{([^}]*)',
                            upgraded['smithproxy.cfg'], re.S)
        assert options, 'capture options were not saved'
        for name, value in [('metadata', 'true'), ('statistics', 'false'),
                            ('transport', 'false'), ('protocol_events', 'false')]:
            assert re.search(name.encode() + rb'\s*=\s*' + value.encode(),
                             options[1], re.I), name

        assert str(root / 'external').encode() in upgraded['smithproxy.cfg']
        assert not any('external.test' in name for name in upgraded), 'fallback identity was imported'
        assert (external / 'cert.pem').exists(), 'external identity was retired'
        for name in NEW:
            assert PREFIX + name in upgraded, name
        for name, value in previous.items():
            if name != 'smithproxy.cfg':
                assert upgraded[name] == value, f'overwritten existing resource: {name}'
        # Changing product provenance at a current schema must not migrate or save.
        changed_version, replacements = re.subn(
            rb'(\*_internal_\*\s*[:=]\s*\{[^}]*?version\s*=\s*)"[^"]*"',
            rb'\1"different-product-build"', upgraded['smithproxy.cfg'], count=1)
        assert replacements == 1, 'fixture provenance was not changed'
        (root / 'version-only.cfg').write_bytes(changed_version)
        # Main configuration is not a resource-import path. Build a new valid
        # fixture with the public create command, preserving the resource bytes.
        version_archive = root / 'version-only.cftar'
        (root / 'version-startup.cfg').write_bytes(upgraded['smithproxy.startup.cfg'])
        command = [str(tool), 'create', '--config', str(root / 'version-only.cfg'),
                   '--startup', str(root / 'version-startup.cfg'), '--output', str(version_archive)]
        for index, (name, value) in enumerate(upgraded.items()):
            if name in {'manifest.json', 'smithproxy.cfg', 'smithproxy.startup.cfg'}:
                continue

            resource = root / f'version-resource-{index}'
            resource.write_bytes(value)
            command += ['--file', f'{name}={resource}']

        subprocess.run(command, check=True, capture_output=True)
        version_archive.replace(archive)
        saved = archive.read_bytes()
        backups = {path.name: path.read_bytes() for path in root.glob('*.bak.cftar')}
        boot('restart')
        assert archive.read_bytes() == saved, 'version-only change rewrote the archive'
        after_backups = {path.name: path.read_bytes() for path in root.glob('*.bak.cftar')}
        assert after_backups == backups, 'version-only change created or rewrote a backup'

        def maintenance():
            with AuthenticatedCli(
                    binary.with_name('smithproxy-cli'), auth_socket, cli_socket,
                    password_is_set=True) as cli:
                original = archive.read_bytes()
                assert "archive unchanged" in cli.command_ok("maintenance template fix-missing")
                assert "including custom edits" in cli.command_until(
                    "maintenance template rollback", "[y/N]")
                assert "Command cancelled" in cli.command("n")
                assert archive.read_bytes() == original, 'cancelled rollback wrote archive'
                assert "including custom edits" in cli.command_until(
                    "maintenance template rollback", "[y/N]")
                assert "Restart to activate" in cli.command_ok("y")
                restored = contents(archive)
                for name in NEW:
                    assert restored[PREFIX + name] == defaults[name]
                for name, value in contents_before_maintenance.items():
                    if not name.startswith(PREFIX) and name != 'admin.cfg':
                        assert restored[name] == value, name
                assert "restart first" in cli.command_failed("maintenance template fix-missing")

        contents_before_maintenance = contents(archive)
        boot('maintenance', maintenance)
        restored_bytes = archive.read_bytes()
        boot('maintenance-restart')
        assert archive.read_bytes() == restored_bytes, 'rollback did not survive restart'

        def transfer():
            directory = root / 'exported-templates'
            with AuthenticatedCli(
                    binary.with_name('smithproxy-cli'), auth_socket, cli_socket,
                    password_is_set=True) as cli:
                assert "Templates exported" in cli.command_ok(
                    f"maintenance template export {directory}")
                assert "cannot create" in cli.command_failed(
                    f"maintenance template export {directory}")
                assert {p.name for p in (directory / 'en').iterdir()} == NEW
                original = archive.read_bytes()
                assert "archive unchanged" in cli.command_ok(
                    f"maintenance template import {directory}")
                reason = directory / 'en/tls_reason.txt'
                reason.unlink()
                assert "complete exported English set" in cli.command_failed(
                    f"maintenance template import {directory}")
                assert archive.read_bytes() == original
                reason.write_text('<p>imported reason</p>')
                assert "Restart to activate" in cli.command_ok(
                    f"maintenance template import {directory}")
                assert contents(archive)[PREFIX + 'tls_reason.txt'] == b'<p>imported reason</p>'

        boot('transfer', transfer)
        imported_bytes = archive.read_bytes()
        boot('transfer-restart')
        assert archive.read_bytes() == imported_bytes

        # A current-schema archive missing a required resource remains invalid:
        # migration defaults are not a permanent runtime fallback.
        subprocess.run([str(tool), 'resource', 'remove', str(archive), PREFIX + 'tls_redirect.txt'],
                       check=True, capture_output=True)
        damaged = archive.read_bytes()
        result = subprocess.run(check, cwd=root, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode != 0, 'current-schema corruption was silently repaired'
        assert archive.read_bytes() == damaged
    print(f'PASS: {args.schema} resource and admin schema upgrade, external custom certificate persistence, read-only check, custom templates, restart, authenticated maintenance CLI and strict current schema')


if __name__ == '__main__':
    main()
