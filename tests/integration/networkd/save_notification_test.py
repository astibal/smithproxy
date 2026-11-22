#!/usr/bin/env python3
"""Exercise real proxy saves against an ACKing Networkd control peer.

Run in an isolated network namespace with loopback up. Uses the normal CLI and
CFtar writer, and verifies the saved archive before acknowledging notification.
"""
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
import threading
import time

SOURCE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SOURCE / 'tests/cli'))
from libcli2_process_e2e import Cli, require, replace_or_add_setting


def contents(path):
    """Read the native archive's logical files for preservation checks."""
    with tarfile.open(path) as archive:
        return {entry.name: archive.extractfile(entry).read()
                for entry in archive.getmembers() if entry.isfile()}


def main():
    build = Path(sys.argv[1]).resolve()
    payload = contents(build / 'defaults/smithproxy.cftar')
    with tempfile.TemporaryDirectory(prefix='sx-networkd-save-') as directory:
        root = Path(directory)
        archive = root / 'config.cftar'
        endpoint = root / 'networkd.sock'
        with socket.socket() as available:
            available.bind(('127.0.0.1', 0))
            port = available.getsockname()[1]
        config = payload['smithproxy.cfg'].decode()
        for key, value in {
            'accept_tproxy': 'FALSE;', 'accept_redirect': 'FALSE;',
            'accept_socks': 'FALSE;', 'accept_http_connect': 'FALSE;', 'accept_api': 'FALSE;',
            'enable_password': '"networkd-test";', 'port': f'{port};',
            'log_file': '"";', 'log_console': 'TRUE;',
            'sslkeylog_file': f'"{root}/sslkeylog.%s.log";',
            'write_payload_dir': f'"{root}/payload";',
        }.items():
            config = replace_or_add_setting(config, key, value)
        config = config.replace('/var/smithproxy/data', str(root / 'data'))
        config += ('\nnetworking={interfaces=["*"];placement="after";'
                   f'control_socket="{endpoint}";'
                   'future_feature={marker="preserve-me";ports=[1234,5678];};};\n')
        (root / 'main').write_text(config)
        (root / 'startup').write_bytes(payload['smithproxy.startup.cfg'])
        command = [build / 'smithproxy-cftar', 'create', '--config', root / 'main',
                   '--startup', root / 'startup', '--output', archive]
        for index, (name, value) in enumerate(payload.items()):
            if name in {'manifest.json', 'smithproxy.cfg', 'smithproxy.startup.cfg'}:
                continue
            resource = root / f'resource-{index}'
            resource.write_bytes(value)
            command.extend(['--file', f'{name}={resource}'])
        subprocess.run(command, check=True, capture_output=True)

        received = []
        errors = []
        stopping = threading.Event()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        server.bind(str(endpoint))
        server.listen(4)
        server.settimeout(0.1)

        def respond():
            """A notification must see the committed archive, including opaque settings."""
            while not stopping.is_set():
                try:
                    peer, _ = server.accept()
                except socket.timeout:
                    continue
                try:
                    with peer:
                        peer.settimeout(3)
                        request = peer.recv(1024)
                        assert len(request) == 56
                        magic, version, operation, request_id = struct.unpack('!IHHI', request[:12])
                        assert (magic, version, operation) == (0x53584E44, 1, 4)
                        saved = contents(archive)['smithproxy.cfg']
                        assert b'preserve-me' in saved and b'future_feature' in saved
                        assert re.search(rb'ports\s*=\s*\[\s*1234,\s*5678\s*\]', saved)
                        received.append(saved)
                        peer.send(struct.pack('!IHHIi128s', magic, version, 0, request_id, 0, b''))
                except Exception as error:
                    errors.append(error)

        worker = threading.Thread(target=respond)
        worker.start()
        with (root / 'proxy.log').open('w+') as log:
            process = subprocess.Popen([build / 'smithproxy', '--no-pidfile', '-c', archive],
                cwd=root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                env={**os.environ, 'SMITHPROXY_PID_FILE': str(root / 'proxy.pid')})
            try:
                for _ in range(200):
                    if process.poll() is not None:
                        raise AssertionError('proxy exited before CLI startup')
                    try:
                        cli = Cli(port)
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise AssertionError('CLI did not start')
                try:
                    require(cli.command('enable'), 'Password:')
                    require(cli.command('networkd-test'), '#')
                    cli.command_ok('configure terminal')
                    cli.command_ok('edit settings')
                    cli.command_ok('set policy_fail_open false')
                    cli.command_ok('end')
                    cli.command_ok('end')
                    require(cli.command_ok('save config'), 'config saved successfully')
                finally:
                    cli.sock.close()
                assert not errors, errors
                assert received, 'native save sent no reload notification'
                saved = contents(archive)
                for name, value in payload.items():
                    if name not in {'manifest.json', 'smithproxy.cfg'}:
                        assert saved[name] == value, f'save changed archive resource {name}'
            finally:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=10)
                stopping.set()
                worker.join(timeout=5)
                server.close()
                if errors or sys.exc_info()[0]:
                    log.seek(0)
                    print(log.read())
    print('PASS: networking subtree preserved; reload notified after native save')


if __name__ == '__main__':
    main()
