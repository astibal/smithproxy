#!/usr/bin/env python3
"""Read-only migration preview: real CFtar inputs, no kernel/network mutation."""
from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile

build = Path(sys.argv[1]).resolve()
source = Path(__file__).resolve().parents[3]
with tempfile.TemporaryDirectory(prefix='networkd-migration-') as directory:
    root = Path(directory)
    config = root / 'main.cfg'
    startup = root / 'startup.cfg'
    config.write_text('settings={}; custom={value="keep me";};\n')
    cases = [
        ('stock-startup', (source / 'etc/smithproxy.startup.cfg').read_text(), True),
        ('empty', '', True),
        ('literal', "SMITH_INTERFACE='eth0'\nREDIRECT_TCP_PORT=51081\n", True),
        ('shell-command', 'touch ' + str(root / 'must-not-exist'), False),
        ('shell-expansion', 'SMITH_INTERFACE="$(touch ' + str(root / 'must-not-exist') + ')"', False),
        ('invalid-port', "SMITH_TCP_PORTS='99999'", False),
        ('unknown-variable', 'SURPRISE=1', False),
    ]
    for name, text, expected in cases:
        archive = root / (name + '.cftar')
        startup.write_text(text)
        subprocess.run([build / 'smithproxy-cftar', 'create', '--config', config,
                        '--startup', startup, '--output', archive], check=True, capture_output=True)
        before = hashlib.sha256(archive.read_bytes()).digest()
        command = [build / 'smithproxy-network-config', '--migration-preview', archive]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == expected, (name, result.stderr)
        assert hashlib.sha256(archive.read_bytes()).digest() == before
        assert not (root / 'must-not-exist').exists()
        if expected:
            assert 'settings=' not in result.stdout
            assert 'custom=' not in result.stdout
            assert 'network = {' in result.stdout
            assert subprocess.run(command, capture_output=True, text=True, timeout=10).stdout == result.stdout
        else:
            assert result.stdout == '', 'partial candidate escaped on failure'
            assert result.stderr
        print('PASS', name, 'and unchanged archive')
    broken = root / 'broken.cftar'
    broken.write_bytes(b'not an archive')
    result = subprocess.run([build / 'smithproxy-network-config', '--migration-preview', broken], capture_output=True)
    assert result.returncode != 0 and not result.stdout
    print('PASS corrupt archive refused without output')
