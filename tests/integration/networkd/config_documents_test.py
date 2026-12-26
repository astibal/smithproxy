#!/usr/bin/env python3
"""Validate the separate-document contract without touching host network."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

build = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='networkd-documents-') as directory:
    root = Path(directory)
    (root / 'main').write_text('settings={};')
    (root / 'startup').write_text('# original startup\n')
    base = root / 'base.cftar'
    subprocess.run([build / 'smithproxy-cftar', 'create', '--config', root / 'main',
                    '--startup', root / 'startup', '--output', base], check=True, capture_output=True)
    with tarfile.open(base) as archive:
        entries = {member.name: archive.extractfile(member).read() for member in archive.getmembers()}
    cases = [
        ('separate', b'settings={};', b'network={};', True),
        ('listeners', b'settings={plaintext_port=18080;};', b'network={};', True),
        ('missing', b'settings={};', None, False),
        ('embedded-only', b'settings={};network={};', None, False),
        ('ambiguous', b'settings={};network={};', b'network={};', False),
        ('empty', b'settings={};', b'', False),
        ('malformed', b'settings={};', b'network={', False),
        ('wrong-type', b'settings={};', b'network=1;', False),
        ('listener-injection', b'settings={};', b'settings={};network={};', False),
        ('invalid-port', b'settings={};', b'network={tcp_ports=[0];};', False),
        ('nul', b'settings={};', b'network={};\0', False),
    ]
    for name, main, network, expected in cases:
        payload = dict(entries, **{'smithproxy.cfg': main})
        if network is not None:
            payload['network.cfg'] = network
        archive = root / (name + '.cftar')
        with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as output:
            for path, data in payload.items():
                entry = tarfile.TarInfo(path)
                entry.mode = 0o600
                entry.size = len(data)
                output.addfile(entry, io.BytesIO(data))
        before = hashlib.sha256(archive.read_bytes()).digest()
        result = subprocess.run([build / 'smithproxy-network-config', '--validate-config', archive],
                                capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == expected, (name, result.stderr)
        assert hashlib.sha256(archive.read_bytes()).digest() == before
        if network is not None:
            preview = subprocess.run([build / 'smithproxy-network-config', '--migration-preview', archive],
                                     capture_output=True, timeout=10)
            assert preview.returncode != 0 and not preview.stdout, 'existing file overwritten'
        print('PASS', name)
