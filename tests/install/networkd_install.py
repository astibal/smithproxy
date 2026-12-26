#!/usr/bin/env python3
"""Stage the optional broker without installing or starting services on the host."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--build', required=True, type=Path)
parser.add_argument('--source', required=True, type=Path)
args = parser.parse_args()
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    subprocess.run(['cmake', '--install', args.build, '--component', 'networkd'],
                   env={**os.environ, 'DESTDIR': directory}, check=True)
    units = root / 'usr/lib/systemd/system'
    assert [p.name for p in units.iterdir()] == ['smithproxy.service']
    service = (units / 'smithproxy.service').read_text()
    assert 'ExecStart=/usr/bin/smithproxy\n' in service
    assert 'Requires=sx-network' not in service
    assert not (root / 'etc/smithproxy').exists()
    for name in ('smithproxy-networkd', 'smithproxy-network-config'):
        assert os.access(root / 'usr/bin' / name, os.X_OK)
    for name, forbidden in [('smithproxy', 'libnftables'), ('smithproxy-networkd', 'libarchive')]:
        deps = subprocess.check_output(['ldd', args.build / name], text=True)
        assert forbidden not in deps, deps
