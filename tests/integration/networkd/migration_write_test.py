#!/usr/bin/env python3
"""Exercise real migration publication, recovery and retries; no host network."""
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

build = Path(sys.argv[1]).resolve()


def invoke(*args, success=True):
    result = subprocess.run([build / 'smithproxy-network-config', *args], capture_output=True,
                            text=True, timeout=15)
    assert (result.returncode == 0) == success, (args, result.stderr)
    return result


def payload(path):
    with tarfile.open(path) as archive:
        return {item.name: archive.extractfile(item).read() for item in archive.getmembers()}


with tempfile.TemporaryDirectory(prefix='networkd-migration-write-') as directory:
    root = Path(directory)

    def create(name, startup, network=None):
        main = root / 'main'
        main.write_text('settings={};\n')
        source = root / 'startup'
        source.write_text(startup)
        custom = root / 'custom'
        custom.write_bytes(b'custom user configuration\n')
        archive = root / (name + '.cftar')
        args = [build / 'smithproxy-cftar', 'create', '--config', main, '--startup', source,
                '--output', archive, '--file', f'custom.cfg={custom}']
        if network is not None:
            (root / 'network').write_text(network)
            args += ['--file', f'network.cfg={root / "network"}']
        subprocess.run(args, check=True, capture_output=True)
        return archive

    for name in ('smithproxy', 'smithproxy.blue', 'smithproxy.green'):
        archive = create(name, "SMITH_INTERFACE='eth0'\n")
        before = archive.read_bytes()
        original = payload(archive)
        preview = invoke('--migration-preview', archive).stdout.encode()
        invoke('--migrate-config', archive)
        saved = payload(archive)
        assert saved.pop('network.cfg') == preview
        assert saved == original
        recovery = Path(str(archive) + '.previous.bak.cftar')
        assert recovery.read_bytes() == before
        assert archive.stat().st_mode & 0o777 == 0o600
        after = archive.read_bytes()
        stamp = archive.stat().st_mtime_ns
        invoke('--migrate-config', archive)
        assert archive.read_bytes() == after and archive.stat().st_mtime_ns == stamp
        assert recovery.read_bytes() == before
        invoke('--validate-config', archive)
        print('PASS', name, 'publication, exact recovery, unchanged originals and no-op retry')

    # Session generation tracking must use exact source bytes, even for another TAR writer.
    archive = create('repacked', '')
    entries = payload(archive)
    with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as output:
        for name, data in reversed(list(entries.items())):
            item = tarfile.TarInfo(name)
            item.mode = 0o600
            item.mtime = 123456
            item.size = len(data)
            output.addfile(item, io.BytesIO(data))
    before = archive.read_bytes()
    invoke('--migrate-config', archive)
    assert Path(str(archive) + '.previous.bak.cftar').read_bytes() == before
    invoke('--validate-config', archive)
    print('PASS noncanonical TAR publication and byte-exact recovery')

    for name, startup, network in [
        ('shell', 'touch ' + str(root / 'must-not-exist'), None),
        ('invalid-values', "SMITH_TCP_PORTS='99999'", None),
        ('existing-invalid', '', 'network={tcp_ports=[0];};'),
    ]:
        archive = create(name, startup, network)
        before = archive.read_bytes()
        invoke('--migrate-config', archive, success=False)
        assert archive.read_bytes() == before
        assert not Path(str(archive) + '.previous.bak.cftar').exists()
        assert not (root / 'must-not-exist').exists()
        print('PASS', name, 'refused without mutation')

    archive = create('existing-custom', 'unsupported shell is no longer needed',
                     'network={interfaces=["eth1"];tcp_all=false;};')
    before = archive.read_bytes()
    invoke('--migrate-config', archive)
    assert archive.read_bytes() == before
    assert not Path(str(archive) + '.previous.bak.cftar').exists()
    print('PASS valid existing custom network preserved without reading old shell')

    link = root / 'symlink.cftar'
    link.symlink_to(archive)
    invoke('--migrate-config', link, success=False)
    assert archive.read_bytes() == before
    broken = root / 'broken.cftar'
    broken.write_bytes(b'not a CFtar')
    invoke('--migrate-config', broken, success=False)
    assert broken.read_bytes() == b'not a CFtar'
    print('PASS symlink and corrupt archive refused')

    # A failed sibling migration must not roll back or corrupt an already migrated
    # archive. Activation is separate and must wait until all tenants validate.
    good = create('independent-good', "SMITH_INTERFACE='*'\n")
    bad = create('independent-bad', 'SMITH_TCP_PORTS_ALL=2\n')
    good_original, bad_original = good.read_bytes(), bad.read_bytes()
    invoke('--migrate-config', good)
    good_migrated = good.read_bytes()
    invoke('--migrate-config', bad, success=False)
    assert good.read_bytes() == good_migrated
    assert bad.read_bytes() == bad_original
    invoke('--validate-config', good)
    print('PASS failed sibling preserves independently migrated archive')

    # Exercise recovery as an operator would: restore the exact backup, then run
    # migration again. No service or host network is active in this test.
    recovery = Path(str(good) + '.previous.bak.cftar')
    good.write_bytes(recovery.read_bytes())
    assert good.read_bytes() == good_original
    invoke('--migrate-config', good)
    invoke('--validate-config', good)
    assert payload(good)['smithproxy.startup.cfg'] == b"SMITH_INTERFACE='*'\n"
    assert recovery.read_bytes() == good_original
    print('PASS recovery restoration and subsequent migration')
