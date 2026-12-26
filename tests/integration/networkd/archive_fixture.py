"""Convert trusted combined test fixtures into the two-document CFtar layout."""
import io
import re
from pathlib import Path
import tarfile


def separate_network(path):
    """Preserve every archive entry and split the final fixture-only section."""
    path = Path(path)
    with tarfile.open(path) as archive:
        entries = [(entry, archive.extractfile(entry).read()) for entry in archive.getmembers()]
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for entry, data in entries:
            if entry.name == 'smithproxy.cfg':
                matches = list(re.finditer(rb'\bnetwork\s*=', data))
                assert matches, 'fixture has no final network section'
                offset = matches[-1].start()
                extra = data[offset:]
                data = data[:offset]
                info = tarfile.TarInfo('network.cfg')
                info.mode = 0o600
                info.size = len(extra)
                archive.addfile(info, io.BytesIO(extra))
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    path.write_bytes(result.getvalue())
