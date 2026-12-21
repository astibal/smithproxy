"""Exercise certificate generation across two independent CFtar workspaces."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/infra/sslca"))
import cftarcerts
import makecerts
import sxyca


def check_workspace(tool, packaged, root):
    # Operate exclusively on a disposable copy, even with an installed proxy.
    archive = root / "smithproxy.cftar"
    shutil.copyfile(packaged, archive)
    cftarcerts.ARCHIVE = archive
    cftarcerts.CFTAR = str(tool)

    legacy = root / "previous"
    legacy.mkdir()
    settings = root / "sslca.json"
    settings.write_text(json.dumps({"path": str(legacy), "ttl": 123}))
    subprocess.run([tool, "resource", "import", archive, "pki/ca/default/sslca.json", settings],
                   check=True)

    with cftarcerts.certificate_workspace() as workspace:
        directory = workspace.root / "certs/default"
        sxyca.init_directories(str(workspace.root))
        sxyca.init_settings("localhost", "CZ")
        sxyca.load_settings()
        assert Path(sxyca.SETTINGS["path"]) == directory
        assert sxyca.SETTINGS["ttl"] == 123
        _, issued = makecerts.generate_server_cert(*makecerts.generate_ca())

    assert not any(legacy.iterdir())
    assert not directory.exists()

    # Reopen through the public exporter to verify what was actually published.
    with cftarcerts.certificate_workspace() as workspace:
        directory = workspace.root / "certs/default"
        saved = json.loads((directory / "sslca.json").read_text())
        assert "path" not in saved and saved["ttl"] == 123
        sxyca.init_directories(str(workspace.root))
        sxyca.load_settings()
        assert Path(sxyca.SETTINGS["path"]) == directory
        assert sxyca.load_certificate(str(directory / "srv-cert.pem")) == issued
        key = sxyca.load_key(str(directory / "srv-key.pem"))
        assert key.public_key().public_numbers() == issued.public_key().public_numbers()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("these tests require Python assertions")

    with tempfile.TemporaryDirectory() as work:
        check_workspace(Path(sys.argv[1]), Path(sys.argv[2]), Path(work))
