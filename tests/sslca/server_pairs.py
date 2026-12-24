"""Exercise provisioning with temporary authorities. No installed PKI is used."""
import os
import sys
import tempfile
from pathlib import Path

from cryptography import x509

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/infra/sslca"))
import makecerts
import sxyca


def provision(root, ca_type="ec"):
    sxyca.init_directories(str(root))
    sxyca.init_settings("localhost", "CZ", def_subj_srv="localhost")
    sxyca.load_settings()
    ca = makecerts.generate_ca(ca_type)
    makecerts.generate_server_cert(*ca)
    directory = Path(sxyca.SETTINGS["path"])
    original = (directory / "srv-cert.pem").read_bytes()
    pending = list(makecerts.pending_ec_pairs(False))
    assert pending == ["-ec256", "-ec384"]

    for suffix in pending:
        key, cert = makecerts.generate_server_cert(*ca, suffix)
        saved = sxyca.load_certificate(str(directory / f"srv-cert{suffix}.pem"))
        path = directory / f"srv-key{suffix}.pem"
        assert path.stat().st_mode & 0o777 == 0o600
        assert saved == cert
        assert cert.public_key().key_size == int(suffix[-3:])
        assert cert.public_key().public_numbers() == sxyca.load_key(str(path)).public_key().public_numbers()
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        assert usage.digital_signature and not usage.key_encipherment

    assert not list(makecerts.pending_ec_pairs(False))
    assert list(makecerts.pending_ec_pairs(True)) == pending
    assert (directory / "srv-cert.pem").read_bytes() == original
    return directory, ca


if __name__ == "__main__":
    for kind in ("ec", "rsa"):
        with tempfile.TemporaryDirectory() as work:
            folder, _ = provision(Path(work), kind)
            os.unlink(folder / "srv-cert-ec256.pem")

            try:
                list(makecerts.pending_ec_pairs(False))
            except ValueError:
                assert (folder / "srv-key-ec256.pem").exists()
            else:
                raise AssertionError("partial pair would have been overwritten")

            print("PASS", kind)
