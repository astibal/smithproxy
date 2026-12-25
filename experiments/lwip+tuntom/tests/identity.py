"""Generate disposable credentials for one offline socle test process."""
import pathlib
import subprocess
import sys
import tempfile


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True)


def provision(directory):
    """Issue distinct SSLFactory and responder identities from a test root."""
    openssl(directory, "req", "-new", "-x509", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-days", "1",
            "-subj", "/CN=PoC test CA", "-keyout", "ca-key.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-out", "ca-cert.pem")

    for serial, role in enumerate(("srv", "cl", "portal", "peer"), 2):
        name = "endpoint.test" if role == "peer" else f"{role}.test"

        openssl(directory, "req", "-new", "-nodes", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-subj", f"/CN={name}",
                "-addext", f"subjectAltName=DNS:{name}", "-out", "leaf.csr",
                "-keyout", f"{role}-key.pem")
        openssl(directory, "x509", "-req", "-in", "leaf.csr", "-days", "1",
                "-set_serial", str(serial), "-copy_extensions", "copy",
                "-CA", "ca-cert.pem", "-CAkey", "ca-key.pem", "-out", f"{role}-cert.pem")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="vtcp-test-") as directory:
        provision(pathlib.Path(directory))
        result = subprocess.run([*sys.argv[1:], directory])
        sys.exit(result.returncode)
