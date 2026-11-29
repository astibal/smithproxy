#!/usr/bin/env python3
"""Process tests for first-start administrative SSH identity provisioning."""

import argparse
import io
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def configure_archive(cftar, source, destination, ssh_port):
    with tarfile.open(source) as archive:
        entries = [(entry, archive.extractfile(entry).read()) for entry in archive]

    updated = []
    for entry, content in entries:
        if entry.name == "pki/admin/ssh/hostkeys/ed25519":
            continue
        if entry.name == "smithproxy.cfg":
            text = content.decode()
            text = text.replace("accept_tproxy = TRUE;", "accept_tproxy = FALSE;", 1)
            text = text.replace("accept_redirect = TRUE;", "accept_redirect = FALSE;", 1)
            text = text.replace("accept_socks = TRUE;", "accept_socks = FALSE;", 1)
            text = re.sub(
                r"(ssh\s*=\s*\{.*?enabled\s*=\s*)FALSE;",
                r"\1TRUE;",
                text,
                count=1,
                flags=re.DOTALL,
            )
            text = re.sub(
                r"(ssh\s*=\s*\{.*?port\s*=\s*)2200;",
                rf"\g<1>{ssh_port};",
                text,
                count=1,
                flags=re.DOTALL,
            )
            if "*_internal_*" not in text:
                text += '\n*_internal_* = { version = "0.9.32"; schema = 1055; };\n'
            content = text.encode()
            entry.size = len(content)
        updated.append((entry, content))

    with tarfile.open(destination, "w", format=tarfile.USTAR_FORMAT) as archive:
        for entry, content in updated:
            archive.addfile(entry, io.BytesIO(content))

    # Rewrite once through the product tool. CfgTar installation compares the
    # canonical archive generation, not Python tarfile's byte representation.
    resource = destination.parent / "canonical-resource.txt"
    resource.write_text("identity startup test\n")
    subprocess.run(
        [str(cftar), "resource", "import", str(destination),
         "templates/replacement/en/test.txt", str(resource)],
        check=True, capture_output=True, text=True)


def wait_until(process, predicate, description, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output, _ = process.communicate()
            raise AssertionError(
                f"Smithproxy exited while waiting for {description}:\n{output}")
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {description}")


def unix_ready(path):
    def ready():
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(0.1)
                client.connect(path)
            return True
        except OSError:
            return False
    return ready


def tcp_ready(port):
    def ready():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            return False
    return ready


def launch(binary, archive, runtime, cli_socket):
    return subprocess.Popen(
        [str(binary), "--config-file", str(archive), "--no-api", "--no-console",
         "--cli-socket", str(cli_socket), "--debug"],
        env={**os.environ, "SMITHPROXY_PID_FILE": str(runtime / "smithproxy.pid")},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def stop(process):
    process.terminate()
    try:
        return process.communicate(timeout=20)[0]
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate(timeout=5)[0]


def run(args):
    binary = args.smithproxy.resolve()
    cftar = binary.with_name("smithproxy-cftar")
    default_archive = binary.parent / "defaults" / "smithproxy.cftar"

    with tempfile.TemporaryDirectory(prefix="smithproxy-admin-ssh-identity-") as temporary:
        root = Path(temporary)

        writable = root / "writable"
        writable.mkdir()
        writable_archive = writable / "smithproxy.cftar"
        writable_port = free_port()
        configure_archive(cftar, default_archive, writable_archive, writable_port)
        writable_cli = writable / "cli.sock"
        process = launch(binary, writable_archive, writable, writable_cli)
        try:
            wait_until(process, unix_ready(str(writable_cli)), "local CLI")
            wait_until(process, tcp_ready(writable_port), "administrative SSH")
            listed = subprocess.run(
                [str(cftar), "list", str(writable_archive)],
                check=True, capture_output=True, text=True).stdout
            assert "pki/admin/ssh/hostkeys/ed25519" in listed
        finally:
            stop(process)

        locked = root / "locked"
        locked.mkdir()
        locked_archive = locked / "smithproxy.cftar"
        configure_archive(cftar, default_archive, locked_archive, free_port())
        locked_cli = root / "locked-cli.sock"
        locked.chmod(0o500)
        process = launch(binary, locked_archive, root, locked_cli)
        try:
            wait_until(process, unix_ready(str(locked_cli)), "degraded local CLI")
            time.sleep(0.5)
            assert process.poll() is None
        finally:
            output = stop(process)
            locked.chmod(0o700)
        assert "proxy started without administrative SSH" in output, output
        print("administrative SSH identity startup: PASS")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smithproxy", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
