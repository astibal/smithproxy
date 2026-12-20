#!/usr/bin/env python3
"""Process tests for first-start administrative SSH identity provisioning."""

import argparse
import io
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

from authenticated_cli import AuthenticatedCli


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def configure_archive(cftar, source, destination, ssh_port, data_dir=None, *, enable_gre=False):
    with tarfile.open(source) as archive:
        entries = [(entry, archive.extractfile(entry).read()) for entry in archive]

    updated = []
    for entry, content in entries:
        if entry.name == "pki/admin/ssh/hostkeys/ed25519":
            continue
        if entry.name == "smithproxy.cfg":
            text = content.decode()
            if enable_gre:
                text, count = re.subn(
                    r"(remote\s*=\s*\{\s*enabled\s*=\s*)false\b", r"\1true", text, count=1, flags=re.I)
                assert count == 1, "missing remote capture configuration"
            if data_dir is not None:
                text = text.replace("/var/smithproxy/data", str(data_dir))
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
    process.terminate()
    try:
        output, _ = process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate(timeout=5)
    raise AssertionError(
        f"timed out waiting for {description}:\n{output}")


def unix_ready(path, socket_type=socket.SOCK_STREAM):
    def ready():
        try:
            with socket.socket(socket.AF_UNIX, socket_type) as client:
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


def launch(binary, archive, runtime, auth_socket, cli_socket, run_as=None):
    command = [
        str(binary), "--config-file", str(archive), "--no-api",
        "--admin-auth-socket", str(auth_socket),
        "--cli-socket", str(cli_socket), "--debug",
    ]
    if run_as is not None:
        command.extend(("--run-as", run_as))
    return subprocess.Popen(
        command,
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
    default_archive = args.native_archive.resolve()

    with tempfile.TemporaryDirectory(
            prefix="smithproxy-admin-ssh-identity-", dir="/var/tmp") as temporary:
        root = Path(temporary)

        writable = root / "writable"
        writable.mkdir()
        writable_archive = writable / "smithproxy.cftar"
        writable_port = free_port()
        configure_archive(cftar, default_archive, writable_archive, writable_port)
        writable_auth = writable / "admin-auth.sock"
        writable_cli = writable / "cli.sock"
        process = launch(
            binary, writable_archive, writable, writable_auth, writable_cli)
        cli = None
        try:
            wait_until(
                process,
                unix_ready(str(writable_auth), socket.SOCK_SEQPACKET),
                "admin authentication")
            wait_until(process, unix_ready(str(writable_cli)), "local CLI")
            wait_until(process, tcp_ready(writable_port), "administrative SSH")
            cli = AuthenticatedCli(
                binary.with_name("smithproxy-cli"), writable_auth, writable_cli)
            listed = subprocess.run(
                [str(cftar), "list", str(writable_archive)],
                check=True, capture_output=True, text=True).stdout
            assert "pki/admin/ssh/hostkeys/ed25519" in listed

            admin_auth = cli.command_ok("diag sys admin-auth status")
            assert "Administrator authentication listener:" in admin_auth
            assert "provider running: yes" in admin_auth
            assert f"socket path: {writable_auth}" in admin_auth
            assert "socket listening:" in admin_auth

            credentials = cli.command_ok("diag sys runtime-credentials status")
            assert "Runtime credential workers:" in credentials
            assert "Management API credential:" in credentials
            assert "Gateway credential:" in credentials
            assert "current generation present:" in credentials
            assert "previous generation present:" in credentials

            ssh_status = cli.command_ok("diag sys ssh status")
            assert "Administrative SSH listener:" in ssh_status
            assert "configured: yes" in ssh_status
            assert f"effective port: {writable_port}" in ssh_status
            assert "host key present: yes" in ssh_status
            assert "host key valid: yes" in ssh_status
            assert "authentication failures:" in ssh_status
            assert "worker start failures:" in ssh_status

            get_key = [
                str(cftar), "get", str(writable_archive),
                "pki/admin/ssh/hostkeys/ed25519",
            ]
            original = subprocess.run(
                get_key, check=True, capture_output=True).stdout
            cancelled = cli.command_until(
                "execute ssh host-key regenerate", "[y/N]")
            cancelled += cli.command("n")
            after_cancel = subprocess.run(
                get_key, check=True, capture_output=True).stdout
            assert original == after_cancel
            assert "Administrative SSH host key regenerated" not in cancelled

            regenerated = cli.command_until(
                "execute ssh host-key regenerate", "[y/N]")
            regenerated += cli.command_ok("y")
            replacement = subprocess.run(
                get_key, check=True, capture_output=True).stdout
            assert original != replacement
            assert "Restart Smithproxy to activate it" in regenerated
        finally:
            if cli is not None:
                cli.close()
            output = stop(process)
        assert "invalid CfgTar resource path: gui.cfg" not in output

        # Exercise the complete protected handoff with Core and its internal
        # broker running as the configured workspace account.  The client
        # verifies the broker process identity against the public socket owner
        # before it releases the authenticated ticket.
        if os.geteuid() == 0:
            service = pwd.getpwnam("nobody")
            root.chmod(0o755)
            run_as_runtime = root / "run-as"
            run_as_runtime.mkdir()
            run_as_archive = run_as_runtime / "smithproxy.cftar"
            run_as_port = free_port()
            configure_archive(
                cftar, default_archive, run_as_archive, run_as_port)
            os.chown(run_as_runtime, service.pw_uid, service.pw_gid)
            os.chown(run_as_archive, service.pw_uid, service.pw_gid)
            run_as_auth = run_as_runtime / "admin-auth.sock"
            run_as_cli = run_as_runtime / "cli.sock"
            process = launch(
                binary, run_as_archive, run_as_runtime,
                run_as_auth, run_as_cli, service.pw_name)
            cli = None
            try:
                wait_until(
                    process,
                    unix_ready(str(run_as_auth), socket.SOCK_SEQPACKET),
                    "run-as administrator authentication")
                wait_until(
                    process, unix_ready(str(run_as_cli)), "run-as local CLI")
                cli = AuthenticatedCli(
                    binary.with_name("smithproxy-cli"),
                    run_as_auth,
                    run_as_cli,
                )
                status = cli.command_ok("diag sys admin-auth status")
                assert "Administrator authentication listener:" in status
                assert "provider running: yes" in status
            finally:
                if cli is not None:
                    cli.close()
                output = stop(process)
            assert "cannot initialize CLI broker" not in output

        # A privileged test process can bypass ordinary read-only directory
        # modes. Keep the degradation assertion for normal developer runs;
        # root P8 still covers provisioning, diagnostics and regeneration.
        if os.geteuid() == 0:
            print("administrative SSH identity startup: PASS "
                  "(read-only degradation skipped as root)")
            return

        locked = root / "locked"
        locked.mkdir()
        locked_archive = locked / "smithproxy.cftar"
        configure_archive(cftar, default_archive, locked_archive, free_port())
        # Prepare admin.cfg while the archive is writable, then remove only the
        # host key so the locked run exercises SSH degradation rather than
        # failing the mandatory administrator bootstrap.
        preparation_auth = locked / "preparation-auth.sock"
        preparation_cli = locked / "preparation-cli.sock"
        process = launch(
            binary, locked_archive, locked,
            preparation_auth, preparation_cli)
        preparation = None
        try:
            wait_until(
                process,
                unix_ready(str(preparation_auth), socket.SOCK_SEQPACKET),
                "admin preparation")
            wait_until(process, unix_ready(str(preparation_cli)), "CLI preparation")
            preparation = AuthenticatedCli(
                binary.with_name("smithproxy-cli"),
                preparation_auth,
                preparation_cli,
            )
        finally:
            if preparation is not None:
                preparation.close()
            stop(process)
        subprocess.run(
            [str(cftar), "resource", "remove", str(locked_archive),
             "pki/admin/ssh/hostkeys/ed25519"],
            check=True, capture_output=True, text=True)

        degraded_runtime = root / "degraded-runtime"
        degraded_runtime.mkdir()
        degraded_runtime.chmod(0o777)
        locked_auth = degraded_runtime / "admin-auth.sock"
        locked_cli = degraded_runtime / "cli.sock"
        root.chmod(0o755)
        locked_archive.chmod(0o600)
        locked.chmod(0o500)
        process = launch(
            binary,
            locked_archive,
            degraded_runtime,
            locked_auth,
            locked_cli,
        )
        degraded_cli = None
        try:
            wait_until(
                process,
                unix_ready(str(locked_auth), socket.SOCK_SEQPACKET),
                "degraded admin authentication")
            wait_until(process, unix_ready(str(locked_cli)), "degraded local CLI")
            degraded_cli = AuthenticatedCli(
                binary.with_name("smithproxy-cli"),
                locked_auth,
                locked_cli,
                password_is_set=True,
            )
            assert "configured: yes" in degraded_cli.command_ok(
                "diag sys ssh status")
            time.sleep(0.5)
            assert process.poll() is None
        finally:
            if degraded_cli is not None:
                degraded_cli.close()
            output = stop(process)
            locked.chmod(0o700)
        assert "proxy started without administrative SSH" in output, output
        print("administrative SSH identity startup: PASS")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smithproxy", type=Path, required=True)
    parser.add_argument("--native-archive", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
