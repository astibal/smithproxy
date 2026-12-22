"""Start twice with production directory modes and no socket path overrides."""

import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from admin_ssh_identity_startup import configure_archive, free_port, stop, tcp_ready, wait_until
from authenticated_cli import AuthenticatedCli


def check_path(path, owner, mode, kind):
    info = path.lstat()
    assert (info.st_uid, info.st_gid) == (owner.pw_uid, owner.pw_gid), path
    assert stat.S_IMODE(info.st_mode) == mode, path
    assert kind(info.st_mode), path


def check_ssh_policy(console, archive):
    # A pure addition must leave the issuing CLI alive for the next command.
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/"
    console.command_ok("configure admin")
    console.command_ok("edit administrators admin")
    console.command_ok(f"toggle ssh_authorized_keys {key}")
    output = console.command_ok("show")
    assert key in output, output

    # A policy change can revoke this session. Verify the committed state
    # directly, then exercise a fresh local login after restarting the service.
    console._write_line("set ssh_password_authentication false")
    for _ in range(100):
        with tarfile.open(archive) as current:
            admin = current.extractfile("admin.cfg").read()
        if b"ssh_password_authentication = false" in admin.lower():
            assert b"ssh_authorized_keys" in admin and key.encode() in admin
            return
        time.sleep(0.05)
    raise AssertionError("SSH password policy was not persisted")


def run(binary, source):
    try:
        service = pwd.getpwnam("sx")
    except KeyError:
        service = pwd.getpwnam("nobody")
    assert service.pw_uid != 0
    check_path(Path("/run"), pwd.getpwnam("root"), 0o755, stat.S_ISDIR)
    directory = Path("/run/smithproxy")
    auth = directory / "admin-auth.sock"
    cli = directory / "cli.sock"

    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        archive = Path(tmp) / "smithproxy.cftar"
        port = free_port()
        configure_archive(binary.with_name("smithproxy-cftar"), source, archive, port, data_dir=tmp)
        os.chown(tmp, service.pw_uid, service.pw_gid)
        os.chown(archive, service.pw_uid, service.pw_gid)

        for restart in (False, True):
            process = subprocess.Popen(
                [str(binary), "--config-file", str(archive), "--run-as", service.pw_name,
                 "--no-api", "--no-pidfile"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                wait_until(process, tcp_ready(port), "SSH listener")
                wait_until(process, lambda: auth.is_socket() and cli.is_socket(), "CLI sockets")
                check_path(directory, service, 0o750, stat.S_ISDIR)
                check_path(auth, service, 0o660, stat.S_ISSOCK)
                check_path(cli, service, 0o660, stat.S_ISSOCK)
                assert not Path("/run/smithproxy-cli.sock").exists()

                with AuthenticatedCli(binary.with_name("smithproxy-cli"), None, None,
                                      password_is_set=restart) as console:
                    assert "provider running: yes" in console.command_ok("diag sys admin-auth status")
                    assert "host key valid: yes" in console.command_ok("diag sys ssh status")
                    assert "config saved successfully." in console.command_ok("save config")
                    if not restart:
                        check_ssh_policy(console, archive)
            finally:
                output = stop(process)
            assert process.returncode == 0, output
            assert "state save failed" not in output, output
            assert "did not stop cleanly" not in output, output
            assert not auth.exists() and not cli.exists(), "stale administrator socket"
        print(f"Default CLI paths and restart as {service.pw_name}: PASS")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
