#!/usr/bin/env python3
"""Drive the authenticated local administrator client from patch-runner labs."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import pty
import re
import select
import signal
import time


ANSI = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
PROMPT = re.compile(rb"smithpr[^\r\n]*[>#] $")
DEFAULT_PASSWORD = "patch-runner-admin-password"


class AdminCli:
    """Open one authenticated CLI session over a lab's protected sockets."""

    def __init__(self, client: Path, auth_socket: Path, cli_socket: Path,
                 password: str = DEFAULT_PASSWORD) -> None:
        self.client = client
        self.auth_socket = auth_socket
        self.cli_socket = cli_socket
        self.password = password
        self.pid: int | None = None
        self.terminal: int | None = None
        self._spawn()
        try:
            self._login(password_is_set=False)
        except AssertionError:
            rejected_empty_password = (
                b"administrator authentication rejected" in self._plain(self.transcript)
            )
            self.close()
            if not rejected_empty_password:
                raise
            self.transcript = bytearray()
            self._spawn()
            self._login(password_is_set=True)

    @classmethod
    def from_environment(cls) -> "AdminCli":
        """Use socket and client paths exported by ``lab-test.sh``."""
        return cls(
            Path(os.environ["SMITHPROXY_CLI_CLIENT"]),
            Path(os.environ["SMITHPROXY_ADMIN_AUTH_SOCKET"]),
            Path(os.environ["SMITHPROXY_CLI_SOCKET"]),
            os.environ.get("SMITHPROXY_ADMIN_PASSWORD", DEFAULT_PASSWORD),
        )

    def _spawn(self) -> None:
        pid, terminal = pty.fork()
        if pid == 0:
            arguments = [
                str(self.client), "--user", "admin",
                "--auth-socket", str(self.auth_socket),
                "--cli-socket", str(self.cli_socket),
            ]
            namespace_pid_file = os.environ.get("SMITHPROXY_CLI_NAMESPACE_PID_FILE")
            if namespace_pid_file:
                namespace_pid = Path(namespace_pid_file).read_text().strip()
                arguments = [
                    "nsenter",
                    f"--mount=/proc/{namespace_pid}/ns/mnt",
                    f"--net=/proc/{namespace_pid}/ns/net",
                    *arguments,
                ]
                os.execvp(arguments[0], arguments)
            os.execv(str(self.client), arguments)
        self.pid = pid
        self.terminal = terminal
        self.transcript = bytearray()

    @staticmethod
    def _plain(data: bytes | bytearray) -> bytes:
        return ANSI.sub(b"", bytes(data)).replace(b"\r", b"")

    def _read_until(self, patterns: tuple[bytes | re.Pattern[bytes], ...],
                    timeout: float = 20.0) -> bytes:
        deadline = time.monotonic() + timeout
        data = bytearray()
        matched = False
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.terminal], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(self.terminal, 65536)
                except OSError as error:
                    raise AssertionError(
                        f"smithproxy-cli closed unexpectedly: {self._plain(data)!r}") from error
                if not chunk:
                    break
                data.extend(chunk)
                self.transcript.extend(chunk)
            elif matched:
                return self._plain(data)
            plain = self._plain(data)
            matched = any(
                pattern.search(plain) if hasattr(pattern, "search") else pattern in plain
                for pattern in patterns
            )
        raise AssertionError(
            f"smithproxy-cli timed out waiting for {patterns!r}: {self._plain(data)!r}")

    def _write_line(self, value: str) -> None:
        os.write(self.terminal, value.encode() + b"\n")

    def _login(self, password_is_set: bool) -> None:
        self._read_until((b"Password: ",))
        if password_is_set:
            self._write_line(self.password)
            self._read_until((PROMPT,))
            return
        self._write_line("")
        self._read_until((b"New password: ",))
        self._write_line(self.password)
        self._read_until((b"Confirm new password: ",))
        self._write_line(self.password)
        self._read_until((PROMPT,))

    def command(self, line: str) -> str:
        """Execute one command and return its plain-text response."""
        self._write_line(line)
        return self._read_until((PROMPT,)).decode("utf-8", "replace")

    def close(self) -> None:
        if self.pid is None:
            return
        try:
            os.kill(self.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            waited, _ = os.waitpid(self.pid, os.WNOHANG)
            if waited == self.pid:
                break
            time.sleep(0.02)
        else:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        os.close(self.terminal)
        self.pid = None
        self.terminal = None

    def __enter__(self) -> "AdminCli":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commands", nargs="+")
    args = parser.parse_args()
    with AdminCli.from_environment() as cli:
        for command in args.commands:
            print(cli.command(command), end="")


if __name__ == "__main__":
    main()
