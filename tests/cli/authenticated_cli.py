#!/usr/bin/env python3
"""Small PTY driver for the authenticated ``smithproxy-cli`` test client."""

from __future__ import annotations

import os
from pathlib import Path
import pty
import re
import select
import signal
import time


ANSI = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
PROMPT = re.compile(rb"smithpr[^\r\n]*[>#] $")


class AuthenticatedCli:
    """Authenticate through the admin socket and expose command helpers.

    A fresh archive has an unset ``admin`` password.  The driver completes the
    mandatory initialization transaction once, then leaves password policy and
    protected CLI handoff coverage to the real client and server components.
    """

    def __init__(self, client: Path, auth_socket: Path | None, cli_socket: Path | None,
                 password: str = "test-admin-password",
                 password_is_set: bool = False) -> None:
        self.client = client
        self.auth_socket = auth_socket
        self.cli_socket = cli_socket
        self.password = password
        self.password_is_set = password_is_set
        self.transcript = bytearray()
        self.pid = None
        self.terminal = None
        self._spawn()
        try:
            self._login()
        except AssertionError:
            rejected_existing_password = (
                not password_is_set and
                b"administrator authentication rejected" in self._plain(self.transcript)
            )
            self.close()
            if not rejected_existing_password:
                raise
            self.password_is_set = True
            self.transcript.clear()
            self._spawn()
            self._login()

    def _spawn(self) -> None:
        pid, terminal = pty.fork()
        if pid == 0:
            command = [str(self.client), "--user", "admin"]
            if self.auth_socket is not None:
                command.extend(("--auth-socket", str(self.auth_socket)))
            if self.cli_socket is not None:
                command.extend(("--cli-socket", str(self.cli_socket)))
            os.execv(str(self.client), command)
        self.pid = pid
        self.terminal = terminal

    @staticmethod
    def _plain(data: bytes) -> bytes:
        return ANSI.sub(b"", data).replace(b"\r", b"")

    def _read_until(self, patterns: tuple[bytes | re.Pattern[bytes], ...],
                    timeout: float = 10.0) -> tuple[bytes, int]:
        deadline = time.monotonic() + timeout
        data = bytearray()
        matched_index = None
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
            elif matched_index is not None:
                # libcli redraws the prompt after every typed character.  A
                # short quiet period distinguishes the final prompt from an
                # intermediate line-editor redraw.
                return bytes(data), matched_index
            plain = self._plain(data)
            for index, pattern in enumerate(patterns):
                matched = pattern.search(plain) if hasattr(pattern, "search") else pattern in plain
                if matched:
                    matched_index = index
                    break
        raise AssertionError(
            f"smithproxy-cli timed out waiting for {patterns!r}: {self._plain(data)!r}")

    def _write_line(self, value: str) -> None:
        os.write(self.terminal, value.encode() + b"\n")

    def _login(self) -> None:
        self._read_until((b"Password: ",))
        if self.password_is_set:
            self._write_line(self.password)
            self._read_until((PROMPT,), timeout=20.0)
            return

        # A new administrator deliberately starts with an empty password.
        self._write_line("")
        self._read_until((b"New password: ",))
        self._write_line(self.password)
        self._read_until((b"Confirm new password: ",))
        self._write_line(self.password)
        self._read_until((PROMPT,), timeout=20.0)

    def command(self, line: str) -> str:
        self._write_line(line)
        output, _ = self._read_until((PROMPT,))
        return self._plain(output).decode("utf-8", "replace")

    def command_until(self, line: str, needle: str) -> str:
        """Send a command whose next state is an interactive confirmation."""
        self._write_line(line)
        output, _ = self._read_until((needle.encode(),))
        return self._plain(output).decode("utf-8", "replace")

    def command_ok(self, line: str) -> str:
        output = self.command(line)
        if "% command handler failed" in output:
            raise AssertionError(f"command failed: {line}\n{output}")
        return output

    def command_failed(self, line: str) -> str:
        output = self.command(line)
        if "% command handler failed" not in output:
            raise AssertionError(f"command unexpectedly succeeded: {line}\n{output}")
        return output

    def close(self) -> None:
        if getattr(self, "pid", None) is None:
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

    def __enter__(self) -> "AuthenticatedCli":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
