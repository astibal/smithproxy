"""Historical plaintext CLI driver used only against pre-admin-stack binaries.

Current Smithproxy must never expose this transport. Upgrade tests retain the
minimal client solely to create and inspect fixtures with an older executable.
"""

from __future__ import annotations

import re
import socket
import time


TELNET = re.compile(rb"\xff[\xfb-\xfe].")
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


class LegacyAdminCli:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.settimeout(0.15)
        self.transcript = bytearray()
        self.read()

    def read(self, wait: float = 0.1) -> str:
        time.sleep(wait)
        chunks = bytearray()
        while True:
            try:
                part = self.sock.recv(65536)
            except TimeoutError:
                break
            if not part:
                break
            chunks.extend(part)
        self.transcript.extend(chunks)
        decoded = TELNET.sub(b"", chunks).decode("utf-8", "replace")
        return ANSI.sub("", decoded)

    def command(self, line: str) -> str:
        self.sock.sendall(line.encode() + b"\r\n")
        return self.read()

    def command_ok(self, line: str) -> str:
        output = self.command(line)
        if "% command handler failed" in output:
            raise AssertionError(f"command failed: {line}\n{output}")
        return output

    def close(self) -> None:
        self.sock.close()
