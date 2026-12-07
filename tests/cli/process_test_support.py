"""Small process-test helpers shared by current CLI and upgrade fixtures."""

from __future__ import annotations

import re
import socket


def replace_or_add_setting(text: str, name: str, value: str) -> str:
    """Set a legacy fixture value even after it leaves the stock config."""
    pattern = rf"(?m)^(\s*{re.escape(name)}\s*=\s*).*$"
    result, count = re.subn(pattern, rf"\g<1>{value}", text, count=1)
    if count == 1:
        return result
    section = re.search(r"(?m)^\s*settings\s*[:=]\s*\{", text)
    if section is None:
        raise AssertionError("settings section not found")
    return text[:section.end()] + f"\n    {name} = {value}" + text[section.end():]


def socks_connect(port: int, target_port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise AssertionError("SOCKS authentication negotiation failed")
    sock.sendall(
        b"\x05\x01\x00\x01\x7f\x00\x00\x01"
        + target_port.to_bytes(2, "big"))
    response = bytearray()
    while len(response) < 10:
        chunk = sock.recv(10 - len(response))
        if not chunk:
            raise AssertionError(f"short SOCKS response: {bytes(response)!r}")
        response.extend(chunk)
    if response[:2] != b"\x05\x00":
        raise AssertionError(f"SOCKS CONNECT failed: {bytes(response)!r}")
    return sock
