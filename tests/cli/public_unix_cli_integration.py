#!/usr/bin/env python3
"""Exercise the real Core process through its public Unix CLI ingress."""

import argparse
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time


TLS_HELPERS = Path(__file__).resolve().parents[1] / "tls"
sys.path.insert(0, str(TLS_HELPERS))
from starttls_socks_integration import free_port, make_config


SSH_HANDOFF_MAGIC = b"\0SXSSH1\n"
GUI_HANDOFF_MAGIC = b"\0SXGUI1\n"
COMPONENT_PROOF_SIZE = 64
CLI_TICKET_SIZE = 64


def wait_for_socket(path: Path, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"Smithproxy exited early: {process.stdout.read()}")
        try:
            mode = path.stat().st_mode
            if stat.S_ISSOCK(mode):
                return
        except FileNotFoundError:
            pass
        time.sleep(0.05)
    raise AssertionError("public Unix CLI socket did not become ready")


def connect(path: Path) -> socket.socket:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(2)
    client.connect(str(path))
    return client


def connect_abstract_internal(process: subprocess.Popen[str]) -> socket.socket:
    path = f"\0smithproxy-cli-{process.pid}"
    deadline = time.monotonic() + 5
    while True:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(2)
        try:
            client.connect(path)
            return client
        except ConnectionRefusedError:
            client.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def assert_rejected(path: Path, preamble: bytes) -> None:
    with connect(path) as client:
        client.sendall(preamble)
        client.shutdown(socket.SHUT_WR)
        try:
            response = client.recv(4096)
        except ConnectionResetError:
            response = b""
        assert response == b"", response


def run(args: argparse.Namespace) -> None:
    executable = args.smithproxy.resolve()
    source = args.source.resolve()
    with tempfile.TemporaryDirectory(prefix="smithproxy-public-cli-") as temp:
        runtime = Path(temp)
        config = runtime / "smithproxy.cfg"
        cli_socket = runtime / "cli.sock"
        auth_socket = runtime / "admin-auth.sock"
        make_config(
            source / "etc/smithproxy.cfg",
            config,
            source,
            runtime,
            free_port(),
        )

        process = subprocess.Popen(
            [str(executable), "--config-file", str(config),
             "--admin-auth-socket", str(auth_socket),
             "--cli-socket", str(cli_socket)],
            cwd=source,
            env={**os.environ, "SMITHPROXY_PID_FILE": str(runtime / "smithproxy.pid")},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output = ""
        try:
            wait_for_socket(cli_socket, process)
            socket_mode = stat.S_IMODE(cli_socket.stat().st_mode)
            assert socket_mode == 0o660, oct(socket_mode)

            # The abstract Core ingress is discoverable but belongs exclusively
            # to the broker child PID. A same-UID process must not bypass the
            # public preamble by sending the legacy internal handshake directly.
            with connect_abstract_internal(process) as internal:
                internal.sendall(b"SCCL\x01\x00\x00\x00")
                internal.shutdown(socket.SHUT_WR)
                try:
                    response = internal.recv(4096)
                except ConnectionResetError:
                    response = b""
                assert response == b"", response

            # Every local caller needs a complete component proof and a Core-
            # issued ticket. Missing, malformed and forged handoffs all fail
            # closed; there is no UID-only compatibility path.
            assert_rejected(cli_socket, b"")
            assert_rejected(cli_socket, b"\0")
            assert_rejected(
                cli_socket,
                b"\0BROKEN\n" + b"a" * COMPONENT_PROOF_SIZE + b"b" * CLI_TICKET_SIZE,
            )
            assert_rejected(
                cli_socket,
                GUI_HANDOFF_MAGIC + b"g" * COMPONENT_PROOF_SIZE + b"b" * CLI_TICKET_SIZE,
            )
            assert_rejected(
                cli_socket,
                GUI_HANDOFF_MAGIC + b"a" * COMPONENT_PROOF_SIZE + b"g" * CLI_TICKET_SIZE,
            )
            assert_rejected(
                cli_socket,
                SSH_HANDOFF_MAGIC + b"a" * COMPONENT_PROOF_SIZE + b"b" * CLI_TICKET_SIZE,
            )
            assert_rejected(
                cli_socket,
                GUI_HANDOFF_MAGIC + b"a" * COMPONENT_PROOF_SIZE + b"b" * CLI_TICKET_SIZE,
            )
            print("public Unix CLI ingress security contract: PASS")
        finally:
            process.terminate()
            try:
                output, _ = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                output, _ = process.communicate(timeout=5)
            if sys.exc_info()[0] is not None:
                print("--- smithproxy stdout ---", file=sys.stderr)
                print(output, file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smithproxy", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=Path.cwd())
    run(parser.parse_args())


if __name__ == "__main__":
    main()
