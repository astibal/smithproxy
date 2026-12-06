#!/usr/bin/env python3
"""Process coverage for the authenticated local terminal client."""

import contextlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import signal
import socket
import stat
import sys
import tempfile
import termios
import threading
import time
import unittest


CLIENT = str(Path(sys.argv.pop(1)).resolve())
LOCAL_MAGIC = b"\0SXLOC1\n"
ACK = b"SXAUTH1\n"


def receive_exact(stream: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


class LocalConsoleLab:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="smithproxy-local-console-")
        self.path = Path(self.temp.name)
        self.auth_path = self.path / "admin-auth.sock"
        self.cli_path = self.path / "cli.sock"
        self.auth = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.auth.bind(str(self.auth_path))
        self.auth.listen()
        self.cli = socket.socket(socket.AF_UNIX)
        self.cli.bind(str(self.cli_path))
        self.cli.listen()
        self.auth_path.chmod(0o660)
        self.cli_path.chmod(0o660)
        self.failures = []
        self.threads = []
        self.pid = None
        self.master = None

    def start_thread(self, target):
        def guarded():
            try:
                target()
            except BaseException as error:
                self.failures.append(error)
        thread = threading.Thread(target=guarded)
        thread.start()
        self.threads.append(thread)

    def serve_auth(self, responses, observed):
        def server():
            proof = None
            for response in responses:
                client, _ = self.auth.accept()
                with client:
                    request = json.loads(client.recv(4096))
                    observed.append(request)
                    if request["operation"] == "authenticate":
                        assert request["transport"] == "local"
                        assert len(request["handoff_proof"]) == 64
                        assert set(request["handoff_proof"]) <= set(
                            "0123456789abcdef")
                        if proof is None:
                            proof = request["handoff_proof"]
                        assert request["handoff_proof"] == proof
                    else:
                        assert request["operation"] == "initialize_password"
                        assert "handoff_proof" not in request
                    if response is not None:
                        client.sendall(json.dumps(response).encode())
        self.start_thread(server)

    def serve_cli(self, expected_ticket, observed, reply=b"FULL-ADMIN\r\n"):
        def server():
            client, _ = self.cli.accept()
            with client:
                preamble = receive_exact(client, 8 + 64 + 64)
                assert preamble[:8] == LOCAL_MAGIC
                assert preamble[72:] == expected_ticket.encode()
                observed.append(preamble)
                client.sendall(ACK)
                client.sendall(reply)
                command = receive_exact(client, 5)
                assert command == b"show\n"
                client.sendall(b"OK\r\n")
        self.start_thread(server)

    def start_client(self, username="alice"):
        pid, master = pty.fork()
        if pid == 0:
            os.execv(CLIENT, [
                CLIENT,
                "--auth-socket", str(self.auth_path),
                "--cli-socket", str(self.cli_path),
                "--user", username,
            ])
        self.pid = pid
        self.master = master
        return pid, master

    def read_until(self, needle: bytes, timeout=5) -> bytes:
        deadline = time.monotonic() + timeout
        data = b""
        while needle not in data and time.monotonic() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if not ready:
                continue
            try:
                chunk = os.read(self.master, 4096)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
        if needle not in data:
            raise AssertionError(f"missing {needle!r} in {data!r}")
        return data

    def wait(self, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            waited, status = os.waitpid(self.pid, os.WNOHANG)
            if waited == self.pid:
                self.pid = None
                return os.waitstatus_to_exitcode(status)
            time.sleep(0.02)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)
        self.pid = None
        raise AssertionError("local console process did not exit")

    def close(self):
        if self.pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(self.pid, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError):
                os.waitpid(self.pid, 0)
        if self.master is not None:
            with contextlib.suppress(OSError):
                os.close(self.master)
        self.auth.close()
        self.cli.close()
        for thread in self.threads:
            thread.join(2)
        self.temp.cleanup()
        if self.failures:
            raise self.failures[0]


class LocalConsoleProcessTests(unittest.TestCase):
    def lab(self):
        lab = LocalConsoleLab()
        self.addCleanup(lab.close)
        return lab

    def test_password_authentication_handoff_and_terminal_restore(self):
        lab = self.lab()
        ticket = secrets.token_hex(32)
        auth_requests = []
        cli_preambles = []
        lab.serve_auth([
            {"version": 1, "status": "accepted", "identity": "alice",
             "authentication_method": "password", "cli_ticket": ticket},
        ], auth_requests)
        lab.serve_cli(ticket, cli_preambles)
        pid, master = lab.start_client()
        original_terminal = termios.tcgetattr(master)
        output = lab.read_until(b"Password: ")
        self.assertNotIn(b"secret-password", output)
        self.assertNotIn(b"secret-password", Path(f"/proc/{pid}/cmdline").read_bytes())
        self.assertNotIn(b"secret-password", Path(f"/proc/{pid}/environ").read_bytes())
        os.write(master, b"secret-password\n")
        lab.read_until(b"FULL-ADMIN")
        os.write(master, b"show\n")
        lab.read_until(b"OK")
        self.assertEqual(lab.wait(), 0)
        self.assertEqual(termios.tcgetattr(master), original_terminal)
        self.assertEqual(auth_requests[0]["operation"], "authenticate")
        self.assertEqual(auth_requests[0]["password"], "secret-password")
        self.assertEqual(len(cli_preambles), 1)

    def test_rejected_and_throttled_passwords_never_reach_cli(self):
        for response, expected in [
                ({"version": 1, "status": "rejected"}, b"rejected"),
                ({"version": 1, "status": "throttled",
                  "retry_after_seconds": 17}, b"throttled")]:
            with self.subTest(status=response["status"]):
                lab = LocalConsoleLab()
                try:
                    lab.serve_auth([
                        response,
                    ], [])
                    _, master = lab.start_client()
                    lab.read_until(b"Password: ")
                    os.write(master, b"wrong-password\n")
                    output = lab.read_until(expected)
                    self.assertNotIn(b"wrong-password", output)
                    self.assertEqual(lab.wait(), 1)
                    self.cli_connection_absent(lab)
                finally:
                    lab.close()

    def test_empty_password_is_submitted_for_policy_enforcement(self):
        lab = self.lab()
        auth_requests = []
        lab.serve_auth([
            {"version": 1, "status": "rejected"},
        ], auth_requests)
        _, master = lab.start_client()
        lab.read_until(b"Password: ")
        os.write(master, b"\n")
        lab.read_until(b"rejected")
        self.assertEqual(lab.wait(), 1)
        self.assertEqual(auth_requests[0]["operation"], "authenticate")
        self.assertEqual(auth_requests[0]["password"], "")
        self.cli_connection_absent(lab)

    def test_required_initial_password_is_confirmed_and_verified(self):
        lab = self.lab()
        ticket = secrets.token_hex(32)
        auth_requests = []
        cli_preambles = []
        lab.serve_auth([
            {"version": 1, "status": "password_change_required",
             "identity": "alice"},
            {"version": 1, "status": "password_initialized"},
            {"version": 1, "status": "accepted", "identity": "alice",
             "authentication_method": "password", "cli_ticket": ticket},
        ], auth_requests)
        lab.serve_cli(ticket, cli_preambles)
        _, master = lab.start_client()
        lab.read_until(b"Password: ")
        os.write(master, b"\n")
        lab.read_until(b"New password: ")
        os.write(master, b"replacement\n")
        lab.read_until(b"Confirm new password: ")
        os.write(master, b"replacement\n")
        lab.read_until(b"FULL-ADMIN")
        os.write(master, b"show\n")
        lab.read_until(b"OK")
        self.assertEqual(lab.wait(), 0)
        self.assertEqual(
            [request["operation"] for request in auth_requests],
            ["authenticate", "initialize_password", "authenticate"])
        self.assertEqual(auth_requests[1]["password"], "replacement")
        self.assertEqual(auth_requests[2]["password"], "replacement")
        self.assertEqual(len(cli_preambles), 1)

    def test_mismatched_initial_passwords_never_reach_core(self):
        lab = self.lab()
        auth_requests = []
        lab.serve_auth([
            {"version": 1, "status": "password_change_required",
             "identity": "alice"},
        ], auth_requests)
        _, master = lab.start_client()
        lab.read_until(b"Password: ")
        os.write(master, b"\n")
        lab.read_until(b"New password: ")
        os.write(master, b"first-password\n")
        lab.read_until(b"Confirm new password: ")
        os.write(master, b"different-password\n")
        lab.read_until(b"passwords do not match")
        self.assertEqual(lab.wait(), 1)
        self.assertEqual(len(auth_requests), 1)
        self.cli_connection_absent(lab)

    def cli_connection_absent(self, lab):
        lab.cli.setblocking(False)
        with self.assertRaises(BlockingIOError):
            lab.cli.accept()

    def test_disconnects_during_authentication_fail_closed(self):
        lab = self.lab()
        lab.serve_auth([None], [])
        _, master = lab.start_client()
        lab.read_until(b"Password: ")
        os.write(master, b"password\n")
        self.assertNotEqual(lab.wait(), 0)
        self.cli_connection_absent(lab)

    def test_disconnect_before_core_ack_fails_closed(self):
        lab = self.lab()
        ticket = secrets.token_hex(32)
        lab.serve_auth([
            {"version": 1, "status": "accepted", "identity": "alice",
             "authentication_method": "password", "cli_ticket": ticket},
        ], [])

        def reject_handoff():
            client, _ = lab.cli.accept()
            with client:
                receive_exact(client, 8 + 64 + 64)
        lab.start_thread(reject_handoff)
        _, master = lab.start_client()
        lab.read_until(b"Password: ")
        os.write(master, b"password\n")
        self.assertNotEqual(lab.wait(), 0)


if __name__ == "__main__":
    unittest.main()
