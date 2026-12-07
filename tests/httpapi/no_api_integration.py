#!/usr/bin/env python3

"""Verify that --no-api suppresses HTTP without disabling local admin auth."""

import argparse
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import time

TLS_HELPERS = pathlib.Path(__file__).resolve().parents[1] / "tls"
sys.path.insert(0, str(TLS_HELPERS))
from starttls_socks_integration import free_port, make_config


def wait_for_socket(process, path):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output, _ = process.communicate()
            raise AssertionError(
                f"Smithproxy exited early ({process.returncode}):\n{output}")
        try:
            if stat.S_ISSOCK(path.stat().st_mode):
                return
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    raise AssertionError("local CLI socket did not become ready")


def run(args):
    executable = args.smithproxy.resolve()
    source = args.source.resolve()
    with tempfile.TemporaryDirectory(prefix="smithproxy-no-api-") as temp:
        runtime = pathlib.Path(temp)
        config = runtime / "smithproxy.cfg"
        socks_port = free_port()
        api_port = free_port()
        cli_socket = runtime / "cli.sock"
        make_config(
            source / "etc/smithproxy.cfg",
            config,
            source,
            runtime,
            socks_port,
        )

        text = config.read_text().replace(
            "accept_api = FALSE;",
            f"accept_api = TRUE;\n    http_api = {{ port = {api_port}; }};",
            1,
        )
        config.write_text(text)

        runtime_key = runtime / "gui-api.key"
        process = subprocess.Popen(
            [str(executable), "--config-file", str(config), "--no-api",
             "--admin-auth-socket", str(runtime / "admin-auth.sock"),
             "--cli-socket", str(cli_socket)],
            cwd=source,
            env={
                **os.environ,
                "SMITHPROXY_PID_FILE": str(runtime / "smithproxy.pid"),
                "SMITHPROXY_GUI_RUNTIME_KEY_FILE": str(runtime_key),
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        output = ""
        try:
            wait_for_socket(process, cli_socket)
            with socket.socket() as connection:
                connection.settimeout(0.5)
                assert connection.connect_ex(("127.0.0.1", api_port)) != 0

            assert not runtime_key.exists()
            print("HTTP API --no-api boundary: PASS")
        finally:
            process.terminate()
            try:
                output, _ = process.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
                output, _ = process.communicate(timeout=5)
            if sys.exc_info()[0] is not None:
                print("--- smithproxy stdout ---", file=sys.stderr)
                print(output, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smithproxy", type=pathlib.Path, required=True)
    parser.add_argument("--source", type=pathlib.Path, default=pathlib.Path.cwd())
    run(parser.parse_args())


if __name__ == "__main__":
    main()
