#!/usr/bin/env python3

"""Verify that --no-gui removes every GUI authentication entrance."""

import argparse
import http.client
import json
import os
import pathlib
import subprocess
import sys
import tempfile

from http_api_integration import api_request, wait_for_api
from core_api_contract import assert_registry_contract

TLS_HELPERS = pathlib.Path(__file__).resolve().parents[1] / "tls"
sys.path.insert(0, str(TLS_HELPERS))
from starttls_socks_integration import free_port, make_config


def run(args):
    executable = args.smithproxy.resolve()
    source = args.source.resolve()
    endpoints = assert_registry_contract(source)
    with tempfile.TemporaryDirectory(prefix="smithproxy-no-gui-") as temp:
        runtime = pathlib.Path(temp)
        config = runtime / "smithproxy.cfg"
        api_port = free_port()
        api_key = "smithproxy-no-gui-api-key"
        make_config(
            source / "etc/smithproxy.cfg",
            config,
            source,
            runtime,
            free_port(),
        )

        text = config.read_text()
        api_settings = f'''accept_api = TRUE;
    http_api = {{
        keys = [ "{api_key}" ];
        loopback_only = TRUE;
        allow_api_header = TRUE;
        port = {api_port};
        pam_login = FALSE;
    }};'''
        text = text.replace("accept_api = FALSE;", api_settings, 1)
        text = text.replace(
            "settings = {",
            "settings = {\n"
            "    webhook = { enabled = true; url = \"https://configured.invalid/\"; "
            "tls_verify = false; api_override = true; };",
            1,
        )
        config.write_text(text)

        runtime_key = runtime / "gui-api.key"
        process = subprocess.Popen(
            [str(executable), "--config-file", str(config), "--no-gui",
             "--admin-auth-socket", str(runtime / "admin-auth.sock"),
             "--cli-socket", str(runtime / "cli.sock")],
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
            wait_for_api(process, api_port, headers={"X-API-Key": api_key})

            status, _, payload = api_request(
                api_port,
                "GET",
                "/api/config/state",
                headers={"X-API-Key": api_key},
            )
            assert status == 200, (status, payload)

            status, _, authorization = api_request(
                api_port,
                "POST",
                "/api/authorize",
                body=json.dumps({"access_key": api_key}),
                headers={"Content-Type": "application/json"},
            )
            assert status == 200, (status, authorization)
            authorized = json.loads(authorization)
            assert authorized.get("auth_token")
            assert authorized.get("csrf_token")

            status, _, lease_payload = api_request(
                api_port,
                "POST",
                "/api/v2/webhook/lease",
                body=json.dumps({
                    **authorized,
                    "params": {
                        "url": "http://127.0.0.1:9/",
                        "tls_verify": False,
                        "ttl_seconds": 60,
                        "synchronous_mode": True,
                    },
                }),
                headers={"Content-Type": "application/json"},
            )
            assert status == 201, (status, lease_payload)
            lease = json.loads(lease_payload)
            assert lease.get("status") == "acquired", lease

            status, _, release_payload = api_request(
                api_port,
                "POST",
                "/api/v2/webhook/lease/release",
                body=json.dumps({
                    **authorized,
                    "params": {"lease_id": lease["lease_id"]},
                }),
                headers={"Content-Type": "application/json"},
            )
            assert status == 200, (status, release_payload)
            assert json.loads(release_payload).get("status") == "released"

            gui_endpoints = tuple(
                endpoint for endpoint in endpoints
                if endpoint.surface == "gui")
            for endpoint in gui_endpoints:
                try:
                    status, _, _ = api_request(
                        api_port,
                        endpoint.method,
                        endpoint.path,
                        body="{}" if endpoint.method != "GET" else None,
                        headers={"Content-Type": "application/json"},
                    )
                    assert status == 404, (endpoint.route, status)
                except http.client.RemoteDisconnected:
                    # Some libmicrohttpd versions close an unregistered POST
                    # route instead of synthesizing a 404. Both outcomes prove
                    # that the GUI-only operation is not exposed.
                    pass

            assert not runtime_key.exists()
            print("HTTP API --no-gui boundary: PASS")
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
