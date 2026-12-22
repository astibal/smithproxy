#!/usr/bin/env python3
"""Verify that schema 1057 removes the retired CLI enable password."""

import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import tarfile
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[2]


def archive_contents(path: Path) -> dict[str, bytes]:
    with tarfile.open(path) as archive:
        return {
            member.name: archive.extractfile(member).read()
            for member in archive.getmembers()
            if member.isfile()
        }


def current_schema() -> int:
    header = (SOURCE / "src/service/cfgapi/cfgapi.hpp").read_text()
    match = re.search(r"SCHEMA_VERSION\s*=\s*(\d+)", header)
    if not match:
        raise AssertionError("cannot determine current configuration schema")
    return int(match[1])


def legacy_config(config: bytes, runtime: Path) -> bytes:
    text = config.decode()
    text = re.sub(r"\*_internal_\*\s*[:=]\s*\{[^}]*\}\s*;?", "", text)
    text += '\n*_internal_* : { schema = 1056; version = "admin-schema-test"; };\n'
    text, count = re.subn(
        r"(\bcli\s*=\s*\{)",
        r'\1\n        enable_password = "retired-test-password";',
        text,
        count=1,
    )
    assert count == 1, "default configuration has no CLI group"
    for name in ("accept_tproxy", "accept_redirect", "accept_socks",
                 "accept_http_connect"):
        text, count = re.subn(
            rf"(?m)^(\s*{name}\s*=\s*)[^;]+;",
            rf"\g<1>FALSE;",
            text,
            count=1,
        )
        assert count == 1, name
    text, count = re.subn(
        r"(?m)^(\s*enabled\s*=\s*)TRUE;",
        r"\g<1>FALSE;",
        text,
        count=1,
    )
    assert count == 1, "default SSH CLI state was not found"
    text = text.replace("/var/smithproxy/data", str(runtime / "data"))
    return text.encode()


def create_archive(tool: Path, default_archive: Path, output: Path,
                   runtime: Path) -> None:
    payload = archive_contents(default_archive)
    config = runtime / "smithproxy.cfg"
    startup = runtime / "smithproxy.startup.cfg"
    config.write_bytes(legacy_config(payload["smithproxy.cfg"], runtime))
    startup.write_bytes(payload["smithproxy.startup.cfg"])
    command = [
        str(tool), "create", "--config", str(config),
        "--startup", str(startup), "--output", str(output),
    ]
    for index, (name, value) in enumerate(payload.items()):
        if name in {"manifest.json", "smithproxy.cfg", "smithproxy.startup.cfg"}:
            continue
        resource = runtime / f"resource-{index}"
        resource.write_bytes(value)
        command += ["--file", f"{name}={resource}"]
    subprocess.run(command, check=True, capture_output=True)


def run(args: argparse.Namespace) -> None:
    binary = args.smithproxy.resolve()
    tool = binary.with_name("smithproxy-cftar")
    with tempfile.TemporaryDirectory(prefix="admin-schema-upgrade-") as temporary:
        runtime = Path(temporary)
        archive = runtime / "smithproxy.cftar"
        create_archive(tool, args.native_archive.resolve(), archive, runtime)
        before = archive_contents(archive)["smithproxy.cfg"]
        assert b"enable_password" in before

        log_path = runtime / "smithproxy.log"
        with log_path.open("w+") as log:
            process = subprocess.Popen(
                [str(binary), "--no-pidfile", "--no-gui", "--no-api",
                 "-c", str(archive),
                 "--admin-auth-socket", str(runtime / "admin-auth.sock"),
                 "--cli-socket", str(runtime / "cli.sock")],
                cwd=runtime,
                env={**os.environ, "SMITHPROXY_PID_FILE": str(runtime / "proxy.pid")},
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        log.seek(0)
                        raise AssertionError("Smithproxy exited early:\n" + log.read())
                    contents = archive_contents(archive)
                    upgraded = contents["smithproxy.cfg"]
                    schema = str(current_schema()).encode()
                    schema_is_current = re.search(
                        rb"schema\s*=\s*" + schema + rb"\b", upgraded)
                    admin_exists = "admin.cfg" in contents
                    if (schema_is_current and
                            b"enable_password" not in upgraded and
                            admin_exists):
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(
                        f"schema {current_schema()} was not published")
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)

        upgraded = archive_contents(archive)["smithproxy.cfg"]
        assert b"retired-test-password" not in upgraded
        assert b"enable_password" not in upgraded
        admin = archive_contents(archive).get("admin.cfg")
        assert admin is not None, "startup did not create admin.cfg"
        assert re.search(rb'name\s*=\s*"admin"', admin)
        assert re.search(rb'enabled\s*=\s*true', admin, re.I)
        assert b"password_verifier" not in admin


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smithproxy", required=True, type=Path)
    parser.add_argument("--native-archive", required=True, type=Path)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
