#!/usr/bin/env python3

"""Fail fast when the Core endpoint registry, registrations or docs drift."""

import argparse
import pathlib
import subprocess
import sys

from core_api_contract import assert_registration_coverage, assert_registry_contract


def run(source: pathlib.Path) -> None:
    endpoints = assert_registry_contract(source)
    assert_registration_coverage(source, endpoints)

    rendered = subprocess.run(
        [sys.executable, str(source / "tools/render_core_api_registry.py")],
        cwd=source,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    ).stdout
    documented = (source / "docs/core-api-endpoints.generated.md").read_text()
    assert documented == rendered, (
        "generated Core API inventory is stale; run "
        "tools/render_core_api_registry.py > docs/core-api-endpoints.generated.md")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    run(arguments.source.resolve())
    print("Core API endpoint registry: PASS")


if __name__ == "__main__":
    main()
