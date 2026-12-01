#!/usr/bin/env python3

"""Render the compiled Core endpoint registry as a Markdown inventory."""

import argparse
import pathlib
import re
import sys


ROW = re.compile(
    r'^CORE_API\(([a-z0-9_]+), "([A-Z]+)", "([^"]+)", '
    r'([a-z_]+), ([a-z_]+), ([a-z_]+)\)$')


def render(registry: pathlib.Path) -> str:
    rows = []
    for line in registry.read_text(encoding="utf-8").splitlines():
        match = ROW.fullmatch(line)
        if not match:
            raise ValueError(f"invalid endpoint registry row: {line}")
        identifier, method, path, access, capability, surface = match.groups()
        rows.append(
            f"| `{identifier}` | `{method}` | `{path}` | `{access}` | "
            f"`{capability}` | `{surface}` |")
    return "\n".join((
        "| ID | Method | Path | Access | Capability | Surface |",
        "| --- | --- | --- | --- | --- | --- |",
        *rows,
        "",
    ))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "registry", type=pathlib.Path,
        nargs="?", default=pathlib.Path("src/service/httpd/api_endpoints.def"))
    parser.add_argument("--output", type=pathlib.Path)
    arguments = parser.parse_args()
    rendered = render(arguments.registry)
    if arguments.output:
        arguments.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
