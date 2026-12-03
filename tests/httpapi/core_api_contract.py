#!/usr/bin/env python3

"""Parser and security invariants for the normative Core API registry."""

from __future__ import annotations

import collections
import dataclasses
import pathlib
import re


ROW = re.compile(
    r'^CORE_API\(([a-z0-9_]+), "([A-Z]+)", "([^"]+)", '
    r'([a-z_]+), ([a-z_]+), ([a-z_]+)\)$')

# Only exceptional trust boundaries are duplicated outside the registry. This
# deliberately small allowlist makes a newly public endpoint fail review while
# the complete route and capability matrix remains generated from the .def.
PUBLIC_PRE_AUTH_ALLOWLIST = {
    ("GET", "/api/authorize"),
    ("POST", "/api/authorize"),
    ("POST", "/api/login"),
    ("GET", "/cacert"),
}
RUNTIME_CREDENTIAL_ALLOWLIST = {
    ("POST", "/api/admin/enrollment/consume"),
    ("GET", "/api/admin/enrollment/status"),
    ("GET", "/api/gui/health"),
}
BUILD_DEPENDENT_ALLOWLIST = {
    ("GET", "/api/status/ping"),
    ("POST", "/api/status/ping"),
}
GUI_SURFACE_PATHS = {
    "/api/login",
    "/api/admin/enrollment/consume",
    "/api/admin/enrollment/status",
    "/api/gui/health",
    "/api/admin/administrators",
    "/api/admin/administrators/enabled",
    "/api/admin/administrators/password",
    "/api/admin/cli-ticket",
    "/api/logout",
    "/api/session",
}


@dataclasses.dataclass(frozen=True)
class Endpoint:
    identifier: str
    method: str
    path: str
    access: str
    capability: str
    surface: str

    @property
    def route(self) -> tuple[str, str]:
        return self.method, self.path


def load_registry(source: pathlib.Path) -> tuple[Endpoint, ...]:
    registry_path = source / "src/service/httpd/api_endpoints.def"
    endpoints = []
    for line_number, line in enumerate(registry_path.read_text().splitlines(), 1):
        match = ROW.fullmatch(line)
        assert match, ("invalid endpoint registry row", line_number, line)
        endpoints.append(Endpoint(*match.groups()))
    assert endpoints, "Core API endpoint registry is empty"
    return tuple(endpoints)


def assert_registry_contract(source: pathlib.Path) -> tuple[Endpoint, ...]:
    endpoints = load_registry(source)
    identifiers = [endpoint.identifier for endpoint in endpoints]
    routes = [endpoint.route for endpoint in endpoints]
    assert len(set(identifiers)) == len(identifiers), "duplicate endpoint identifier"
    assert len(set(routes)) == len(routes), "duplicate method/path pair"

    assert all(endpoint.method in {"GET", "POST", "PUT", "PATCH", "DELETE"}
               for endpoint in endpoints)
    assert all(endpoint.path == "/cacert" or endpoint.path.startswith("/api/")
               for endpoint in endpoints)
    assert all(endpoint.capability in {
        "none", "credential_exchange", "administrator_authentication",
        "enrollment", "health", "authenticated", "standard",
        "administrator", "archive",
    } for endpoint in endpoints)
    assert all(endpoint.surface in {"always", "gui"} for endpoint in endpoints)

    capabilities_by_access = {
        "public_pre_auth": {
            "none", "credential_exchange", "administrator_authentication",
        },
        "runtime_credential": {"enrollment", "health"},
        "runtime_and_session": {
            "authenticated", "standard", "administrator", "archive",
        },
        "build_dependent": {"standard"},
    }
    assert all(
        endpoint.access in capabilities_by_access and
        endpoint.capability in capabilities_by_access[endpoint.access]
        for endpoint in endpoints
    )

    by_access = collections.defaultdict(set)
    for endpoint in endpoints:
        by_access[endpoint.access].add(endpoint.route)
    assert set(by_access) == {
        "public_pre_auth", "runtime_credential", "runtime_and_session",
        "build_dependent",
    }
    assert by_access["public_pre_auth"] == PUBLIC_PRE_AUTH_ALLOWLIST
    assert by_access["runtime_credential"] == RUNTIME_CREDENTIAL_ALLOWLIST
    assert by_access["build_dependent"] == BUILD_DEPENDENT_ALLOWLIST

    exceptional_routes = (
        PUBLIC_PRE_AUTH_ALLOWLIST |
        RUNTIME_CREDENTIAL_ALLOWLIST |
        BUILD_DEPENDENT_ALLOWLIST
    )
    assert by_access["runtime_and_session"] == set(routes) - exceptional_routes

    actual_gui_paths = {
        endpoint.path for endpoint in endpoints if endpoint.surface == "gui"
    }
    assert actual_gui_paths == GUI_SURFACE_PATHS
    assert all(
        endpoint.surface == ("gui" if endpoint.path in GUI_SURFACE_PATHS else "always")
        for endpoint in endpoints
    )
    return endpoints


def assert_registration_coverage(
        source: pathlib.Path, endpoints: tuple[Endpoint, ...]) -> None:
    registration_sources = (
        source / "src/service/httpd/handlers/handlers.cpp",
        source / "src/service/httpd/handlers/dispatchers.cpp",
    )
    identifier_pattern = re.compile(r"ApiEndpointId::([a-z0-9_]+)")
    references = collections.Counter()
    for path in registration_sources:
        text = path.read_text()
        assert "new Http_Responder" not in text, (
            "controller bypasses make_api_responder", path)
        references.update(identifier_pattern.findall(text))

    expected = {endpoint.identifier for endpoint in endpoints}
    assert set(references) == expected, (
        set(references) - expected, expected - set(references))
    assert all(count == 1 for count in references.values()), references
