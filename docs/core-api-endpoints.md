# Smithproxy Core HTTP API endpoint contract

The one-line registry in `src/service/httpd/api_endpoints.def` is the normative,
machine-readable access-control contract for every HTTP endpoint registered by
Smithproxy Core. This document renders and explains that registry. The table is
exhaustive. An implementation that
registers an undocumented endpoint, omits a documented endpoint, or applies a
different access class or capability is defective.

The exact one-row-per-method inventory is generated in
[`core-api-endpoints.generated.md`](core-api-endpoints.generated.md). The native
test gate rejects a stale generated inventory, an unregistered registry row,
or a controller that bypasses the registry.

Changes to this contract and the corresponding implementation must be made in
the same reviewed change. A new endpoint must be classified before it is
merged. Relaxing an access requirement is a security-sensitive API change and
requires explicit review; it must never happen as an incidental compatibility
fallback.

## Credential classes

The access classes in the table have the following precise meanings:

| Access class | GUI-to-Core requirement |
| --- | --- |
| `public / pre-auth` | No established Core session is required. The endpoint may still validate credentials supplied in its request body. |
| `runtime credential` | A currently accepted GUI runtime credential in `X-API-Key` is required. A bearer alone is insufficient. |
| `runtime + bearer` | Both a currently accepted GUI runtime credential in `X-API-Key` and a live, GUI-service-bound Core bearer in `Authorization: Bearer ...` are required. Neither credential is sufficient alone. |

The runtime credential identifies the local GUI service; it does not identify
an administrator. Core issues the delegated bearer only after authenticating
an administrator. The GUI backend stores that bearer in its server-side
session and does not expose it to the browser.

The `authenticated`, `standard`, `administrator`, and `archive` values in the
Capability column are independent Core session capabilities. They are checked
after the endpoint's transport credentials have been validated.

## Endpoint inventory

Endpoints are grouped by access class and sorted by path within each group.
Multiple methods on one path are intentionally listed in one row.

| Access class | Method | Endpoint | Capability | Purpose and constraints |
| --- | --- | --- | --- | --- |
| `public / pre-auth` | `GET`, `POST` | `/api/authorize` | credential exchange | `GET` returns `405 Method Not Allowed`. `POST` exchanges an accepted non-GUI API key for a Core session. A GUI runtime credential is not accepted as an administrator key. |
| `public / pre-auth` | `POST` | `/api/login` | administrator authentication | Authenticates a username and password. With a GUI runtime credential it issues a delegated bearer; without one it creates a direct Core cookie/CSRF session. A supplied but invalid runtime credential fails closed. |
| `public / pre-auth` | `GET`, `POST` | `/api/status/ping` | none in development builds | Public only in non-release builds. The release-build form is listed below as a protected endpoint. |
| `public / pre-auth` | `GET` | `/cacert` | none | Downloads the configured CA certificate. |
| `runtime credential` | `GET` | `/api/gui/health` | health | Verifies the GUI-backend-to-Core trust path without granting administrator access. |
| `runtime + bearer` | `GET`, `POST`, `DELETE` | `/api/admin/administrators` | `administrator` | Lists, creates, or removes managed administrators. |
| `runtime + bearer` | `PATCH` | `/api/admin/administrators/enabled` | `administrator` | Enables or disables a managed administrator. |
| `runtime + bearer` | `PUT` | `/api/admin/administrators/password` | `administrator` | Changes a managed administrator password. |
| `runtime + bearer` | `PUT` | `/api/admin/administrators/authorized-keys` | `administrator` | Replaces the complete bounded OpenSSH authorized-key set for a managed administrator. A real change revokes that administrator's active access. |
| `runtime + bearer` | `PATCH` | `/api/admin/administrators/password-authentication` | `administrator` | Enables or disables native password authentication. Disabling it requires an authorized key and revokes that administrator's active access. |
| `runtime + bearer` | `POST` | `/api/admin/cli-ticket` | `administrator` | Issues a short-lived, one-use ticket that binds an authenticated administrator session to a protected CLI handoff. |
| `runtime + bearer` | `GET` | `/api/config/archive/download` | `archive` | Downloads the active native configuration archive. |
| `runtime + bearer` | `GET` | `/api/config/archive/previous/download` | `archive` | Downloads the immediately previous native configuration archive. |
| `runtime + bearer` | `GET`, `PUT`, `DELETE` | `/api/config/archive/resource` | `archive` | Reads, replaces, or removes an individually managed archive resource. Protected root resources remain subject to the resource API restrictions. |
| `runtime + bearer` | `GET` | `/api/config/archive/resources` | `standard` | Lists archive resources without returning protected resource content. |
| `runtime + bearer` | `POST` | `/api/config/archive/restore` | `archive` | Validates and stages a complete archive restore. |
| `runtime + bearer` | `POST` | `/api/config/archive/validate` | `standard` | Validates a candidate archive without activating it. |
| `runtime + bearer` | `POST` | `/api/config/save` | `standard` | Persists the current Core configuration. |
| `runtime + bearer` | `GET` | `/api/config/state` | `standard` | Returns configuration revision and activation state. |
| `runtime + bearer` | `POST` | `/api/config/transaction/abort` | `administrator` | Aborts the caller's active configuration transaction. |
| `runtime + bearer` | `POST` | `/api/config/transaction/begin` | `administrator` | Starts a configuration transaction. |
| `runtime + bearer` | `POST` | `/api/config/transaction/commit` | `administrator` | Commits a prepared configuration transaction. |
| `runtime + bearer` | `POST` | `/api/config/transaction/prepare` | `administrator` | Validates and prepares a configuration transaction. |
| `runtime + bearer` | `POST` | `/api/config/uni/add` | `standard` | Adds a configuration-tree entry through the legacy universal API. |
| `runtime + bearer` | `POST` | `/api/config/uni/get` | `standard` | Reads a configuration-tree entry through the legacy universal API. |
| `runtime + bearer` | `POST` | `/api/config/uni/set` | `standard` | Updates a configuration-tree entry through the legacy universal API. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/network/interfaces` | `standard` | Returns network-interface diagnostics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/listener/stats` | `standard` | Returns proxy listener and worker statistics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/neighbor/list` | `standard` | Lists learned proxy neighbors. |
| `runtime + bearer` | `POST` | `/api/diag/proxy/neighbor/update` | `standard` | Updates learned proxy-neighbor state. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/session/fp/client-profile` | `standard` | Returns client-profile fingerprint diagnostics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/session/fp/ja4-clients` | `standard` | Returns JA4 client fingerprint diagnostics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/session/fp/rare` | `standard` | Returns rare-fingerprint diagnostics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/session/fp/signature-matches` | `standard` | Returns signature-match fingerprint diagnostics. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/proxy/session/list` | `standard` | Lists active proxy sessions. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/ssl/cache/print` | `standard` | Returns SSL cache entries. |
| `runtime + bearer` | `GET`, `POST` | `/api/diag/ssl/cache/stats` | `standard` | Returns SSL cache statistics. |
| `runtime + bearer` | `GET`, `POST` | `/api/do/ssl/custom/reload` | `standard` | Reloads custom TLS material. |
| `runtime + bearer` | `POST` | `/api/logout` | `authenticated` | Revokes the presented Core session. |
| `runtime + bearer` | `GET` | `/api/session` | `authenticated` | Returns the authenticated principal and effective capabilities. |
| `runtime + bearer` | `GET`, `POST` | `/api/status/ping` | `standard` | Release-build status endpoint. |
| `runtime + bearer` | `POST` | `/api/v2/webhook/lease` | `standard` | Acquires or renews an owner-aware webhook lease. |
| `runtime + bearer` | `POST` | `/api/v2/webhook/lease/release` | `standard` | Releases an owner-aware webhook lease. |
| `runtime + bearer` | `POST` | `/api/webhook/register` | `standard` | Registers the legacy anonymous webhook override. |
| `runtime + bearer` | `POST` | `/api/webhook/unregister` | `standard` | Removes the legacy anonymous webhook override. |

The table contains 44 unique paths. `/api/status/ping` is intentionally shown
in two access classes because its contract depends on the build type.

## Direct Core compatibility paths

The table states the mandatory GUI-to-Core requirements. The protected handler
also retains two direct Core access mechanisms:

| Direct client | Required credentials |
| --- | --- |
| Core browser client | Core authentication cookie plus the matching CSRF token for unsafe methods |
| External API client | An API key carrying the capability required by the endpoint |

These compatibility paths do not weaken the GUI path. When `X-API-Key`
contains a recognized GUI runtime credential, Core requires a matching
GUI-service-bound bearer and does not fall back to treating the runtime
credential as a general API key.

## Normative invariants

1. A GUI runtime credential alone must never authorize an endpoint in the
   `runtime + bearer` class.
2. A bearer alone must never authorize an endpoint in the `runtime + bearer`
   class.
3. Runtime-only endpoints must not interpret an ordinary API key or bearer as
   a GUI runtime credential.
4. An invalid, expired, revoked, or non-GUI-bound bearer must fail closed.
5. A supplied but invalid GUI runtime credential must fail closed and must not
   fall back to another authentication mode.
6. The public/pre-auth list is exhaustive. New public endpoints require an
   explicit contract and security review.
7. Endpoint method, path, access class, and capability are part of the API
   contract. An undocumented implementation difference is a bug.
8. The administrator authentication Unix socket, CLI and SSH commands are
   separate interfaces and are outside this HTTP endpoint inventory.

## Enforcement requirement

Every controller obtains its method and path from the compiled registry through
`make_api_responder`; handlers cannot independently spell a route. CI compares
the registry with the exhaustive integration matrix, including access class,
required capability, GUI availability and build variant. It fails for both
unregistered contract rows and implementation routes absent from the contract.

The standard `integration.core-api` P8/CTest scenario exercises all 43 paths
and all 60 documented method/path pairs against a real Core process. It also
checks the negative runtime/bearer matrix and rejects undocumented HTTP methods
on every documented path.
