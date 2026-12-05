# New packaging plan

Status: planning only; implementation is deferred.

Start from master at 73ea27f5 (release 0.9.51.0). Replace the retired packaging
branch with a focused packaging effort; do not merge its compiler-standard or
unrelated source changes. Keep the current C++ standard and supported builds.

## Design to retain

- Use CMake installation rules as the single package payload definition, with
  staging through DESTDIR rather than installing into the build host.
- Use native debian/ metadata, debhelper and dpkg-buildpackage for production
  Debian packages; keep a small tools/package-deb.sh entry point.
- Run lintian and retain packages, debug symbols, buildinfo and changes files
  as CI artifacts. A developer archive path through CPack may remain optional.
- Do not enable services, start interception or alter networking automatically
  on package installation. Activation remains an explicit administrator action.
- Test installation, reinstall, upgrade, removal and purge in disposable
  distribution containers, including account setup, permissions and config
  preservation.

## Adapt to current master

- Package native CFtar configuration, smithproxy-cftar, embedded defaults and
  current resource handling. Replace old loose-file configuration assumptions.
- Preserve administrator archives and secrets during reinstall/upgrade; define
  remove and purge behavior explicitly before implementing maintainer scripts.
- Derive package identity from Git release tags; support four-component versions
  such as 0.9.51.0, define development-version ordering, and retain build identity
  for source packages built without .git. Do not revive legacy version defines.
- Use CHANGELOG.md as the maintained human release history. Generate Debian
  changelog metadata separately without overwriting or moving CHANGELOG.md.
- Align pinned submodules, ngtcp2/OpenSSL variants and dependencies with the
  current distro matrix. Include native ARM64 package validation.
- Exercise actual package upgrades from an explicitly selected previous package,
  not only reinstalling the same artifact. Check archive/secret preservation,
  runtime and cache permissions, service activation behavior and runtime linkage.
- Fetch complete Git history and recursive submodules in package CI. Add the
  agreed tag/changelog check before publishing a release; do not claim that
  post-push CI prevents creation of a tag.

## Later implementation sequence

1. Review the current install manifest and define CFtar ownership/lifecycle.
2. Port the Debian packaging skeleton without compiler-standard changes.
3. Implement package/version metadata and isolated build tooling.
4. Add package lifecycle tests, lintian and distro/architecture CI coverage.
5. Retire obsolete packaging scripts once replacements pass review and tests.

No C++20/C++23 migration, runtime refactor or packaging implementation is part
of this planning commit. RPM packaging can be scoped separately after the
Debian path is established.

## Historical references

Retired packaging branch tip: e59f92aa2b8d323457dfe89c621be39b2602fbe8.
Relevant commits: 8be841b1 (native Debian packaging), e59f92aa (packaging/tooling
alignment, mixed with C++23 assumptions). Use their ideas selectively.
Reference files: PACKAGING.md, debian/, tools/package-deb.sh,
tools/test-deb-package.sh, .github/workflows/package-deb.yml, install.cmake and
CMakePresets.json. Their old paths and dependency choices are not authoritative.
