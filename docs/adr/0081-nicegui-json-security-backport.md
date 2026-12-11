# ADR 0081: Backport NiceGUI's JSON dependency security fix

Date: 2026-12-11
Status: Accepted

## Context

The runtime locks include orjson 3.13.0 through NiceGUI 3.19.0. Both the dependency audit and the
Milestone SBOM audit report four outstanding advisories (PYSEC-2026-4403 through PYSEC-2026-4406),
blocking otherwise passing feature branches. The [primary disclosure](https://blog.trailofbits.com/2026/12/10/unpatched-critical-vulnerabilities-in-orjson/)
describes the unpatched upstream package. Adding a compatibility import does not remove the installed
distribution or satisfy NiceGUI's declared dependency under ordinary pip resolution.

On 11 December 2026, NiceGUI merged [PR 6587](https://github.com/zauberzeug/nicegui/pull/6587), replacing
the declared dependency with meteorjson and importing it under the existing wrapper's local alias.
At review time its latest published release, 4.1.0, still predates that change. Insight has reviewed
NiceGUI 3.19.0's exact framework files for its Content Security Policy (ADR 0054).

The [PyPI advisory metadata for orjson 3.13.0](https://pypi.org/pypi/orjson/3.13.0/json) maps the four
findings to the CVEs below. Source review confirmed corresponding defensive changes in the ancestry
of meteorjson's `v3.13.0` release. This review inspected fixes; it did not run vulnerability payloads.

| Finding | CVE | Reviewed change in meteorjson 3.13.0 |
| --- | --- | --- |
| PYSEC-2026-4403 | CVE-2026-111182 | Compare cached key contents before reuse ([12458e5](https://github.com/trailofbits/meteorjson/commit/12458e50320a5b0c2fdb5f54a5577dd4bb482d10)). |
| PYSEC-2026-4404 | CVE-2026-111186 | Reserve output capacity for each value and propagate allocation errors ([e2e1324](https://github.com/trailofbits/meteorjson/commit/e2e1324b947dcf69c029aa740130680f0aca592d)). |
| PYSEC-2026-4405 | CVE-2026-111189 | Reject a released memory view before reading its buffer ([20b2e23](https://github.com/trailofbits/meteorjson/commit/20b2e23b1429463a8469577e8773c74d019c3e9f)). |
| PYSEC-2026-4406 | CVE-2026-120506 | Reserve capacity before closing array delimiters ([e2e1324](https://github.com/trailofbits/meteorjson/commit/e2e1324b947dcf69c029aa740130680f0aca592d)). |

## Decision

Backport the upstream change onto the hash-verified NiceGUI 3.19.0 source distribution. Build it through
the upstream backend with the explicit local version `3.19.0+insight.1`. Keep the complete dependency
metadata, replacing only orjson with meteorjson using the same platform conditions. The wrapper's
conversion logic, JSON options and API do not change. The source patch, offline build recipe,
hash-locked build tools and provenance live beside the reviewed artifact under `vendor/nicegui` and
`scripts/build_nicegui_backport.py`.

Pin the exact wheel by an immutable artifact URL and SHA-256 in the normal dependency chain. Ordinary
pip installation and `pip check` must work. No advisory is ignored, no dependency is excluded from
resolution, and no installed metadata or import path is rewritten. The lock consistency and licence
gates recognize named URL dependencies explicitly and refuse malformed identities.

The verifier compares the complete wheel inventory and package contents against the pinned original
wheel. Only two JSON runtime modules may differ; entry points, licence files and every browser asset
remain byte-identical. Only the version and replaced requirement may differ in distribution metadata.
The wheel's RECORD must cover every installed file with the correct hash and byte count. CSP's exact
version check remains in place; its manifest records the local version while preserving all framework
hashes and generated JavaScript/CSS.

Strict advisory lookup must cover the unchanged upstream NiceGUI baseline as well as every actual
resolved dependency, including meteorjson. A narrow, verified audit projection handles this one pinned
wheel because pip-audit's pre-resolved mode cannot infer versions from direct URLs. The projection
validates the approved artifact and lock identity, retains every other dependency and rejects unknown
URL requirements. It keeps the existing strict, hash and no-resolution audit options. SBOM output
identifies the actual installed local version, artifact hash and URL, with the upstream version as
an ancestor; it must not pretend the custom build is the unmodified PyPI package.

## Validation and retirement

Package verification and a second independent rebuild establish the artifact's narrow source delta.
Application regressions cover ordinary JSON values, Decimal/date/time conversion, non-string keys,
non-finite numbers, custom converters, JSON responses and the real Socket.IO codec. The existing CSP,
database, UI/browser, wheel/container, licence, audit, SBOM, Milestone and CodeQL gates remain required.
No exploit reproduction is part of this remediation.

This is a maintenance decision owned by the Insight maintainer. Prefer a reviewed upstream release as
soon as one contains the dependency fix and passes these gates. Retire the vendored wheel, build
recipe and special audit projection together. Meteorjson's maintainer commits to security maintenance
only until [31 May 2027](https://github.com/trailofbits/meteorjson/blob/v3.13.0/README.md); select and
validate a supported replacement before that date and respond to new advisories whenever they arise.
This change introduces no migration, telemetry execution, model output or intelligence-data change.
