# ADR 0079: Current-guide coverage without readiness claims

Status: Accepted

## Context

R37 asks for scope, shown hunt coverage, local readiness and cap reasons above every guide. R08 retains
all ranked techniques, but `has_playbook` means a starter exists in the catalog. Actor selection can
exclude it through the one-per-family rule or four-playbook cap, and output bounds can remove queries.
The twelve-technique reference cap is independent. Counting availability as shown coverage would mislead
analysts; printed text establishes neither query verification nor local telemetry.

R17 supplies the typed contract used by the workspace and exports. Coverage must use those same displayed
facts while preserving the closed v2 contract and its legacy JSON representation.

## Decision

Add an immutable pure coverage projection and a separate authenticated, paginated GET route. Preserve
the existing guide DTO, JSON/Markdown/PDF payloads and semantic identity. The UI renders this projection
above the guide and pages its complete ranked set in an accessible dialog.

Extract the existing actor selector into a shared structured result without changing its order, matches
or caps. A selected method earns shown coverage only when its exact whole query bundle survives bounding.
Credit is tied to `ActorPlaybook.technique_ids`, not all methods listed by that template, so software-only
methods cannot inherit credit. Names, report prose and parent techniques never create matches.

Reference-cap, family-cap and playbook-cap reasons remain distinct. The projection identifies rendering
cuts only if the supplied structured source proves the complete bundle existed before bounding. Already
bounded inputs without that evidence remain `unknown_provenance`; no earlier content is reconstructed.
`runnable_here` is null and readiness is `not_assessed`, with an explicit reason. R21/R30/R36 retain their
own acceptance work. No existing example is promoted to silver, gold or operationally runnable.

Every API read rebuilds with the stricter instance and caller ceiling. It checks visibility before an
optional expected content hash, returning uniform hidden/missing 404 responses and no-store output.
Every UI list callback rechecks current access and scope. Changed/expired guide content clears old rows
and resets review; revoked access clears the dialog before returning. Coverage reads write nothing.

The pure helper shares R17's authoritative section projection before the final display bounds. This
retains proof of a complete typed query bundle cut by rendering, without crediting an obsolete legacy
copy. Coverage uses the version 2 content hash, so typed-only changes invalidate page preconditions.
An explicit section override remains available to pure callers; neither JSON contract gains a field.

## Validation and consequences

Tests cover complete versus available templates, exact-byte/renamed/partial bundles, mixed direct and
software methods in one template, independent display and selection caps, parent/unknown mappings,
pagination, all nine kinds, hidden evidence, lower instance limits and current-hash conflicts. Integration
tests compare coverage to typed output, enforce whole bundles after display limits, and preserve versioned
hashes and readiness semantics. UI tests
exercise paging, generic guides and access/scope changes. The central auth and GREEN-key route sweeps
include the new GET. Full runtime tests, lint and types remain required CI gates.

No new database table, migration, package dependency, model call, source fetch, backend search or rule
execution is added. Summary counts describe a selected plan, not defensive or verified runnable coverage.
The API is separately versioned as `insight-guide-coverage-1`; no existing export changes.
