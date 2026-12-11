# ADR 0077: Typed hunt guide contract and representation-specific identity

Status: Accepted

## Context

R17 asks for `insight-hunt-guide-2`: a typed document and published JSON Schema that preserve hypotheses,
data requirements, examples, success/null criteria, pivots, guardrails and evidence. Earlier guides kept
these concepts mostly in section prose. Recovering facts by parsing that prose would make the contract
fragile and could imply query verification that has never occurred. R15 already protects reviewed
downloads with semantic hashes and current-access checks.

## Decision

Add immutable Pydantic planning records and a closed version 2 document model. Each hunt has local
evidence references, exact selected techniques and explicit `unverified_planning` readiness. Example
queries retain the fixed template bytes and `unverified` status; data availability is `not_assessed`.
Six evidence variants distinguish report tags, report references, catalog mappings, technique references,
software relationships and source references. Runtime validation checks local references, identifiers,
technique membership, aggregate labels, chronology and shared text/query limits.

Services construct typed facts from already selected templates and reader-visible evidence, then identify
the bounded document. They never infer typed facts from rendered text. Actor guides project the existing
selected playbooks. Other guides and actors without a playbook get a planning object with no invented
examples. Typed fields do not change query selection or establish activity attribution.

Default JSON and the workspace use version 2. The version 2 projection removes the redundant old playbook
prose, and pure Markdown/PDF functions derive its display from the validated typed document. A renderer
does not read the database, load a catalog, fetch a source or call a model. Existing defanging, explicit
reference annotations, query preservation and TLP rendering remain.

Generated template sections carry internal provenance through bounding. Once typed facts are attached,
their old sections are marked as compatibility copies; this adds no serialized fields. Version 2 removes
only those copies, even after a hunt is renamed, reordered or removed. Independent narrative sections are
retained regardless of matching titles or query text. Version 1 retains the original section values.

Publish the generated schema at `docs/schemas/insight-hunt-guide-2.schema.json` and authenticated
`GET /api/hunt-guides/schema`. The route uses READ and the ordinary `read-intel` key scope, performs no
intelligence read or audit write, and introduces no anonymous API or import capability.

Retain `?format=json&version=1` for one transition release. Its exact previous top-level and nested JSON
shapes exclude typed hunts and retain the version 1 schema marker. Other version 1 formats return `422`.
Both representations rebuild from current authorized evidence. Each computes its own canonical digest
in its versioned hash domain; `expected_hash` refers to the requested representation. A version 2 hash
includes every typed planning field, so changing only a criterion or guardrail invalidates a reviewed
preview and changes its display. A version 1 digest cannot stand in for the version 2 file precondition.

## Consequences and validation

Clients can migrate from explicit version 1 JSON to the typed fields without treating a schema-valid
document as a verified hunt. The existing one-hour review deadline and current-access rebuild remain;
hashes are integrity references, never access credentials or frozen evidence.

Tests cover the schema artifact, closed objects and strict field types; local evidence relationships and
bounds; all 32 existing fixed query examples; deterministic JSON/Markdown/PDF round trips; the exact
legacy field set and separate hash; typed-only preview invalidation; and API authentication, TLP, scope
and version/precondition behavior. Full CI remains the delivery gate.

R02's `guide-quality-documentation-1` policy continues to measure the legacy planning sections. Typed
evidence links add no credit and do not complete R02 or R03. Verification events, freshness and silver/gold
tiers remain R21 work. No model, telemetry query or detection rule runs. This change needs no database
migration and adds no dependency. [Contract, examples and limits](../HUNT_GUIDE_SCHEMA.md).
