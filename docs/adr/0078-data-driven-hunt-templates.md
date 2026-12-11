# ADR 0078: Data-driven hunt templates and explicit source-only inputs

Status: Accepted

## Context

R18 requires a maintainable template catalog with stable identities, ATT&CK data components, telemetry
families, source rules, backend overrides, fixtures and verification tiers. Eight existing Windows
playbooks provide 32 query examples through public `HuntTemplate` and `GuideQuery` contracts. Moving
these examples must preserve selection and literal query bytes. Their current checks do not establish
Sigma conversion equivalence or operational verification, and the project never executes detection rules.

R17's typed guide contract consumes the same `HuntTemplate` and `GuideQuery` boundary. The catalog
loader preserves that boundary without depending on structured-guide internals. Typed examples retain
exact query bytes and visible source links; catalog fixtures do not become verification evidence.

## Decision

- Store the eight templates as `.yml` package resources using the strict JSON subset of YAML 1.2.
  The standard JSON parser rejects duplicate keys, non-finite values and invalid UTF-8; general YAML
  tags, aliases, coercion and multiple documents are unsupported. No parser dependency is added.
- Validate closed Pydantic records with strict scalar types, bounded collections/strings and explicit
  cross-field checks. Publish generated JSON Schema copies for metadata, Sigma drafts and fixture
  declarations in both the wheel and documentation. Schema checks alone cannot establish correctness.
- Bind filenames and material paths to stable template IDs. Bound the catalog to 64 templates and
  1,000,000 metadata bytes, with a 64,000-byte limit on each metadata, source or fixture file. Validate
  the whole catalog before exposing any record; invalid resources fail explicitly without fallback.
- Require exact technique IDs and named data components from the pinned primary ATT&CK snapshot.
  Each technique/component/platform relationship needs a bundled detection-strategy witness. Always
  use shipped `data/actors.json` for this check, independently of an operator's synced library.
- Supply eight original experimental Sigma source drafts and 27 synthetic event expectations. Constrain
  source syntax to the documented structural subset; validate identities, declared fields and technique
  tags without compiling expressions or evaluating rules. Sources are `source_only`; fixture references
  are `unverified_expectations`, fixture evaluation is `not_run`, and the only accepted tier is `unverified`.
- Preserve all existing backend queries as literal, hash-checked overrides with an explicit schema
  profile and reason. Native table mappings, aggregation, tokenization, path/case handling and query
  limits prevent an unsupported equivalence claim between legacy examples and single-event sources.
- Hash exact source/fixture bytes and query text. Hash canonical ordered metadata for catalog identity;
  referenced hashes make changes to all materials visible. These hashes provide integrity identities,
  not authenticity or verification receipts. Return immutable metadata and cache only package records.
- Keep `hunt_queries.py`, `hunt_query_text.py` and `hunt_query_elastic.py` as compatibility projections.
  Preserve public DTOs, constants, dictionary order, prose and priorities. Telemetry-family metadata
  does not change the existing exact-technique/behavior-family selection policy.

## Consequences and validation

Authors can edit reviewed data and validate explicit contracts without changing guide-building logic.
The actual Sigma and fixture inputs give R20 a usable starting point, while conversion pipelines and
review of generated/legacy differences remain R20. An approved verification harness and evidence-backed
tiers remain R21. This change adds no model call, source fetch, detection execution, migration, route,
TLP exception, write path or dependency. Existing guide quality credit is unchanged.

Tests protect all eight complete legacy records and 32 query texts, strict malformed-input rejection,
resource/count/byte bounds, pinned relationships, material hashes, source and fixture identities,
unsupported verification claims, deterministic ordering and schema agreement. The clean-wheel CI job
runs the resource check outside the checkout so omitted data files cannot hide behind editable installs.
Full application and security gates remain required. No source/fixture validation result is reported as
query execution or tenant acceptance. The [authoring contract](../HUNT_TEMPLATES.md) includes primary
ATT&CK and Sigma references, detailed bounds and the remaining conversion/verification boundaries.
