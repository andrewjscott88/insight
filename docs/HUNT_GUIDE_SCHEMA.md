# Hunt guide JSON contract (R17)

The default Threat Hunt document is `insight-hunt-guide-2`. It gives each planned hunt explicit
hypotheses, data requirements, example queries, result criteria, follow-up checks, guardrails and source
references. These fields describe a plan assembled from fixed guidance and currently visible evidence.
They do not record a completed hunt or establish that an example works in an operator's environment.

The [JSON Schema](schemas/insight-hunt-guide-2.schema.json) is generated from the same Pydantic models used
before API output and rendering. `GET /api/hunt-guides/schema` returns that contract. It requires the
existing READ permission; scoped API keys need `read-intel`. It reads no intelligence, writes no row or
audit event, and grants no write capability. The public workspace does not gain anonymous API access.

See the [API reference](API.md#hunt-guide-previews-and-downloads),
[curl examples](API_GUIDE.md#hunt-guide-previews-and-downloads) and
[ADR 0077](adr/0077-typed-hunt-guide-contract.md).

## Representations and the transition release

| Request | Representation |
| --- | --- |
| `?format=json` or `?format=json&version=2` | Version 2 JSON, including typed `hunts` |
| `?format=md` or `?format=pdf` | Markdown or PDF derived from the validated version 2 document |
| `?format=json&version=1` | The previous JSON field and nested-object shapes, retained for one transition release |
| `?format=md&version=1` or `?format=pdf&version=1` | `422`; the compatibility representation is JSON only |

`version` accepts only `1` and `2`. Both versions are rebuilt under current access and sharing limits;
requesting version 1 does not retrieve an old snapshot. Legacy JSON has no `hunts` field and retains
`schema_version: "insight-hunt-guide-1"`. Its existing `sections`, `techniques` and `catalog_sources` shapes
remain intact. The version 2 playbook facts live in `hunts`; their old prose copy is omitted from version 2
`sections`, and the workspace and file renderers derive the displayed playbook from those typed facts.

R22 updates indicator selection and prose within those existing sections. Activity dates remain
unknown; daily report-age and use guidance participates in the representation's content hash.
The additive fields documented for the separate `insight-sweep-v1` actor export are not new hunt-guide
schema fields. Existing version 1 nested shapes and older version 2 input defaults stay valid.
[Indicator policy and size limits](THREAT_HUNT.md#precision-first-indicators-r22).

Clients that parse the earlier field set should request `format=json&version=1` while updating to version
2. Move to `hunts[].detections` for structured playbook examples. Continue to handle empty arrays and
unknown metadata explicitly; a plan without queries is a supported result.

## Document fields

| Field | Meaning |
| --- | --- |
| `kind`, `ref` | One of the nine existing starting kinds and its exact subject reference |
| `title`, `summary`, `tlp` | Display text and the most restrictive label of the evidence used |
| `created_at`, `valid_until` | Creation time and the one-hour review deadline; a supplied time includes its time zone |
| `id` | Stable UUID for the subject; it does not authorize access or identify a particular content revision |
| `schema_version` | Exactly `insight-hunt-guide-2` |
| `content_hash` | SHA-256 of the bounded semantic version 2 content |
| `build_commit`, `attack_release` | Source-build and loaded ATT&CK edition metadata; an unstamped build uses `unknown` |
| `sections` | Bounded contextual prose, with existing query/reference/identifier annotations where applicable |
| `techniques` | The complete ranked technique projection and its visible provenance |
| `catalog_sources` | Public catalog citation metadata and current visible link state |
| `hunts` | Up to six typed plans, with local evidence references and explicit readiness |

The validation model permits empty internal identity/time metadata for isolated fixtures and planning
objects. Services populate identity and review times for a generated API guide. Empty catalog metadata
does not acquire a fabricated date or source. No report body, publisher summary or private analyst note
is added by the typed projection.

## A typed hunt

| Field | Contents and boundary |
| --- | --- |
| `id`, `title` | A stable local hunt identifier and display title; hunt IDs are unique within the guide |
| `template_id`, `technique_ids` | The exact selected static template and techniques; a query example requires a nonempty template ID |
| `telemetry_family` | Selected template's log family; empty on older documents and query-free plans |
| `template_matches` | Bounded subject/template relationships with component and detection witnesses; empty on older documents |
| `readiness` | Always `unverified_planning` in this version |
| `hypotheses` | At least one `{statement, basis, technique_ids, evidence_ids}` record |
| `data_requirements` | `{description, platforms, table_identifiers, field_identifiers, availability, evidence_ids}`; availability is always `not_assessed` |
| `detections` | `{id, title, language, text, technique_ids, evidence_ids, verification}`; verification is always `unverified` |
| `success_criteria`, `null_criteria` | `{statement, origin, status}` guidance for interpreting a supporting result or no matching results; status is always `planning` |
| `steps`, `selection_notes` | Fixed procedural guidance and the exact selection basis |
| `pivots` | `{description, evidence_ids}` follow-up checks |
| `guardrails` | `{category, statement, evidence_ids}` limits and interpretation guidance |
| `evidence` | Tagged source records described below; evidence IDs are unique within this hunt |
| `effort` | Authored difficulty, minute bounds, skills and roles; `null` for an unrated outline or older document |

`hypotheses[].basis` accepts `fixed_planning`, `catalog_mapping`, `report_tag` or `software_planning`.
The current builder uses fixed planning hypotheses with separate source references. A recorded catalog
mapping or report tag is a selection basis, not a verified query-to-subject relevance finding.

R19's optional `template_matches` records have `technique_id` (the actual subject method),
`template_technique_id`, `relation` (`exact`, `parent` or `subtechnique`), `component_ids`, `detection_ids`,
`attack_version` and `attack_source_sha256`. Every nonempty list describes exactly the hunt's selected
subject methods, has unique subject/template pairs, and requires a template ID and telemetry family.
Each match has 1–16 components and 1–64 detection IDs; a hunt has at most 512 matches. Structural validation
checks relationship direction and duplicate witnesses without opening a catalog. The builder separately
checks actual witnesses against the shipped snapshot. Parent inference does not create actor attribution.
Both new fields participate in the guide content hash. No field asserts query verification.

Current readers accept older version 2 exports using the documented empty or null defaults. Clients
that pin an earlier closed version 2 JSON Schema must refresh the published schema before validating
new guides: the new `effort`, `telemetry_family` and `template_matches` fields and six-hunt bounds require
that updated contract. The format marker remains `insight-hunt-guide-2`.

Criteria distinguish `origin: fixed_guidance` from `origin: template`. Guardrail categories are
`authorization`, `execution`, `interpretation`, `sharing`, `coverage`, `false_positive` and `query_limit`.
These are descriptions, not enforced policy in another tool. Empty platform/table/field lists mean those
details were not supplied. Insight does not inspect a telemetry inventory or assume that the logs exist.

Current actor guides project their selected static playbooks. Other guides, and actors with no selected
playbook, contain a plan with no fabricated query examples. Fixed success and null-result guidance makes
clear that a match needs review and that no match describes only the systems, dates and coverage checked.

## Authored effort and older documents

Template-backed hunts include `effort: {difficulty, min_minutes, max_minutes, skills, roles}` from the
packaged template. Difficulty is `foundation`, `intermediate` or `advanced`; the inclusive minute bounds
are strict integers from 5 to 480 with minimum no greater than maximum. Skills and roles each have one
to eight distinct printable labels of at most 80 characters. These estimates assume the logs are ready
and do not measure execution time, query quality or local readiness.

Older version 2 documents may omit `effort`; validation defaults it to `null`, without consulting today's
template catalog. Generic query-free outlines also retain `null` and display **Not rated** in the workspace. File exports make no time or level claim for these plans.
Newly built
documents consistently include the field. All populated effort fields participate in the version 2
hash and saved-hunt semantic digest. Their rendered text shares the narrative budget. Version 1 JSON
retains its previous fields and hash domain. [Authoring policy](HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66).

## Evidence kinds

Every evidence record has `id`, `kind` and `tlp`. Additional fields depend on `kind`:

| `kind` | Additional fields | What it records |
| --- | --- | --- |
| `report_tag` | `report_id`, `technique_id` | An exact technique tag on a selected, visible report |
| `report_reference` | `report_id` | A selected report as context, without inventing a technique tag |
| `catalog_mapping` | `subject_ref`, `technique_id`, `source_url` | An explicit catalog subject-to-technique mapping |
| `technique_reference` | `technique_id`, `source_url` | The technique's source reference |
| `software_relationship` | `software_id`, `technique_id`, `source_url` | Software-derived planning, distinct from a direct actor mapping |
| `source` | `source_url`, optional `source_id`, `title` | A fixed template or other explicit source reference |

Each `evidence_ids` entry must resolve inside its own hunt. Hypotheses, examples and technique-bearing
evidence may refer only to that hunt's selected techniques. IDs cannot silently connect one hunt's
evidence to another. The guide label cannot be less restrictive than an evidence record. The current
projection conservatively labels its evidence with the guide's already computed aggregate label.

All document, hunt and evidence objects reject unknown fields. The JSON Schema describes field types,
tagged alternatives, allowed values and bounds. Runtime validation also enforces relationships between
fields: local references, unique identifiers, selected techniques, label consistency, chronology and
combined budgets. Validating only JSON Schema is not a substitute for those semantic checks.

## Bounds and exact example text

The existing report and indicator selection caps remain. The typed document adds explicit bounded
collections: at most six hunts, 16 hypotheses per hunt, 32 data requirements, 32 pivots, 32 guardrails,
512 evidence records per hunt, and 16 success or null criteria per collection. A hunt has at most four
examples. Across narrative sections and typed hunts there are at most six query-bearing groups and
24 examples. Context has at most 25 sections, including a generated limit notice, and 150 lines per
section. Typed and contextual narrative share the 40,000-character budget.

Supported example languages remain `kql`, `spl`, `elastic-eql` and `security-onion`. R17 adds no Sigma
conversion or new backend. Query text retains its exact whitespace, operators and string literals.
It must be nonblank printable ASCII with newlines, at most 2,500 characters, 40 lines and 100 columns.
Tabs, carriage returns and oversized blocks are not rewritten into plausible code. The guide builder
omits an unsupported block whole with a notice; validation rejects an invalid supplied document.

## Minimal planning document

This is a valid planning object with synthetic report metadata and no example query. Generated API
responses also populate the identity/build/review fields described above.

```json
{
  "kind": "document",
  "ref": "report-demo",
  "title": "Review the saved report",
  "summary": "Choose a testable question and confirm log coverage.",
  "tlp": "GREEN",
  "created_at": "2026-12-10T12:00:00+00:00",
  "schema_version": "insight-hunt-guide-2",
  "sections": [],
  "hunts": [{
    "id": "planning:document:report-demo",
    "title": "Plan checks from the saved evidence",
    "readiness": "unverified_planning",
    "hypotheses": [{
      "statement": "Choose a question supported by the report before searching logs.",
      "basis": "fixed_planning",
      "evidence_ids": ["report:report-demo"]
    }],
    "detections": [],
    "null_criteria": [{
      "statement": "No matching records does not resolve missing log coverage.",
      "origin": "fixed_guidance",
      "status": "planning"
    }],
    "evidence": [{
      "id": "report:report-demo",
      "kind": "report_reference",
      "report_id": "report-demo",
      "tlp": "GREEN"
    }]
  }]
}
```

## Rendering and content identity

Markdown and PDF consume a validated `HuntGuideV2`. Their typed playbook display is generated from the
supplied fields; it is never reconstructed by parsing a prose sentence. Rendering performs no database
read, catalog lookup, source fetch, model call or rule execution. The same validated document renders
deterministically. Existing indicator defanging, copyable approved references, exact query blocks and
PDF sharing labels remain in place. The final display bounds disclose any omitted prose.

For offline rendering of an already authorized export:

```python
import json
from pathlib import Path

from insight.hunt_guide_render import to_markdown, to_pdf
from insight.hunt_guide_schema import validate_document

document = validate_document(json.loads(Path('hunt-guide.json').read_text(encoding='utf-8')))
Path('hunt-guide.md').write_text(to_markdown(document), encoding='utf-8')
Path('hunt-guide.pdf').write_bytes(to_pdf(document))
```

The canonical digest includes typed hypotheses, requirements, criteria, pivots, guardrails, evidence
and examples, along with the rest of the bounded content and source-build/catalog metadata. It excludes
only `id`, `content_hash`, `created_at` and `valid_until`. Canonical JSON uses sorted keys, compact
separators and UTF-8; the hash input is prefixed by `insight-hunt-guide-content-v2` plus a NUL byte.
Version 1 computes its own digest over its own field set with a `v1` prefix. The stable subject ID is
shared, but the two representation hashes are not interchangeable.

`expected_hash` is checked against the representation requested. Read version 2 JSON before requesting
a Markdown/PDF file. A version 1 hash checks version 1 JSON only and does not cover typed fields absent
from that representation. Default workspace previews use version 2: a typed-only edit invalidates the
preview even if its legacy prose did not change. Changes and the one-hour review deadline require a
fresh review under the existing [download rules](THREAT_HUNT.md#guide-identity-and-checked-downloads-r15).

## Quality and remaining work

R17 rejects claimed silver/gold readiness, verification dates and other undeclared fields.
[R21 template tiers](HUNT_TEMPLATES.md#verification-tiers-r21) control which hunts print. The guide
schema still labels exported examples unverified. A template ID alone earns no tier.

The census scores guides under `guide-quality-evidence-2`: documentation slots from the planning
sections, plus verification, relevance and freshness from typed hunts (template matches, typed evidence
and printed query bytes) and R21 events ([formulas](THREAT_HUNT.md#guide-quality-score-r02)). The guide
contract is unchanged: examples still carry `verification: "unverified"`. R03's quality gate is separate
work. R17 introduces no database migration, stored-guide import endpoint or new
dependency.
