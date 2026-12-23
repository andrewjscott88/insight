# Packaged hunt templates (R18)

Insight's eight Windows starters are data files in `src/insight/hunt_templates/`. Their existing
playbook prose, selection priorities and 32 Defender KQL, Splunk SPL, Elastic EQL and Security Onion
Hunt examples are preserved. Guide builders consume `HuntTemplate` and `GuideQuery` DTOs; R19 adds
component, platform and telemetry metadata to the template projection and uses it for selection.
The catalog has no upload endpoint, telemetry connection, model call or detection-rule execution.

Each template also supplies an authored Sigma source draft and synthetic event expectations for later
conversion and verification work. These are inputs, not results: every source has `status: source_only`,
every fixture reference has `status: unverified_expectations`, every fixture file has
`evaluation: not_run`. Each template's `tier` is granted only through the R21 event log
([Verification tiers](#verification-tiers-r21)); only silver and gold templates print.

## Files and stable identities

For the stable ID `encoded-powershell`, the three resource paths are:

- `hunt_templates/encoded-powershell.yml`: metadata, prose and exact backend overrides.
- `hunt_templates/sigma/encoded-powershell.yml`: the experimental Sigma source draft.
- `hunt_templates/fixtures/encoded-powershell.json`: authored candidate/non-candidate event expectations.

IDs are lowercase ASCII slugs, at most 80 characters. The metadata filename and both material paths
must match the ID exactly. A source rule has its own stable UUID, repeated in the metadata and fixture
file; the eight initial UUIDs use UUID5 with the URL namespace and
`https://github.com/andrewjscott88/insight/hunt-templates/<id>/sigma/1` as the name. A template rename
or rule-ID replacement is an identity change and requires explicit review.

The `.yml` files use the **JSON subset of YAML 1.2**: UTF-8 JSON objects, quoted keys and strings,
arrays, and JSON scalar syntax. Authors may use `json.dumps(..., indent=2)` to write them. General YAML
features are deliberately unavailable: no aliases, anchors, tags, merge keys, comments, implicit type
coercion or multiple documents. Duplicate object keys and non-finite numbers are rejected. Python's
standard JSON parser supplies this data-only boundary without adding a runtime dependency.

The published closed structural contracts are:

| Contract | Documentation copy | Installed resource |
| --- | --- | --- |
| Template metadata | [insight-hunt-template-1.schema.json](schemas/insight-hunt-template-1.schema.json) | `data/hunt-template.schema.json` |
| Authored Sigma subset | [insight-hunt-template-sigma-1.schema.json](schemas/insight-hunt-template-sigma-1.schema.json) | `data/hunt-template-sigma.schema.json` |
| Synthetic expectations | [insight-hunt-template-fixtures-1.schema.json](schemas/insight-hunt-template-fixtures-1.schema.json) | `data/hunt-template-fixtures.schema.json` |
| Generated conversions (R20) | [insight-hunt-conversion-1.schema.json](schemas/insight-hunt-conversion-1.schema.json) | `data/hunt-conversion.schema.json` |

The Pydantic models in `hunt_template_schema.py` and `hunt_template_sources.py` generate these schemas.
Their loader adds checks that JSON Schema alone cannot express: exact hashes, distinct list identities,
valid dates, printable strings, source/fixture references and pinned ATT&CK relationships. Passing a
structural schema is only one part of catalog validation.

## Required metadata

All fields are required; unknown fields are errors at every declared object boundary.

| Field | Meaning |
| --- | --- |
| `format`, `id`, `order` | `insight-hunt-template-1`, stable identity, and unique catalog order from 0 to 63. |
| `title`, `hypothesis`, `prerequisites`, `steps`, `false_positives`, `triage`, `limits` | Existing fixed analyst guidance, with bounded nonblank printable text. |
| `technique_ids` | Exact authored ATT&CK techniques; R19 records any subject parent/sub-technique inference separately. |
| `data_components` | Exact component IDs and names from the pinned primary ATT&CK snapshot. |
| `telemetry_family`, `platforms` | Named log family and platforms needed by the template. R19 selects one playbook per telemetry family. |
| `attack_source` | Primary snapshot version, immutable commit URL and SHA-256. |
| `family`, `priority` | Descriptive behavior family and fixed selection priority; telemetry family controls deduplication. |
| `sources` | Existing public HTTPS references, with no credentials, port, fragment or whitespace. References are not fetched. |
| `sigma_source` | Source-only status, path, exact file SHA-256, stable rule UUID, derivation and limitations. |
| `backend_overrides` | One to four unique supported languages, each with a title, schema profile, literal query text, exact text SHA-256 and override reason. |
| `fixtures` | Unverified-expectations status, path, exact file SHA-256 and limitations. |
| `tier` | `bronze`, `silver` or `gold`; must equal the template's effective tier in `hunt_events.jsonl` (R21). |

The loader bounds each metadata, source and fixture file to 64,000 bytes; it accepts at most 64 templates
and at most 1,000,000 combined metadata bytes. Sources and fixtures have separate per-file bounds.
Lists, maps and text lengths also have schema limits. Query overrides retain the guide's existing
2,500-character, 40-line and 100-column limits, with printable ASCII plus newlines. No query is shortened
to make it fit. Prose rejects controls, surrogates, edge whitespace and blank strings.

`catalog()` validates the complete set before returning immutable metadata records, then caches that
package snapshot. Invalid or absent resources fail explicitly; there is no fallback to stale Python
literals. `catalog_sha256()` hashes canonical metadata in declared order. It includes the source and
fixture hashes and every override, so changes to those inputs change catalog identity. Metadata
whitespace and filesystem iteration order do not affect that identity. Source/fixture hashes cover
their exact bytes, so reformatting either requires updating its reference hash. None of these hashes
is an authenticity signature.

## Pinned ATT&CK relationships

The templates cite the bundled Enterprise ATT&CK 20.1 source at commit
`a8db2f52eb933c9c99060c123e088b3326d3a607`, SHA-256
`539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`.
The loader compares that source to `data/actors.json`, checks component names, and requires a bundled
detection-strategy witness for each technique/component pair and every declared platform. The check
uses the shipped snapshot even if an operator later syncs a different threat library.

| Template | Technique | Component | Telemetry family |
| --- | --- | --- | --- |
| `encoded-powershell` | T1059.001 | DC0032 — Process Creation | `endpoint-process` |
| `lsass-dump-command` | T1003.001 | DC0032 — Process Creation | `endpoint-process` |
| `password-filter` | T1556.002 | DC0063 — Windows Registry Key Modification | `endpoint-registry` |
| `scheduled-task` | T1053.005 | DC0032 — Process Creation | `endpoint-process` |
| `run-key` | T1547.001 | DC0063 — Windows Registry Key Modification | `endpoint-registry` |
| `wmi-child-process` | T1047 | DC0032 — Process Creation | `endpoint-process` |
| `dll-user-path` | T1574.001 | DC0016 — Module Load | `endpoint-module-load` |
| `archive-utility` | T1560.001 | DC0032 — Process Creation | `endpoint-process` |

All eight declare Windows. An ATT&CK detection-strategy link supports a planning relationship; it does
not establish backend correctness, complete technique coverage or evidence that an actor performed it.
Primary data: [pinned MITRE Enterprise ATT&CK 20.1](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json).

## Source drafts, overrides and fixture expectations

The eight Sigma files are original MIT-licensed drafts derived from the existing starter intents.
They use Windows `process_creation`, `registry_set` or `image_load` categories and canonical field names
such as `Image`, `CommandLine`, `ParentImage`, `TargetObject` and `ImageLoaded`. The local closed subset
allows named selection maps, string/list values, `endswith`, `contains`, `re`, `re|i` and an OR condition
that references every declared selection exactly once. Unsupported operators require a reviewed
contract change. Fields used in selections or fixtures must be declared by the source; technique tags
and rule identities must agree with the metadata. Structural checks do not compile regexes or evaluate
conditions.

The 27 synthetic cases contain bounded single-event maps and authored `candidate` or `no_candidate`
expectations. Each rule has both kinds. Cases include expected starter patterns and nearby exclusions,
such as wrong process parents, command-flag boundaries, registry child keys, `RunOnceEx`, non-DLL files
and archive extraction. They use invented paths and contain no deployment telemetry. A candidate means
an intended search match, never a malicious verdict or attribution. These expectations have not run
through a Sigma engine or any backend; `evaluation: not_run` is enforced by the model.

All 32 existing queries stay as explicit overrides because source conversion has not established their
equivalence. Each override names its mapping profile and reason. Defender uses its native process,
registry and image-load tables; SPL includes CIM aggregation and a raw Sysmon image-load exception;
Elastic uses ECS fields and parsed arguments; Security Onion uses Lucene escaping and its own mappings.
A single-event Sigma draft does not encode every time/result cap, aggregation, path representation,
tokenization or case behavior in those legacy examples. Regex and argument handling need backend review.

R20 converts these drafts at build time (next section) and keeps every override as a reviewed exception.
R21 supplies the verification harness and evidence-backed tiers (below). None of R18, R20 or R21 alters
R02 quality-credit rules.

Sigma's primary contracts were reviewed at commit `ba9251aa834b11a70dbf80836b453dba99c5159e`:
[rule specification](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-rules-specification.md),
[modifiers](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-appendix-modifiers.md),
[taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-appendix-taxonomy.md),
and [structural JSON Schema](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-detection-rule-schema.json).
The published upstream schema at that commit labels itself V2.0.0; its successful structural validation
does not certify a Sigma 2.1 converter or detection engine.

## Build-time Sigma conversion (R20)

`scripts/convert_hunt_templates.py` converts each draft with four pinned pySigma backends and writes
`hunt_templates/generated/<id>.json` in the `insight-hunt-conversion-1` format:

| Language | Backend and pipeline | Output |
| --- | --- | --- |
| `kql` | `KustoBackend` + `microsoft_xdr_pipeline` | Defender XDR advanced hunting tables |
| `spl` | `SplunkBackend` + `splunk_cim_data_model` (`data_model` format) | `tstats` over CIM data models |
| `elastic-eql` | `EqlBackend` + `ecs_windows` | EQL over ECS fields |
| `elastic-esql` | `ESQLBackend` + `ecs_windows` | ES\|QL over ECS fields |

The toolchain is pySigma 1.5.1 with pySigma-backend-kusto 1.0.1, pySigma-backend-splunk 2.1.0 and
pySigma-backend-elasticsearch 2.1.1, hash-locked in `requirements-sigma.lock`. It is a build tool only:
the runtime image, the wheel's dependencies and the test matrix never install it. pySigma 1.5.1 is the
newest version all three backends accept together ([ADR 0086](adr/0086-build-time-sigma-conversion.md)).

Each file binds the template ID, rule UUID and the draft's exact SHA-256, records the toolchain, and lists
the four results in that order. A result is either `converted`, with the backend's exact text and its
SHA-256, or `unsupported`, with the backend's one-line error. Nothing is edited by hand. Every file has
`status: generated_unreviewed`. The loader in `insight.hunt_convert` rejects stale, altered or
non-canonical files and any file without a template.

Current output: 31 of 32 conversions succeed. Splunk's CIM pipeline does not support `image_load`, so
`dll-user-path` has no SPL conversion. Known backend output limits, left for R21 to catch rather than
patched: CIM registry rules start `where *` and filter with `regex`; EQL uses `any where` without an
event category, and the `archive-utility` EQL regex contains unescaped quotes; ES|QL starts `from *`.

**Generated text is never printed.** Guides, exports and packages keep the 32 reviewed overrides. All 23
overrides that have a generated counterpart differ from it; Security Onion has no backend.
`tests/fixtures/hunt_override_diffs.json` pins the SHA-256 of each override-to-generated unified diff, so
changing an override, a draft or the toolchain fails until the new diff is reviewed.

Regenerate after changing a draft or the pins:

```sh
python -m venv .venv-sigma && . .venv-sigma/bin/activate
pip install --require-hashes -r requirements.lock -r requirements-sigma.lock && pip install --no-deps -e .
python scripts/convert_hunt_templates.py            # write generated/*.json
python scripts/convert_hunt_templates.py --check    # what CI runs: two identical runs equal to the files
```

Then review each changed diff (`hunt_convert.override_diff`) and update the fixture in the same change.

## Verification tiers (R21)

A tier belongs to a whole template, because a guide prints all of its queries together.
[ADR 0087](adr/0087-hunt-verification-tiers.md) records the design.

| Tier | Meaning | Printed |
| --- | --- | --- |
| `bronze` | Proposed. Staged in the catalog. | No |
| `silver` | Every printed query passes Insight's closed-subset syntax check, and every field it uses exists in the schema profile it declares. | Yes |
| `gold` | Silver, every synthetic fixture case gives its expected outcome in the Sigma-subset emulator, and a named reviewer promoted it. | Yes |

**Checks.** `insight.hunt_verify_syntax` has one checker per printed language. Each accepts only the commands,
functions and constructs these templates use, compiles every regular expression with Python's `re` (an
approximation of each engine), and fails closed on anything else. These are not the vendors' parsers, and
silver is not a run on real data. Schema profiles in `data/hunt-schema-profiles.json` list field names from:
Microsoft Learn for the three Defender tables; the Splunk CIM 6.3 Endpoint reference for Processes and
Registry; OTRF OSSEM's Sysmon event 7 schema at a pinned commit, plus Splunk's default and XmlWinEventLog
fields; and ECS 9.1.0 at a pinned commit, including allowed `event.category` and `event.type` values.

**Emulator.** Plain, `endswith` and `contains` matches ignore case; `re` searches with case and `re|i`
without; a list matches if any value does; every field in a selection must match; a missing field never
matches; the condition is an OR of all selections. Unsupported modifiers raise an error.

**Evidence and events.** `insight.hunt_verify.evidence()` hashes everything a tier depends on: the template
(without its tier), draft, fixtures, profiles, checker and emulator versions, per-query problems and fields,
and per-case results. `hunt_templates/hunt_events.jsonl` is an append-only, hash-chained log of typed
`promote`, `demote` and `reverify` events, each with actor, reason, evidence hash and date. A tier is
effective only while its event's evidence hash equals current evidence and still supports it; otherwise the
template is treated as bronze and does not print. CI also requires the log to extend the base branch's copy.

**Current state:** all 32 printed queries pass, so the verifier promoted all eight templates to silver on
21 December 2026. All 27 fixture cases pass, so all eight are eligible for gold once reviewed. Guide exports
still label examples `unverified`. The [R02 score](THREAT_HUNT.md#guide-quality-score-r02) checks
the exact printed queries against current evidence. Silver earns half verification credit and gold
earns full credit.

```sh
python scripts/verify_hunt_templates.py                 # evidence, eligible and effective tiers
python scripts/verify_hunt_templates.py --check         # what CI runs (with --base for append-only)
python scripts/verify_hunt_templates.py --sync          # after any template, draft, fixture or profile change
python scripts/verify_hunt_templates.py --review run-key --reviewer YOUR_LOGIN --reason "Replayed in a lab."
```

`--sync` appends automated events (silver promotion, re-verification on changed evidence, or demotion with
the first problem as the reason) and updates the metadata `tier`. Only `--review` grants gold, by a named
reviewer, and only for a template that is effective silver with passing fixtures. Commit the log and
templates together.

## Authoring and validation

### Difficulty and time estimates (RM-66)

Each published template requires an `effort` object. All eight shipped templates have values; authors
review them as part of a template change. They are planning estimates, not measured completion times.

| Field | Contract |
| --- | --- |
| `difficulty` | `foundation`, `intermediate` or `advanced` |
| `min_minutes`, `max_minutes` | Whole minutes from 5 through 480; minimum must not exceed maximum |
| `skills` | One to eight distinct useful skills, each at most 80 printable characters |
| `roles` | One to eight distinct suggested analyst roles, with the same text limits |

Estimates assume one scoped review with the needed logs already present. Log setup, large result sets,
missing evidence and escalation can take longer. Suggested roles do not grant application permissions.
Neither the level nor the estimate changes a template's tier or claims it runs locally.

The workspace shows these values on hunt cards. A time filter compares the available minutes with the
estimate's maximum, not its minimum. Level filters use exact matches. Sorting preserves the guide's
order within ties. Generic query-free planning outlines and old documents without these values show
**Not rated**, sort after rated hunts and match only unrestricted filters.

Filters affect on-screen hunts only. Downloads and package creation still use the complete guide
under their existing content and sharing rules. Every interaction rechecks access and the preview's current content and lifetime.
Effort participates in version 2 identity and saved comparison digests; changed estimates need another
review. Old saved comparisons are never rewritten. See [ADR 0083](adr/0083-authored-hunt-effort.md).

### Editing a template

1. Review the fixed hunt intent and primary ATT&CK component/platform relationship. Keep behavior-family
   selection and telemetry-family metadata distinct. Do not infer a missing source relationship.
2. Edit the metadata, source draft and synthetic expectations together. Preserve existing IDs. Describe
   mapping and equivalence limits in each override rather than treating a generated query as reviewed.
3. Recompute the exact UTF-8 query hashes and exact source/fixture byte hashes with SHA-256. Keep tier,
   source status and fixture evaluation explicit. Changing a hash does not validate behavior. Then run
   `python scripts/verify_hunt_templates.py --sync`; never edit `tier` or the event log by hand.
4. Run the structural/resource check and focused tests with the project's locked environment:

   ```sh
   python scripts/check_hunt_templates.py
   pytest tests/unit/test_hunt_template_catalog.py tests/unit/test_hunt_template_sources.py
   pytest tests/unit/test_hunt_query_patterns.py tests/unit/test_hunt_query_elastic.py
   ```

5. If you changed a Sigma draft, regenerate its conversion and review the override diffs (see
   [Build-time Sigma conversion](#build-time-sigma-conversion-r20)).
6. If the contract changes, regenerate all four installed/documentation schema pairs from their model
   functions and review the schema diff. Preserve the full repository quality, coverage and security gates.

The clean-wheel CI check runs outside the checkout against the installed wheel and requires all resource
files and all generated schema artifacts to agree. Regression tests compare every legacy playbook and
query against hashes captured from main commit `bbf3054eb9c68c22d3e5b985effc625d3ce4ab75`.
Do not update that baseline merely to make a changed query pass: such a change needs its own intentional
behavior review. Resource validation is separate from the full application/API/UI acceptance suite.

R17's structured-guide builder consumes the catalog through the preserved `HuntTemplate` and
`GuideQuery` boundary. Its typed examples retain these exact query bytes, selected technique IDs and
visible source links; version 1 JSON retains the previous nested shapes and its own content hash.
Catalog source drafts and fixture expectations do not supply verification evidence to either contract.
Selection, rendering, TLP handling and publication behavior remain with their existing modules.
The design decision is [ADR 0078](adr/0078-data-driven-hunt-templates.md).
