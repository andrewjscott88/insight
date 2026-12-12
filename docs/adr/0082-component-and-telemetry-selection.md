# ADR 0082: Component witnesses and one playbook per telemetry family

Status: Accepted

## Context

R19 asks for template selection based on ATT&CK data components, with explicit parent/sub-technique
relationships and one example per telemetry family, up to six. R18 supplies that template metadata;
R17 supplies typed plans, R37 measures the displayed guide, and R04 preserves named archetype gaps.
The prior selector accepted exact techniques and deduplicated by behavior family with a four-playbook
cap. A parent-only mapping could not select a starter even when the pinned detection metadata supported
it. Conversely, changing only that selector would leave typed provenance, coverage and render bounds
inconsistent or silently turn an inferred child into an attributed actor method.

## Decision

Use the shipped, pinned ATT&CK snapshot for selection. `hunt_template_matching.py` checks an exact
technique or an immediate parent/child relationship in the same ATT&CK domain. Siblings and unknown
IDs do not match. Every template data component must occur in a subject detection strategy that also
covers every required template platform; the authored template technique must pass the same test.
Missing context, components, platform evidence or detection strategies yield no match. A later operator
catalog sync, report prose or a software relationship cannot supply a selection witness.

Keep the supplied subject technique IDs intact. A `TemplateMatch` separately records the subject ID,
template technique ID, relation, component IDs, detection-strategy IDs, source version and SHA-256.
The exact source method remains the ID in hypotheses, examples and catalog/report evidence. Human
selection notes explicitly label **Parent match** or **Sub-technique match** as a planning inference,
not a new method attributed to the subject. Renderers consume these supplied facts without reading
catalogs or inferring relationships from prose.

Preserve current linked-report priority, then prefer any exact match over inferred-only candidates,
then use authored priority and stable template ID. Select at most one playbook per `telemetry_family`,
up to six. The older `family` metadata remains a descriptive behavior grouping. Matching happens before
the twelve-technique reference cap. Software-only methods remain ineligible for actor query selection.

Version 2 adds optional `telemetry_family` and `template_matches` hunt fields. Existing documents remain
valid with their empty defaults, while new match records require a template identity, telemetry family,
unique subject/template pairs and the same subject-method set as the hunt. Structural validation checks
relation direction and unique witnesses; the builder checks their actual pinned catalog membership.
These typed fields participate in the semantic content hash. Legacy version 1 JSON retains its exact
field shapes and continues to carry the current selection in its sections.

Clients that pin the older closed version 2 JSON Schema must refresh it for the new telemetry and match
fields, the six-hunt bounds, and RM-66's additive effort field. Current-reader support for older exports
does not change those client validators. The existing `insight-hunt-guide-2` marker is retained.

Raise the shared guide limits to six query-bearing groups and 24 platform examples; each group still
contains at most four. Whole-query, section, text and evidence limits remain. A template match never
marks an example verified, available locally or runnable. Existing fixed query bytes are unchanged.

Coverage reuses component-qualified candidates for all scoped techniques and separately selects only
eligible actor methods. Software-only rows can show available candidates without receiving credit.
A complete unchanged query bundle must survive rendering before coverage is counted. The existing
`without_exact_template` field retains its exact-template availability semantics: a parent-only match
still lacks an exact template, while an ineligible software-only exact candidate is available. New
`techniques_with_exact_examples` and `techniques_with_inferred_examples` counters are disjoint; the latter
counts shown methods with no shown exact example. Candidate match witnesses remain explicit on each
coverage row. Readiness stays `not_assessed` and `runnable_here` stays null.

## Reviewed selection consequences

The eight current templates cover only three telemetry families: process, registry and module load.
The new six-family maximum therefore does not mean six examples for current actors. The reviewed R04
snapshot preserves every desired family and missing-technique expectation. Its changes are deliberate:

| Named case | Prior selected templates | R19 selected templates |
| --- | --- | --- |
| FIN7 | Encoded PowerShell; scheduled task | Encoded PowerShell; Run key |
| Scattered Spider | Encoded PowerShell | Encoded PowerShell |
| Akira | Encoded PowerShell; archive staging | Encoded PowerShell |
| APT29 | Encoded PowerShell; scheduled task | Encoded PowerShell; Run key |
| Volt Typhoon | Encoded PowerShell; LSASS dump; archive staging | Encoded PowerShell |
| Salt Typhoon | None | Password filter, inferred from the source's T1556 parent |
| Sandworm | Encoded PowerShell; LSASS dump; scheduled task | Encoded PowerShell |
| TEMP.Veles; LAPSUS$ | None | None |

Across the named actor and non-actor cases, selected platform examples change from 52 to 36, and desired
family expectations without a representative exact example change from 26 of 32 to 29 of 32. The Salt
Typhoon inference does not assert T1556.002 in its actor methods or satisfy an exact desired-family target.
The reduction records the requested telemetry diversity policy; it is not a measured quality gain.
R23–R29 still own the missing families, and R21 still owns verification. Tests retain these gaps rather
than editing desired-family expectations to fit the selected output.

## Validation and boundaries

Regression tests cover exact, parent and child relationships, sibling/unknown rejection, missing and
mismatched component/platform witnesses on both sides, stable report/exact priority, six independent
families and 24 intact examples, JSON/Markdown/PDF projection, closed typed records, content-hash changes,
legacy document defaults and exact-availability coverage compatibility. An authenticated API case checks
that a parent tag stays separate from a hidden child report. Existing authorization and sharing sweeps
continue to test hidden reports, hidden links, revoked access and current-hash preconditions. A workspace
case checks the labelled inference above and inside the full coverage list.

No network request, database write, new dependency, migration, model call, telemetry search, backend
query, rule evaluation or tier promotion is introduced. All existing report/association visibility,
TLP, escaping/defanging, reference and query-copy checks remain in force. This decision amends the
selection and aggregate query limits in ADRs 0049, 0077 and 0079; their execution and access boundaries
remain unchanged. Full CI and milestone gates remain required before merge.
