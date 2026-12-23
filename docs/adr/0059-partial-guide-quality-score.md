# 0059: A partial, versioned guide documentation score

Status: Accepted for the bounded R02 measurement step, 9 December 2026. Superseded for the census by
[ADR 0088](0088-evidence-guide-quality-score.md) (`guide-quality-evidence-2`), which completes R02; this
policy remains available for comparison.

Follow-up: [ADR 0060](0060-sourced-actor-archetypes.md) supplies the static R05 labels and replaces this
decision's initial unclassified actor grouping with sourced, overlapping aggregates in census format 3.
The score calculation and unavailable-query-provenance rules below remain in force.

## Context

R01 enumerates all bundled guide subjects and measures the bounded output on empty and synthetic seeded
databases. R02 calls for a 0–100 Guide Quality Score with fixed weights: actionability 30, verification
20, relevance 15, context 15, telemetry 10 and freshness 10, with per-guide, per-kind and per-archetype
results. R03 separately proposes a CI regression gate.

The current `HuntGuide` export contains title, summary, kind, reference, TLP, creation time and sections
with lines and query blocks. A query has only title, language and text. It has no structured binding to
subject evidence, backend verification event or verification timestamp. At this decision's adoption,
R05's sourced actor archetypes and R21's query-verification records were not present. Matching words or recent timestamps cannot supply
that missing provenance.

## Decision

Implement policy `guide-quality-documentation-1` wholly in repository measurement code. It is a partial
documentation-coverage policy, not evidence of detection efficacy, correctness or environment readiness.
The [formulas and worked examples](../THREAT_HUNT.md#guide-quality-score-r02) define the observable
JSON fields, denominators, explicit placeholder handling and limits.

Only three components can earn credit in this policy:

- Actionability measures presence of five named instruction slots per distinct query-bearing section.
- Context measures the presence of rationale, a labelled source reference and limits.
- Telemetry measures whether query sections state their data requirements.

Verification, relevance and freshness retain their original weights and award zero points with explicit
unavailable reasons. The maximum currently attainable score is therefore 55, without rescaling. The
zero numerator means no credit can be established; it is not an observation that every query is invalid,
irrelevant or stale. Missing and future-dated, stale or recent prose dates never establish freshness.
Any later policy that uses query provenance needs a reviewed structured contract and a new policy version.

Count a slot once per section. Ignore repeated lines and exact query copies; normalize prose whitespace
and duplicate section content while preserving exact query text. Different languages within a section
do not add actionability or telemetry credit. Blank, punctuation-only and explicitly marked placeholder
content earn no presence credit. These finite rules do not assess the meaning or correctness of prose.
They do not infer a shared hunt identity across different translations in different sections.

Keep arithmetic in exact rational numbers. Each component's decimal display floors its points into
1/10,000-point integer units, and the displayed guide total sums those units. Preserve exact component
and total fractions separately. Aggregate within each dataset/kind with equal weight per built guide.
Exact means use exact scores; reported means and extrema describe the reported guide totals. Floor the
reported mean once, and retain its exact pre-floor value. Expose component means only as exact fractions
so an independently rounded component projection cannot violate mean/extrema consistency.

Missing subjects remain distinct from zero-scoring built guides. No built guides means a null aggregate.
Keep empty and seeded results separate, and retain all R01 counts, available/shown sets, uncapped catalog
denominators and description checks. Synthetic fixture links do not establish real actor activity.

For this initial step, actor results go into `unclassified_pending_r05`; non-actor attempts are counted as excluded. This
placeholder cannot satisfy R02's requirement for meaningful populated archetypes. Do not infer labels
from names, techniques or prose. R02 remains incomplete until the sourced labels and missing provenance
are addressed. Add no R03 threshold, score badge, query execution, dependency, runtime adapter, route,
database change or model call.

## Contract and compatibility

Advance the census envelope from `insight-guide-census-1` to `insight-guide-census-2`. In version 1,
`metrics.gqs.score` was null with `unscored_pending_r02`; version 2 has a numeric partial score with
policy/version, exact fractions, display units, component evidence statuses and inputs. It also adds
`quality_summary`. Other R01 measurement semantics and missing-subject handling remain unchanged.

Consumers must check both census format and scoring policy, retain unavailable reasons, and avoid
comparing unlike policies. Existing version-1 artifacts remain historical, unscored measurements; this
change does not backfill them. The application guide/API schema is unchanged. There is no migration.

## Validation and remaining acceptance

Test fixed weights and hand-worked arithmetic, bounds, zero denominators, empty and placeholder content,
duplicate inflation, false provenance claims, timestamp-only changes, exact/displayed rounding, macro
aggregation, separate datasets, missing subjects and empty aggregates. The complete offline census still
has a 120-second budget and byte-identical JSON for identical inputs across processes. Its six worked
Salt Typhoon, FIN7 and telecom cases must retain the independent full-catalog coverage measurements.

This step does not complete [R02](https://github.com/andrewjscott88/insight/issues/157), create the R05
labels, validate queries under R21 or implement R03. Those outstanding requirements stay visible in the
roadmap, score statuses and documentation.
