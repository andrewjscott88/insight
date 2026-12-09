# 0060 — Sourced actor archetypes as static data

**Status:** Accepted

**Date:** 2026-12-09

**Roadmap:** [R05 / #160](https://github.com/andrewjscott88/insight/issues/160)

## Context

R01 measures every bundled guide subject and partial R02 computes a documentation-coverage policy.
Its actor summary initially had one explicit `unclassified_pending_r05` bucket because a name or report
keyword is insufficient evidence for an actor archetype. All 178 current bundled groups need one to
three reviewable operational labels before these measurements can be compared by archetype.

The issue enumerates eight tags spanning motive, environment and operational pattern. They overlap.
An actor may have several documented patterns, and an industry target does not establish a technical
capability. Public descriptions also differ in attribution confidence. Calling every host intrusion
`endpoint-apt` would silently add a motive or attribution that some sources do not supply.

## Decision

1. Ship `data/actor_archetypes.json` as `insight-actor-archetypes-1`, initially editorial version
   `actor-archetypes-1`. It contains all 178 exact ATT&CK IDs, one to three distinct tags per ID, an
   evidence note and section-specific public references for each tag. Pinned source metadata, the
   bundled catalog digest and curation date identify what was reviewed. This is Insight editorial data,
   not a native MITRE taxonomy or a claim of complete intelligence.
2. Explicitly extend the issue's original eight-tag taxonomy to nine by defining `endpoint-intrusion`
   for directly documented host activity without assigning an APT/state/espionage motive. No tag is a default. Preserve source
   uncertainty, keep the taxonomy non-exhaustive and avoid deducing ICS/mobile/network capabilities
   solely from victim sectors, aliases or a cross-platform software family's capability list.
3. Validate the packaged data through the pure, bounded `actor_archetypes.py` reader. Enrich bundled
   and synced `Group` records by exact ID in `threat_library.py`. Names, aliases, descriptions and local
   report text are never classification inputs. Future unmapped IDs remain empty. Library reload clears
   both caches; a synced library cannot override the packaged mapping. Known IDs retain the mapping's
   separately dated source evidence, while new IDs stay unclassified. Edits go through a data PR,
   package build and restart, with no new write route, runtime setting or network request.
4. Version the measurement contract to `insight-guide-census-3`. Actor rows carry explicit tags, their
   evidence records and a classification status. R01 adds pooled actor/item counts by tag; partial R02
   adds per-tag macro-means. Each actor appears once per explicit tag, so bucket totals are non-additive.
   Both views separate empty and seeded datasets, exclude non-actors and retain an
   `unclassified_no_mapping` bucket. Missing guides stay separate from scored-zero guides. Empty quality
   buckets have null means; zero coverage denominators never imply success.
5. Keep every existing per-guide R01 metric and the `guide-quality-documentation-1` calculation.
   Static actor labels supply no structured query binding, verification event or freshness clock.
   Those components still earn zero, the attainable score stays 55/100, and silver/gold tiers stay
   unavailable pending R21. R05 completes the sourced-archetype aggregation portion only; R02 remains
   incomplete for structured query provenance. R03 is not added or weakened.

## Consequences and validation

The initial mapping has 208 memberships across 178 actors. Narrow source-backed operational labels
allow the census to expose gaps that a whole-catalog mean can hide. They do not alter the plan, query
catalog, guide/API schema, database, TLP policy, single-worker architecture or no-runtime-model rule.
The existing exact method matching and precision-first rules remain authoritative.

Editorial review is still needed: a parser can verify structure and direct ID membership, but cannot
prove an external report. Tests require complete coverage of the pinned bundled groups, source
references and valid direct technique/software witnesses. Counterexamples protect against inferring
ICS from industry, ransomware from extortion, or APT activity from a familiar name. Other tests cover
static edits and cache reload, unmapped synced groups, duplicate/invalid data, overlapping aggregates,
separate datasets and unchanged query-evidence unknowns. The full census is compared against the
accepted R01/R02 rows to ensure the new dimensions do not change prior per-guide measurements.

See [the taxonomy, sources, editing workflow and worked grouped baseline](../ACTOR_ARCHETYPES.md).
This decision extends [ADR 0059](0059-partial-guide-quality-score.md)'s summary grouping; it leaves
that decision's score formula and unavailable-provenance rules in force.
