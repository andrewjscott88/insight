# 0061: Golden archetype baselines with explicit missing families

- Status: Accepted; amended by [ADR 0092](0092-golden-coverage-classification.md) (coverage classes and
  snapshot maintenance)
- Date: 2026-12-09
- Roadmap: partial R04 ([#159](https://github.com/andrewjscott88/insight/issues/159))

## Context

R04 asks for named golden tests for nine actors, ransomware, telecommunications, a CVE and a document,
with the hunt families expected for each archetype. The current library contains eight Windows starter
templates. Salt Typhoon, TEMP.Veles and LAPSUS$ receive none from their direct enterprise catalog links;
the four required non-actor kinds do not yet select playbooks. Passing tests of the current output
cannot establish the full family-coverage acceptance criterion.

## Decision

Keep a test-only fixture manifest with separate desired and observed records. Desired family examples
name representative exact ATT&CK IDs, a domain, public source URLs and the relevant future roadmap work.
These are reviewed expectations, not executable selection rules. Actor case labels use the agreed R05
vocabulary; R05 owns the separate runtime classification data. Non-actor synthetic subjects are labelled
as such and make no real-world attribution.

The observed snapshot projects the bounded guide produced by the real service. It records ordered
template keys, current behavior families, exact matched technique IDs, complete query-language bundles,
the number of unrated examples, sharing label and fixed timestamp. A selected example only contributes
its exact matched IDs to a desired family's example record. Missing IDs and wholly unrepresented
families remain explicit. No execution, syntax verification, relevance score or silver/gold tier is
inferred from a template name or a passing test.

Use the bundled ATT&CK catalog and R01's socket-denying isolation. Catalog cases have empty, fully
migrated in-memory SQLite databases. Only the CVE and document cases create a minimal synthetic report,
with fixed identifiers, timestamps, explicit tags and a fixture audit event. They create no actor links.
Tests verify that guide reads add no audit writes. External source URLs are review provenance; test
execution never fetches them.

The projection excludes ordinary prose and section order. Query bundles must match a whole known static
template, so an unknown, truncated or interpolated query bundle fails with the named case. The source
manifest pins its reviewed catalog edition. Snapshot updates require an evidence-based review rather
than an automatic rewrite command.

## Consequences

All 13 requested cases gain a regression baseline. The baseline shows 13 playbooks, 52 unrated examples,
and 26 of 32 desired case-family expectations with no matching example technique. Six expectations
have at least one representative ID with an example, which does not imply complete family coverage.

R04's full acceptance remains open. R23–R29 must supply the missing family capabilities, and R21 must
establish verified tiers. This change adds no production code, dependency, migration, new attribution,
runtime family selector, external request or query execution. Existing TLP and permission behavior stay
under their existing service/API tests.

## Evidence and maintenance

The fixture records the official ATT&CK group pages for FIN7 (G0046), Scattered Spider (G1015), Akira
(G1024), APT29 (G0016), Volt Typhoon (G1017), Salt Typhoon (G1045), Sandworm (G0034), TEMP.Veles (G0088),
and LAPSUS$ (G1004), reviewed on 9 December 2026. Public ICS procedures are desired test targets and do
not become direct enterprise group relationships. The theme uses its existing exact T1486 mapping;
telecom targets use source-backed network-device examples already present in its full catalog scope.
The CVE and document expectations come from the explicit synthetic fixture tags.

When real family support lands, reviewers update the observed snapshot and its missing-example record
together, retaining the desired cases and documenting the new evidence. Full R04 status can change only
after its family assertions are actually met; golden-test success alone cannot close that requirement.
