# 0092: Golden archetype coverage classification and snapshot maintenance

- Status: Accepted
- Date: 2026-12-24
- Roadmap: partial R04 ([#159](https://github.com/andrewjscott88/insight/issues/159)); amends
  [ADR 0061](0061-golden-archetype-baselines.md)

## Context

ADR 0061 gave the 13 golden cases separate desired and observed records. The tests then compared the whole
snapshot for equality and added three assertions tied to the baseline of the time: every case had to keep a
missing family, every printed template had to be silver, and six fixtures had to print nothing, with 36
examples and 9 printed hunts. Those checks would fail on progress. A gold promotion, a new verified family
or a fixture reaching full coverage would each break unrelated assertions. An exact-equality failure also
did not say what was lost. The old example record took the subject's technique IDs, so a parent or
sub-technique inference looked the same as an exact match.

## Decision

- **Coverage per expectation**, derived only from the printed hunts in the snapshot:
  - `represented`: every example technique is matched exactly by a printed template;
  - `partial`: some are matched exactly, or any is printed only through a parent or sub-technique
    inference;
  - `missing`: none is printed.
  The row lists exact, inferred and missing techniques separately. Each missing technique has a reason:
  `verified_template_not_selected`, naming the template, its telemetry family and the template holding that
  family, or `no_verified_template`, naming the expectation's roadmap items. A template counts as verified
  only while its R21 effective tier is silver or gold. Bronze templates are planning only, so a gap they
  could fill is a roadmap gap.
- **Regression check before equality.** `coverage_regressions` compares the fresh snapshot with the reviewed
  one. It reports a lost template by identity, a lost exact technique, a status downgrade or a removed
  expectation. Each message names the case, kind, reference, archetypes, family, template, techniques and
  what was observed. Replacing one template with another cannot hide a loss. The exact equality check runs
  afterwards. Any other change (an improvement, a new family, a different order or selection) fails with a
  request for a reviewed, hand-edited adoption. Nothing regenerates snapshots.
- **Tiers stay out of the snapshot.** The snapshot records template identity, not tier, so a silver-to-gold
  promotion changes no fixture. The tests instead assert invariants:
  - each printed template is silver or gold today;
  - each case's coverage rows equal what `family_coverage` derives from its own selection;
  - the example count equals the printed language bundles;
  - the R03 baseline's golden templates equal the fixtures' selections.
- **Acceptance is derived.** The manifest's `acceptance` must be `baseline_only_missing_families` while any
  expectation is not `represented`, and `complete` only when all are. A single case may reach full
  coverage. The manifest gains `coverage_contract: insight-golden-coverage-1`. The manifest format and
  fixture IDs (`insight-guide-goldens-1`) stay unchanged, so the R03 gate and its baseline are unaffected.
- **One builder.** `golden_snapshots()` in `tests/quality/archetype_fixtures.py` builds the 13 snapshots
  for both the R04 tests and the R03 gate.
- **Developer summary.** `scripts/golden_coverage.py` prints a deterministic per-archetype table (or JSON)
  from the reviewed snapshots, or rebuilds them with `--measure`. It shows current tiers and the roadmap
  items that still need to supply a family. It reports only; it does not score or select.

Selection is unchanged. Six missing techniques have a verified template that R19 did not select, because R19
keeps one hunt per telemetry family (ADR 0082). For example, `wmi-child-process` and `lsass-dump-command`
lose to `encoded-powershell` for Volt Typhoon. The classification records these. Changing selection is
outside R04.

## Consequences

- The baseline is now classified: 2 represented, 1 partial and 29 missing expectations. Of the 53 missing
  techniques, 6 are `verified_template_not_selected` and 47 are `no_verified_template`.
- Families still needing a roadmap item: R23 8, R24 7, R26 7, R29 5, R25 3, R27 1, R28 1.
- R04 stays open. Full acceptance needs every expectation represented through exact, verified templates
  (ADR 0061). That depends on R23–R29 and, for the synthetic document and CVE, on R29's saved-subject
  selection.
- There is no production code, dependency, migration, query execution, network access, change to tiers or
  gold approvals, or change to the R03 thresholds or baseline.
