# 0090: CI regression gate on hunt-guide quality

Status: Accepted, 23 December 2026. Implements R03 ([#158](https://github.com/andrewjscott88/insight/issues/158)).
Builds on the census (R01, [TESTING.md](../TESTING.md#hunt-guide-census-r01)), the Guide Quality Score
([ADR 0088](0088-evidence-guide-quality-score.md)), tiers ([ADR 0087](0087-hunt-verification-tiers.md)) and the
R04 golden fixtures.

## Context

R03 asks CI to fail when the share of groups with a runnable hunt drops, the gold share drops, a guide
kind's mean score drops by more than 0.5, or a golden fixture loses a hunt. Raising the baseline should be a
reviewed one-line change, and lowering it should need an ADR note. The census takes about 35 seconds, and
the test matrix runs up to four Python versions.

## Decision

- `scripts/guide_quality_gate.py` reads one census result and the 13 golden snapshots, built with the
  existing census, scoring, tier and golden code. It adds no scoring, tier or selection logic.
- **Metrics per database (empty and seeded):**
  - **runnable group share:** built actor guides with at least one printed hunt whose template is currently
    silver or gold, over built actor guides;
  - **gold share:** printed template hunts with an effective gold tier, over all printed template hunts,
    all nine kinds pooled;
  - **exact mean GQS** for each of the nine kinds, or `not_built`.

  Each golden fixture records its sorted set of printed template IDs.
- **Gold-share denominator:** printed template hunts only. Planning-only hunts carry no template, query or
  tier, so including them would let adding or removing planning text move the share. `0/0` means nothing
  to measure and equals a zero share. Gold counts only effective gold, never eligibility.
- **Comparisons:** shares and means compare as exact fractions before display rounding. A mean may fall by
  at most 1/2 (exactly 0.5 passes). A kind that was `not_built` may become measured, but a measured kind may
  not become `not_built`. Goldens compare by template identity, so a one-for-one replacement still fails.
- **Baseline** `tests/quality/baseline.json` (`insight-guide-quality-baseline-1`) has one metric per line,
  with compatibility fields (census format, clock, policy, golden format, tolerance). Missing, corrupt or
  incompatible data fails with exit code 2.
- **Reductions:** compared with the base branch's copy, every lower value, missing metric, lost golden
  template or wider tolerance must appear in the head baseline's `reductions` with an existing
  `docs/adr/` file that names the metric. The entry is in-tree, so the rule holds for pull requests,
  pushes and the merge queue alike.
- **CI:** one job, **Guide quality regression gate (baseline)**, on Python 3.13. It measures twice in
  separate processes, requires identical bytes, compares, then checks reductions. It is in `ci.yml`, so the
  milestone gate runs it. CI never regenerates a baseline; `propose` refuses to write the committed file.

## Consequences

- The first baseline: 129/178 and 178/178 groups with a silver or gold hunt; gold shares 0/212 and 0/392;
  actor means 49215/712 (empty) and 90 (seeded); every other built kind 15; five saved kinds `not_built` on
  the empty database; 9 printed templates across the 13 goldens.
- A first gold review raises the gold share and passes. Raising the baseline afterwards is a one-line change.
- With a non-zero gold share, adding silver hunts lowers the share and fails until someone reviews the
  change deliberately. This is intended: the gold share is a ratio.
- Template-hunt counts and coverage beyond these four rules (for example P3 targets) are not gated here.
- The job adds about two minutes to CI (two census runs plus installation), not repeated per Python version.
