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
- **Live measurements** use exact fractions before display rounding. A mean may fall by at most 1/2
  (exactly 0.5 passes). A kind that was `not_built` may become measured, but a measured kind may not become
  `not_built`. Golden fixtures may gain templates. Losing a template fails even if another replaces it.
- **Baseline** `tests/quality/baseline.json` (`insight-guide-quality-baseline-1`) has one metric per line,
  with compatibility fields (census format, clock, policy, golden format, tolerance). Missing, corrupt or
  incompatible data fails with exit code 2.
- **Baseline reductions** require a new decision for each decrease, including a smaller mean within the
  live tolerance. Preserve earlier `reductions` entries and append one with `metric`, the exact old and new
  strings in `from` and `to`, and the numbered `docs/adr/NNNN-slug.md` path in `adr`. For `golden:<fixture>`,
  record both complete sorted arrays of template IDs. The same pull request must add a line to the cited
  ADR naming the metric and explaining the change. Prior decisions cannot authorize another reduction.
  A missing metric or a wider tolerance is always invalid. The tolerance stays fixed at `1/2`.
- **Baseline history** is checked with `baseline-change --base-commit <full SHA>` against the base tree and
  ADR text. A missing baseline counts as a first introduction only if Git confirms the tree predates it.
  The local `--base OLD.json` option compares files but cannot verify new ADR lines.
- **CI** runs one Python 3.13 job, **Guide quality regression gate (baseline)**. It compares the bytes of two
  independent live measurements for determinism, checks the result against the baseline, then checks the
  baseline change. The milestone gate reuses `ci.yml`. CI never regenerates a baseline and `propose` refuses
  to write the committed file.

## Consequences

- The [initial baseline](../TESTING.md#guide-quality-gate-r03) records 129/178 groups with a silver or gold
  hunt on the empty database and 178/178 on the seeded database. Gold shares were 0/212 and 0/392, with
  actor means of 49215/712 and 90 respectively. Other built kinds averaged 15. Five kinds were `not_built`
  on the empty database. The 13 goldens printed 9 templates.
- A first gold review raises the gold share and passes. Raising each baseline metric is a one-line change.
- With a non-zero gold share, adding silver hunts lowers the share and fails until someone reviews the
  change deliberately. This is intended: the gold share is a ratio.
- Template-hunt counts and coverage beyond these four rules (for example P3 targets) are not gated here.
- The job adds about two minutes to CI (two census runs plus installation), not repeated per Python version.
