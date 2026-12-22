# 0088: Evidence-based Guide Quality Score (`guide-quality-evidence-2`)

Status: Accepted, 22 December 2026. Completes R02 ([#157](https://github.com/andrewjscott88/insight/issues/157)).
Extends [ADR 0059](0059-partial-guide-quality-score.md); uses [ADR 0077](0077-typed-hunt-guide-contract.md)
(typed guide), [ADR 0082](0082-component-and-telemetry-selection.md) (template matches) and
[ADR 0087](0087-hunt-verification-tiers.md) (tiers and events).

## Context

`guide-quality-documentation-1` kept R02's six weights (30/20/15/15/10/10) but scored verification,
relevance and freshness as zero for want of structured evidence, capping scores at 55. Since then:

- R17 and R19 put typed hunts in every guide, with `template_matches` (`exact`, `parent`, `subtechnique`)
  and per-hunt typed evidence (catalog mappings, report tags, software relationships) cited by each printed
  query.
- R21 records evidence-bound tiers in an append-only, dated event log, and its evidence holds the SHA-256
  of every reviewed query.
- R01 counts printed hunts by tier for all nine guide kinds.

Two traps had to be avoided. The census clock (4 December 2026) predates every R21 event (21 December
2026). And guide, report and catalog dates are not verification dates.

## Decision

1. Add policy `guide-quality-evidence-2` in `scripts/guide_quality_evidence.py`, used by census format 5.
   Version 1 stays in `scripts/guide_quality.py`, unchanged, with its tests; summaries refuse to mix the two.
2. **Documentation components are unchanged.** Actionability, context and telemetry are copied from
   version 1, with a `basis` added.
3. **Unit for the evidence components:** one distinct printed template hunt (`T`). Repeated templates count
   once, using the weakest copy; extra languages and repeated examples add nothing.
4. **Verification** `20 × V / (2T)`: replay the log up to the measurement date; the latest event counts only
   if it is silver or gold, bound to current evidence, still supported by it, and every printed query's exact
   bytes and language are among its problem-free reviewed queries. Gold earns 2 units and silver 1. Silver is
   automated static checking; gold adds fixture emulation and a named reviewer, so it is worth twice as
   much. Eligibility for gold is not gold.
5. **Relevance** `15 × R / (2T)`: direct subject evidence (catalog mapping for this subject, a report tag
   the caller may see, a software relationship for this software) has strength 2 and other-subject
   evidence 1. A non-exact match subtracts 1. The hunt takes the best credit whose support every printed query
   cites. No prose, names or keywords are read.
6. **Freshness** `10 × F / (275T)`, from the verifying event's recorded date: full credit through 90 days,
   linear `365 − a` units until 365 days, then 0. Future, missing or stale dates earn 0; unverified hunts
   earn 0.
7. **Census clock** moves to `2026-12-22T12:00:00+00:00` (format 5). All other census measurements are
   byte-identical at the old and new times. A test keeps the old clock visible: there every template is
   bronze with `verification_after_measurement_date`, and FIN7 scores 70.
8. The census records each template's as-of tier, verifying date, reason and number of future events.

## Consequences

- A synthetic guide with complete documentation, a gold hunt, direct exact evidence and a recent
  verification reaches 100. Real guides reach 90 at most today, because all eight templates are silver.
- Empty database: actor mean 43.9887 → 69.1221. Salt Typhoon goes from 55 to 82.5 (parent inference), FIN7
  from 55 to 90, and telecommunications stays at 15. On the seeded database every actor scores 90. Non-actor
  kinds stay at 15: they print no template hunts, and nothing is redistributed.
- A score is still not query execution, efficacy or readiness. Report-tag relevance depends on the
  caller's TLP, so the census measures at CLEAR; hidden AMBER evidence changes nothing there.
- Limits: relevance does not judge whether a template's logic suits the subject beyond the recorded match.
  Freshness rewards recent verification, not recent threat activity. Score changes caused by a new event or
  a new census time are expected and visible in `verification_records`.
- R03 (a CI threshold) remains separate.
