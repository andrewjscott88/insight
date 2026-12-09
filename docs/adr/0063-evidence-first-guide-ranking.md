# ADR 0063: Evidence-first technique ranking in every hunt guide

Status: Accepted. Date: 2026-12-09. Roadmap: R08, issue #140.

## Context

The actor builder put selected starter-template IDs before other methods. The twelve-technique display
could therefore hide a tagged method from an explicitly linked report. Theme and software plans did not
include report tags at all. Alphabetical ordering of the remaining IDs did not explain their selection.

## Decision

All nine starting kinds share a pure exact-ID ranker. It orders by these criteria, in order:

1. At least one tag on a selected, current, visible report.
2. An exact match in the existing reviewed starter-template catalog.
3. The number of distinct catalog groups with the exact technique, smallest first. This is equivalent
   to ordering by decreasing `1 / (1 + group_count)`, with no division by zero.
4. Tactic spread: the sum of earlier selections for the technique's tactics, smallest first.
5. Stable technique ID to break an otherwise exact tie. Display names never affect ranking.

The report sets and their caps retain each subject kind's existing meaning. Actor/software/campaign
links are explicit; matching theme/sector reports are contextual. Ranking never upgrades a match to
attribution. The collection helper rechecks current report state and TLP after the caller has checked
the subject association. Removed tags, hidden links, old revisions and unselected reports do not rank.
No parent expansion, software-to-actor inference or parsing of free text adds a method.

The additive JSON `techniques` array contains the complete ranked, known-technique set and each item's
source URL, tactic names, report IDs, evidence kind, template-availability flag, catalog frequency and
plain-language reason. It is independent of the twelve-item display. Unknown IDs are omitted, so the
maximum population is the union of the pinned Enterprise, Mobile and ICS catalogs.

The preview and both downloads group the first twelve by primary tactic, preserving rank numbers and
a reason per technique. Any additional report-tagged IDs print in a compact appendix. This reconciles
the twelve-item reading limit with the requirement that a technique from an included report still prints.
The existing text budget reserves those two sections and the evidence/handling limits before optional
prose, so a long source description cannot consume their space. Full per-ID provenance remains in JSON.
Draft packages retain their existing twelve-technique item cap, using the same ranked order.

## Consequences and validation

Template availability means a reviewed example exists; it is not a query-verification tier or evidence
of suitability for a local deployment. No query is added, modified or run, and actor playbook selection
retains its existing explicit-evidence and distinct-family rules. Catalog frequency measures recorded
group associations, not threat, risk, recency or uniqueness. Zero associations is explicit missing
catalog coverage, not proof that a method is novel.

Regressions cover the G1045/T1059.008 case, all nine kinds, ordered priorities, stable ties, domain
tactics, absent/removed/private evidence and the full-catalog report overflow under the text cap.
Real middleware API and NiceGUI preview checks cover the new projection. No route, dependency,
migration, permission or outbound connection is added.
