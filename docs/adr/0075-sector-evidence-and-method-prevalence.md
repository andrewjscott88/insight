# ADR 0075: Sector evidence order and method prevalence

Status: Accepted. Date: 2026-12-10. Roadmap: R11, issue #161. Refines ADRs 0045 and 0063.

## Context

Industry hunt guides showed five groups ordered by recent linked-report count, then display name.
Only those five groups supplied catalog techniques. That made a name tie affect coverage and could
produce the same twelve printed techniques for finance and government. The already bounded sector
scan contained dates needed to explain a better evidence order.

## Decision

Eligibility still comes from cited sector claims after current, visible analyst additions and
removals. The guide orders eligible group records by the following criteria, in order:

1. A MITRE ATT&CK sector claim, then a MISP galaxy claim, then an analyst-only or other cited mapping.
   A group with both catalog sources takes the first category. This is an explicit source-selection
   policy, not a numeric confidence score or a claim that every assertion from one source is stronger.
   Analyst-only mappings retain their own source label; they do not become ATT&CK evidence.
2. The newest current, visible, explicitly linked report in the existing 30-day, 500-report scan.
   Dates are when reports were added to Insight. Report counts and mere group-name mentions do not rank.
3. The catalog group's modification date. Missing or invalid dates sort after known dates; a catalog
   edit does not establish recent activity.
4. The stable group reference, ascending. Display names never break an evidence tie.

Five group records still print, with their rank, sources, latest linked-report date and catalog date.
The existing sector brief and industry-profile policies remain unchanged; this decision covers the
industry **hunt guide**. The shared report scan gains a private latest-date map without new reads.

Every eligible group's exact catalog methods now enter technique selection, including groups outside
the display five. Multiple analyst records matched to the same ATT&CK group count once under that
catalog ID. An analyst actor without a catalog mapping remains a zero-method member of the denominator.
Repeated technique IDs within a group count once. Hidden or removed sector mappings supply nothing.

The shared technique ranker has an explicit sector-prevalence mode. It orders by visible selected-report
tags first, then the number of distinct eligible sector groups with the exact method (largest first),
starter availability, tactic spread and stable technique ID. Other guide kinds retain ADR 0063's
starter-first, inverse-catalog-frequency ordering. The sector population is fixed for one guide, so
sorting by counts is equivalent to sorting by its prevalence fraction without floating-point scores.

`techniques[].catalog_groups` and `catalog_group_total` describe that complete eligible sector population
for industry guides; their `reason` names the scope. Other guide kinds keep their previous full-catalog
scope. Every ranked known method remains in JSON. The top twelve and report-tag overflow retain their
existing display and package limits. No technique is inferred from prose, aliases, parents or software,
and no new query is created, verified or executed.

## Boundaries and consequences

Current report state, report TLP and explicit link TLP are checked before recency enters the ordering.
The 500-report scan, 100 retained-match and 20 selected-report caps remain. Group recency can use a
visible link outside the final twenty reports; technique tags come only from those selected twenty.
All contributing source, decision, report and link labels remain in the guide's aggregate label,
including excluded decisions and information used outside a printed cap. Private report titles,
bodies and mapping notes do not enter rank explanations. These reads add no audit or persistent state;
existing preview/download auditing remains attributed to its caller.

Prevalence measures catalog associations among cited sector groups. It neither proves that a method
was used against that sector nor estimates risk in the analyst's environment. Unknown recency remains
explicit. Current-access rebuilds and guide hashes naturally include the resulting evidence changes.
There is no route, migration, dependency, external request or change to rule execution.

Regressions cover source category before dates, linked recency before old report counts, stable and
invalid dates, groups beyond the first five, duplicate actor records, all-sector counts, hidden links,
superseded/future/old reports, restricted removals, middleware JSON/identity and the workspace preview.
The bundled telecommunications case includes Salt Typhoon in the top five, and finance/government
print distinct technique sets without special-casing either industry or actor.
