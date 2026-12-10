# 0069: Sector guides ordered by cited evidence

- Status: Accepted
- Date: 2026-12-09
- Scope: R11 ([#161](https://github.com/andrewjscott88/insight/issues/161))

## Context

Sector hunt guides selected five groups by linked-report count and name, then used only those groups'
direct techniques. With no saved reports, alphabetical order could hide a cited telecom group such as
Salt Typhoon. Methods from every group beyond the fifth were also absent from the ranked candidate pool.
More old links could outrank stronger target evidence or a newer explicit link.

The existing sector candidate builder already applies visible sector decisions, while the bounded
report selector separates direct sector mentions from explicit group links. These remain the evidence
boundaries. A sector choice does not create an actor assignment or establish an intrusion.

## Decision

Order groups by the strongest currently visible target claim for this exact sector: MITRE ATT&CK,
then MISP galaxy, then other saved mappings. An ATT&CK-linked actor profile alone does not turn an
analyst claim into an ATT&CK target claim. Break ties by the latest current visible report explicitly
linked to the exact group reference, then canonical catalog update date, then exact group reference.
Names and link counts are absent from the ordering key. No group name or ID receives an exception.

Record the latest linked-report timestamp during the existing 30-day, 500-report scan, before the
100-match and 20-guide-report caps. Compare ISO timestamps as exact UTC integer microseconds, treating
naive timestamps as UTC and malformed values as unknown. Catalog updates additionally require ASCII
`YYYY-MM-DD` and a valid calendar date. A record date never becomes an activity date. Ordinary focused
briefs retain their prior ordering; the shared selector still returns the original link counts.

Build the sector technique pool from direct technique IDs of all distinct mapped catalog groups in
the candidate set, including groups outside the five shown. Several saved actors linked to the same
catalog ID count once, as does each technique within that group. Unmapped actors supply no inferred
methods, and software relationships do not become direct sector-group methods.

Selected current report tags keep first priority. Next prefer methods listed for more of these sector
catalog groups, then retain the existing starter availability, global catalog frequency, tactic-spread
and exact-ID rules. The optional sector input annotates and orders existing candidates; it cannot add
an otherwise absent technique. Other guide kinds retain their order and have no sector input.

Append nullable `sector_groups` and `sector_group_total` to the technique JSON projection. For industry
guides these are exact direct membership counts and their distinct mapped-group denominator. A
report-only technique may have a count of zero. Other kinds return `null`. Keep the original global
catalog counts and append a separately worded sector basis to the reason. These counts do not estimate
incident prevalence or prove use against the sector.

## Handling and presentation

Retain all existing label contributors: visible candidates and claims, removals, relevant report/link
labels and scan-cap evidence. Deduplication and display omission must not lower TLP. A report used only
to order a group can raise the guide label even when its title and technique tags are outside the
selected twenty. Hidden reports, links, actors and decisions remain indistinguishable from missing.

Show each displayed group's rank, source priority, latest eligible linked-report date and catalog
update date. Keep source labels separate from the whole-URL reference fields. Keep the existing
five-group, twenty-report, twelve-detailed-technique and guide text caps. JSON retains the full known
ranked candidate set and report-tag overflow remains visible in the compact appendix.

The existing metadata-only regression previously expected an analyst-only actor's citation in the
five group slots. Stronger catalog claims now occupy those slots. Its group-section assertion changes
to the deliberate omission; report relevance, privacy and aggregate-TLP assertions remain, with added
coverage for omitted restricted claims and reports beyond both report caps.

## Validation and scope

Tests cover real telecom/finance/government catalogs; independent source, timestamp and ID tie rules;
alias and per-group deduplication; report-first priority; null fields outside industry; restricted
removals and omitted evidence; authenticated JSON/Markdown/PDF and the real workspace preview.
Behavioral regressions fail on the prior policy before the implementation changes.

The actual offline census and partial R03 gate remain required. The reviewed R03 baseline is unchanged.
Worked documentation rows are updated only from measured output. Printed technique references remain
distinct from playbook coverage; the sector guides add no queries and keep their partial score.

There is no migration, dependency, route, permission, source fetch, model call, query execution or new
verification tier. The ranking is a documented planning policy over saved evidence and catalog fields.
