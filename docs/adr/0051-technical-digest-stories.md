# ADR 0051: Technical findings in digest stories

Status: Accepted

## Context

The digest checked saved feed summaries for technical evidence, but selected articles often received
generic copy. Broad theme cards could also consume reports that held more useful details. Readers had to
pass collection and publisher statistics before reaching the intelligence.

## Decision

New snapshots use `evidence_policy=technical-stories-v1` and contain up to five complete stories. Each
story can carry a short `topic` and `evidence_basis`, both defaulting to empty for older snapshots. Current
stories use distinct report evidence; the separate thin `threat_updates` and journalism `context_stories`
lists are empty under this policy. Selection may yield fewer cards when evidence is sparse.

Reviewed deterministic rules inspect bounded affirmative clauses in saved technical summaries. Matched
behaviors select original, fixed wording for the finding, general implications and conditional local
checks. A title alone, a speculative statement or a negated method cannot establish the behavior. No
runtime model, article crawler, new dependency or database change is introduced. Report text remains
untrusted; it never instructs the composer, browser or a hunting system to act.

Supported changes across multiple origin groups can still lead. Concrete report findings, including
eligible technical feed articles, compete with known-exploitation facts; a lone broad topic no longer
swallows detailed reports. Remaining choices favor distinct topics and publisher breadth without claiming
independent confirmation. Journalism, opinion, commentary, newsletters, podcasts and unsupported summaries
remain excluded from priority selection. The Record remains searchable but does not shape new stories.

The opening view presents the headline, concise scope and actionable stories before expandable source
coverage. Each card retains its dated report links, selection reason and evidence basis. Missing publisher
dates remain unknown; collection time is not represented as incident or publication time. CISA KEV facts
and EPSS forecasts remain distinct from reported behavior and local exposure.

## Compatibility and validation

Older immutable editions keep their saved content and policy. No archive is rewritten or silently
reclassified. The public reader remains read-only and applies the stricter caller and instance TLP limit
to every contributing report. Publication continues after completed collection using existing schedules.

Tests cover affirmative and negated clauses, title-only and speculative claims, source eligibility,
bounded distinct story selection, archive compatibility, UI ordering and evidence links. Public rendering
must not create audit rows or broaden access. The merged Reports workspace is described in
[ADR 0050](0050-unified-investigate-workspace.md).
