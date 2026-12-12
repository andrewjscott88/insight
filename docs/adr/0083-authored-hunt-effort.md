# ADR 0083: Authored hunt difficulty and time estimates

Status: Accepted

## Context

RM-66 lets an analyst choose a template-backed hunt for their skills and available time. The existing
catalog contains eight authored templates, while generic guides also have query-free planning outlines.
A report's wording, size or threat label cannot establish the effort needed to investigate it. Existing
guide previews, exports and saved comparisons must continue to agree on their typed facts.

## Decision

- Require an `effort` object on each shipped template: `foundation`, `intermediate` or `advanced`, an
  inclusive minimum/maximum estimate in minutes, and useful skills and suggested roles. Minutes are
  strict integers from 5 to 480, minimum no greater than maximum. Each skill/role list has one to eight
  distinct printable labels, each at most 80 characters. Unknown fields and invalid values are refused.
- These are author estimates for one scoped review with the required logs already available. They are
  not measured durations, deadlines, query verification, local readiness scores or permission grants.
  Setup, missing logs, result volume and escalation can require more time. Role names are planning
  advice, separate from Insight sign-in roles.
- Carry the same immutable object through `HuntTemplate` into `PlannedHunt.effort`. The latter defaults
  to `None` so previous version 2 documents remain readable. Generic evidence-planning outlines remain
  explicitly **Not rated**. Do not fabricate estimates for them or fill in old documents from today's
  catalog. Newly produced unrated records consistently serialize `effort: null`.
- Version 2 cards, Markdown and PDF use the same effort text, counted within the shared narrative
  budget. The canonical guide hash and semantic saved-hunt digest include effort. An effort-only change
  invalidates a reviewed preview. Immutable old captures and the version 1 compatibility projection
  retain their original facts; no migration is needed. Absent effort adds no canonical narrative text,
  so an older guide at the exact text budget remains valid. The workspace labels it **Not rated**.
- Filter the displayed hunts by exact difficulty and by the estimate's upper time bound. Sort by
  difficulty or time, retaining guide order for ties and placing unrated outlines last. Unrated outlines
  match only unrestricted filters. These choices do not change the underlying guide, coverage, saved
  package or downloaded file; the workspace states that distinction next to the controls.
- Before each filter/sort callback, clear displayed hunt rows, recheck the session, effective sharing
  limit and public/private mode, rebuild under current access and compare the content hash and review
  deadline. A changed or inaccessible guide requires a fresh review. Rendering still applies the shared
  whole-guide bounds; filtering cannot expose content omitted by them.

## Consequences and validation

Every current template-backed hunt has authored difficulty and time metadata. Query-free outlines and
old exported documents remain honest about unknown effort. No query, inference, rule execution, remote
call, stored write, dependency, route or schema migration is added. Existing TLP and permission controls
remain in force. Query literals, template verification status and guide-quality scoring are unchanged.

Tests cover strict metadata, missing required template values, stable filters and sorting, upper-bound
time matching, unrated outlines, v2 round trips, shared display bounds and semantic identity. UI tests
exercise actual controls and stale-access rejection. The original template-prose/query hash regression
continues to compare the historical fields; new effort metadata has separate contract tests.

See the [authoring contract](../HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66) and
[guide contract](../HUNT_GUIDE_SCHEMA.md#authored-effort-and-older-documents).
