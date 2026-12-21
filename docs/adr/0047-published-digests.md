# ADR 0047: Daily and weekly public digest editions

- Status: Accepted
- Date: 2026-12-02
- Scope: An unreleased workspace enhancement; no additional TIP milestone or deployment acceptance.

## Context

The wider Intel Brief and subject-focused views help analysts explore stored evidence. The opening page
also needs a concise daily or weekly account that a reader can revisit and cite. It must describe the
broader threat landscape in the collected reports. A ransomware flag or a vulnerability score alone must
not decide the headline.

Insight already has deterministic report summaries, source handling rules, a durable job queue and opt-in
source schedules. Reuse those boundaries. Reading a page must not publish intelligence, fetch sources,
call an enrichment provider or write an audit event.

## Decision

### Select the lead from the reporting

Specific known-exploitation evidence, supported changes and recurring themes guide the lead. Supported
changes require at least two conservative origin groups; a concrete report can lead without a theme match.
The digest states its selection reason. At most three stories explain what changed, why it matters and
what to check, with at most five evidence references each. Sparse evidence produces fewer stories.
Quiet periods retain a dated continuing watch from the past seven days, clearly separated from new
reporting. Empty evidence calls for a collection review without claiming that threats are absent.

Themes use the existing reviewed words and explicit ATT&CK tags. Comparisons use up to four earlier
windows of equal duration, and consider a theme's share of reporting as well as its count. A rising count
alone cannot establish a rising theme. Sparse or partial history is disclosed; a capped collection makes
no rising or falling claim. Source identities and reprints do not establish independent corroboration.
Neither reporting volume nor a theme match measures attack frequency or the reader's exposure.

### Distinguish source roles and preserve uncertainty

New snapshots carry `evidence_policy=threat-updates-v1`. **Threat updates** adds up to three current
technical feed items not already represented by a priority or a copy of its report. Article eligibility,
separate from publisher classification, requires a recognized feed and matching official HTTPS host,
then concrete technical observation or advisory evidence in its bounded stored summary. Structured CISA
feeds retain their separate advisory path. Explicit journalism, opinion, commentary, newsletters, podcasts
and ambiguous items cannot set priorities, themes, their baselines or updates. Summary checks are deliberately
conservative and may omit useful research whose feed summary lacks detail. No update section is forced.
A quiet window can revisit eligible dated reporting from the seven-day watch without calling it new.
Earlier `source-aware-v1` snapshots retain their original **News context** with a historical notice.
Source roles describe the outlet, not an automatic credibility rating. Unknown publishers remain unclassified.
Research claims remain publisher assessments; known exploitation is explicitly tied to saved CISA KEV facts.

Origin groups conservatively combine reports from the same known publisher family, matching substantive
titles or canonical report links. CISA's advisory and KEV feeds belong to one publisher family. Shared catalog
URLs are not individual report identities. These groups limit apparent breadth; they do not count incidents
or prove that separate investigations are independent. Feed metadata does not retain full citation chains,
so the digest states that independence is unverified. No article crawling, model inference, or new outbound
request is introduced.

The visible source mix shows each publisher family's share of all current reports, including news. Priority
counts and theme shares use article-eligible reporting. Source checks disclose missing or failed collection.
Every report used for counts, source mix, updates, watch or baseline remains a snapshot contributor and therefore
participates in the existing TLP and archive visibility checks. Additive fields have defaults: older immutable
editions remain readable, with a historical notice instead of retroactively claimed source checks.

CISA KEV membership and its known ransomware-use flag describe recorded exploitation. EPSS describes a
dated probability of exploitation attempts over the next 30 days. They remain distinct context and do not
automatically become evidence for the leading theme. Missing, invalid or future scores are not zero;
scores or checks more than two days old are marked stale. A stale score never leads a story. The digest
shows score dates and source-check freshness, using only stored facts.

### Collect at explicit refresh slots and freeze the evidence window

The default daily collection slot is 00:00 UTC; the weekly edition follows Monday's collection at the
same time. Admins can choose a validated IANA time zone, a 24-hour time and a weekly day. Only source
schedules already enabled and aligned to the slot participate; enabling a digest calendar does not enable
sources. No aligned collection, or a failed required source, blocks publication.

Admins may instead choose **Every two hours (UTC)** independently for daily and weekly editions. The
additive `refresh_minutes` setting accepts `0` (the existing calendar) or `120` (even UTC hours anchored
at midnight). Settings uses UTC, 00:00 and weekday zero for this mode, with no hidden local-calendar constraint.
Both reporting cadences can refresh at every slot, including weekly editions on days other than Monday.
Source schedules remain separately enabled and aligned. Refreshing more often never shortens the daily
24-hour or weekly seven-day reporting window, and editions at the same slot share the existing batch.

The nominal slot identifies the edition. Its evidence cutoff is captured only after the required source
jobs and enabled EPSS checks finish. Its start is 24 hours before that cutoff for daily editions, or seven
days before it for weekly editions. This supersedes the initial no-overlap rule: an extra manual edition
must not shrink the next briefing or its comparison baseline. A separate count tracks newly collected
reports since the previous visible same-cadence edition. The snapshot records the nominal slot and actual
cutoff. Collection timestamps are never backdated or refreshed to fit a slot.

Bounds convert to UTC and include the start but exclude the end. Custom zones keep calendar behavior:
nominal slots follow the local clock while reporting spans remain 24 hours or seven days. A repeated local
slot uses its first occurrence; a nonexistent local time moves forward by the clock-change gap. Collection has a six-hour
deadline, keeping weekly evidence within eight days. Publication must finish before the next refresh slot;
two-hour mode therefore has an earlier deadline at the following even UTC hour.
Source schedules use fixed UTC intervals; custom digest zones require the operator to preserve alignment
across clock changes. A local-calendar choice does not silently move an existing source schedule.

Unpublished previews use a full reporting span ending at the latest completed refresh or calendar slot. Manual
publication uses that window when no scheduled run applies; it cannot bypass collection prerequisites.
Report windows prefer trustworthy stored publication dates and explicitly identified catalog dates;
unknown source dates fall back to collection time. Older known-date arrivals are identified separately.
CSAF release metadata and KEV catalog dates are available today; RSS dates are not retained by the importer.
Day precision remains explicit, with no invented publication hour. These are reporting windows, not
dates of attacks. Earlier comparison windows use the actual duration of the
selected edition. A historical preview uses currently stored revisions and caches; it does not reconstruct
replaced records. Only a saved edition preserves exactly what was issued.

### Store immutable, public editions

Migration `0034` adds `digest_editions`, `digest_schedules`, `digest_collection_batches`,
`digest_collection_sources` and `digest_runs`. An edition stores a validated, versioned digest snapshot,
UTC bounds, publication time, calendar settings and actor. `scheduled_for` records the logical slot apart
from the actual evidence cutoff. Unique cadence/slot and cadence/start/end identities make publication
idempotent: retries and repeated publication return the original snapshot.
Published content is never recomposed on read. Withdrawal changes visibility only, retains the snapshot
and records the actor and reason. The same window cannot silently replace a withdrawn edition.

Concurrent identical requests can collide with either unique index. The insert handles both constraints,
then reloads only the exact cadence/logical-slot winner and rechecks its current visibility. It never
substitutes an edition from another logical slot merely because the evidence window matches. That distinct
collision remains an integrity error. Only the inserted winner adds a publication audit; retries return
the unchanged snapshot. Insertion remains ordinary outer-transaction DML, rather than an initial SQLite
savepoint whose release could commit before its caller. A caller failure rolls back the edition and audit
together, including when publishing a daily/weekly pair.

Migration `0035` adds the optional refresh interval to saved schedules. Its default of zero preserves
existing calendars and does not enable any schedule. Refresh mode is part of the audited configuration;
changing it invalidates pending work through the existing generation token. No snapshot rewrite is needed.
Downgrading disables two-hour digest and source schedules and clears their next slot before dropping the
digest interval column. Source interval values are retained, but the disabled schedules display as off in
older code. Legacy calendars and source intervals remain unchanged; old code must not reinterpret an active
refresh schedule as a calendar or offer a source interval it cannot save.

Publication always composes from TLP:CLEAR intelligence, even for a reader with a higher clearance. The
snapshot records all contributing document IDs, including comparison baselines and counts. Each read
rechecks those reports and the current source-item revisions. A missing or newly restricted contributor,
invalid snapshot or withdrawn edition makes the edition unavailable, with the same response as a missing
edition. Reading does not persist a withdrawal or any other state.

Archives have stable edition links. The full history reads at most its requested number of candidates
plus one. The compact workspace view groups by the UTC day or Monday-start week of the logical slot,
falling back to the window end for older rows. It streams IDs and slots within the browsing bound and
checks at most ten snapshots per page. Only a visible edition can claim a period. Rejected candidates
consume the same check budget. After a match the cursor skips the rest of that period, so the previous
page is reached by keeping its original offset. **Show all updates** restores the full history.
Both views filter visibility and return a raw continuation offset. An empty page may still have older
editions. Neither the visibility rules nor the stored reporting windows change.
Pagination stops before a continuation would exceed the supported offset of 10,000; direct edition links
remain readable independently of that browsing bound.

### Reuse the queue and existing permissions

Both calendars start off and require an explicit admin choice in **Settings → Digest publication**
(`Permission.SCHEDULES`). Enabling schedules the next future slot. The runner creates a durable collection
batch for that UTC slot, shared by daily and weekly editions. Each prerequisite records the exact source
job and source-schedule revision. An older active job cannot satisfy the new slot: the batch waits for
it, then requests a fresh check. An unchanged feed counts as a successful check.

All required sources must succeed. Missing, disabled, edited or failed prerequisites block publication.
Only after source collection completes are eligible EPSS targets captured, so CVEs just collected are
included. When EPSS is enabled, those lookups must finish before publication; a cached no-score response
is a completed lookup, not a zero score. The digest independently checks dates and cutoff eligibility.

Waiting is durable state, not a failed publication attempt, and does not consume retries. A completed
batch freezes its evidence cutoff; each digest run freezes its start and any omitted-gap metadata.
Restart recovery retains those bounds and edition identity. No publication job is queued until the
prerequisites are ready. The existing source-sync lane, throttles and queue remain in use.

After downtime, only the latest eligible slot is considered, never one job per missed slot. Calendar
generation tokens invalidate pending work after a change or disable. Safe status messages in Settings
show collection progress and blocked publication without exposing connector diagnostics; detailed source
failures remain in **Recent sync activity**. A failed run keeps the previous published edition in view.

Analysts and admins may publish or withdraw through `Permission.PRODUCTS`; every change is audited with
the session actor. Viewers and public-view visitors read only. Public visitors receive CLEAR content and
gain no API access, settings control, publication action or external lookup. No new HTTP API, scheduler
service, external digest delivery or dependency is introduced.

### Keep deeper exploration and compatibility

**Daily digest** and **Weekly digest** become the opening choices. The latest view can show a clearly
marked preview of the latest completed calendar slot when no published edition is available. Opening an
unavailable archive ID reports that it is unavailable. **Explore intelligence** retains the seven- and
30-day overview, subject search and focused briefs. Existing brief,
landscape and Markdown-export API contracts keep their own periods, TLP rules and date semantics.

## Consequences

- Readers can distinguish an issued edition from a changing preview and revisit the issued content.
- A later handling restriction can make an old edition unavailable; archive stability never overrides
  current access rules.
- Scheduled publication waits for its required collection. A successful provider check does not guarantee
  new reporting or a current score date. Freshness, incomplete history and scan limits remain visible, and
  a quiet digest does not mean the environment is safe.
- Back up before the upgrade. Migration `0034` runs at start-up; both calendars remain off until enabled.
  Downgrading below it removes the edition archive, calendar settings and collection-run records.
- This decision certifies no deployment and does not close TIP 0.1.
