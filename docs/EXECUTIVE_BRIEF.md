# Executive brief: behavior and evidence

Insight's opening page helps readers decide what deserves attention in the intelligence already collected.
Daily and weekly digests give a concise account of the broader threat landscape. **Explore intelligence**
keeps the wider seven- and 30-day overview and subject-focused briefs.

## Daily and weekly digests

**Intel Brief** opens with **Daily digest** and **Weekly digest**. Each explains what stands out, why it
matters, what the evidence supports and what a reader could check. It shows up to five stories with report
references and conditional next steps. The weekly view places the period beside earlier reporting; sparse
evidence produces fewer stories. [ADR 0047](adr/0047-published-digests.md) records publication;
[ADR 0051](adr/0051-technical-digest-stories.md) records the current story policy.

Specific known-exploitation evidence, supported changes and recurring themes guide story selection.
A concrete report can supply a useful lead without matching a reviewed theme. Each story explains what
changed, why it matters and what to check, with dated evidence and a visible selection reason.
Quiet windows retain a clearly labeled continuing watch drawn from the past seven days. If no usable
evidence is available, the briefing describes the collection gap and a useful review step.
Topics can include phishing, data theft, supply-chain threats, service disruption and other reviewed themes;
ransomware has no fixed claim to the headline. Themes use reviewed words and explicit ATT&CK tags already
stored with the reports. A theme match does not establish attribution or a new incident.

The comparison uses up to four earlier windows of the same duration. It considers a theme's share of
priority-eligible reports as well as its count, so a larger collection alone does not establish a rising theme.
The weekly view states the previous window's count and the earlier average when history supports them.
A change story needs at least two conservative origin groups. Shared publishers, matching substantive
titles and matching report links are grouped; separate groups still do not prove independence. A reported rise describes the collection,
not measured growth in attacks. Insufficient history and bounded scans are disclosed.

Technical feed findings now sit alongside advisories in the main story list. Each card gives a short
topic, what was found, why it matters and a concrete check. The article's official link and bounded saved summary must support
concrete campaign, incident, malware or vulnerability reporting. Journalism (including The Record), opinion,
commentary, newsletters and podcasts are excluded even when a technical publisher carries them. Ambiguous
items are omitted; a sparse summary can therefore leave useful research out. There is no filler quota.
Unknown publisher dates use clearly labelled collection dates.
A quiet day can show an eligible dated continuing watch. Reports are attributed to their publishers.
A vendor or government source label does not mean every claim was
fact-checked, and actor attribution remains an assessment. CISA KEV and EPSS keep their distinct labels
for recorded exploitation and forecasts.

The source mix counts all current reports, including news, and shows each publisher family's share.
CISA's two feeds count as one publisher family. Unknown publishers remain unclassified. This makes a
busy publisher's influence visible. The saved feed metadata cannot reconstruct all citation chains, so
independence is explicitly unverified. Existing editions remain unchanged and show when they predate
these source checks. Earlier editions keep their original News context under a historical notice;
Earlier technical editions keep their separate **Threat updates** section. New editions use
`technical-stories-v1` for daily stories and `weekly-synthesis-v1` for the weekly landscape. Excluded reports remain
searchable in the collection.

Story details come from reviewed rules applied to affirmative saved-summary clauses and explicit stored
metadata. Titles alone cannot establish an attack method. Negated, proposed or uncertain methods do not
become findings. General implications are labelled as context; suggested checks are conditional on local
exposure. This is fixed wording, not model-generated prose, and it does not copy article paragraphs into
the public brief. Each card links to its saved report and explains its evidence basis. Distinct origins
and topics guide the remaining selection after the lead; a lone broad theme does not replace its report's
specific findings. Stories come before the expandable source mix, collection health and detailed limits.

### How the weekly digest differs

The daily digest asks what deserves attention in the last 24 hours. The weekly digest asks what picture
emerged across seven days. It synthesizes the full set of eligible technical reports into up to three
topics, rather than inheriting its first article's title and summary. Each topic gives its evidence breadth,
why it matters and a practical check. Full selected-report cards expand under **Selected reports in detail**.

Recurring reporting needs at least two conservatively grouped origins. A lone origin remains useful but
is labelled **Limited reporting**. Counts remove matching report copies, and each report has one main
topic in the synthesis. These counts describe collected reporting, not attacks or independent confirmation. Missing
publisher dates stay visible. Known exploitation and EPSS forecasts keep their separate meaning.

A weekly comparison needs a complete prior window and comparable publisher coverage. Partial history,
changed coverage, failed checks or weak origin breadth prevent a directional claim. The weekly digest
can therefore explain the week's themes without claiming that attacks increased or decreased. Sparse
weeks retain honest evidence limits. Old weekly editions keep their saved presentation; they do not gain
a synthesis when read. [ADR 0052](adr/0052-weekly-landscape-synthesis.md) records the rules and compatibility.

## Exploitation facts and forecasts

CISA's Known Exploited Vulnerabilities (KEV) catalogue and FIRST's Exploit Prediction Scoring System (EPSS)
stay separate from theme selection. They add context without turning every digest into a vulnerability or
ransomware bulletin. If no common theme is supported, specific known-exploitation facts may supply the lead.

| Context | Meaning and limit |
| --- | --- |
| CISA KEV | CISA records known exploitation. A listing or addition does not prove attacks happened during this digest's window. |
| Known ransomware use | CISA has recorded ransomware use of the flaw. An absent flag does not prove no ransomware use, and a flag does not establish that the reader is targeted. |
| EPSS probability | A dated estimate of exploitation attempts over the next 30 days. Its score date and stored check time are distinct from the digest window and publication time. It does not measure the reader's exposure. |
| Missing or unusable EPSS | Missing, invalid and future-dated scores are identified, never treated as a zero probability. |
| Stale EPSS | A score date or check more than two days before the cutoff is marked stale. A stale score never leads a story. |

A vulnerability is not linked to the lead theme without a matching report. Readers still need to check
their own products, versions and exposure, then read the relevant advisory. Insight has no asset or patch
inventory and does not infer an attack on the reader's systems.

## Windows, freshness and evidence

Reporting window and refresh frequency are separate. **Daily digest** always covers the past 24 hours;
**Weekly digest** always covers seven days. Admins can set **Every two hours (UTC)** for either or both
digests. Collection then starts at 00:00, 02:00 and each even UTC hour, including weekly refreshes on every
day. Publication follows the required source collection and enabled EPSS checks, rather than the clock
alone. Both digests at the same slot share one collection.

**Calendar schedule** retains the defaults of **00:00 UTC** daily and **Monday's 00:00 UTC** weekly.
Admins can change its time zone, local time and weekly day. Source schedules must match the chosen slots;
changing a digest schedule does not enable or move a source schedule.

An edition stores its actual evidence bounds in UTC, including the start and excluding the end. The end
is frozen when collection finishes. Daily editions cover the preceding 24 hours; weekly editions cover
seven days. Manual publication never shortens that view. Overlap is intentional: newly collected reports
since the previous visible edition are counted separately. Earlier comparisons use full periods too.
Custom time zones affect collection slots, including daylight-saving changes, but the reporting span
stays fixed. Source schedules use UTC; keep them aligned when a custom digest zone changes its clock.

Unpublished previews use a full reporting span ending at the latest completed refresh or calendar slot. Manual
publication uses that window when no scheduled run applies. A waiting or failed run cannot be bypassed by manual
publication. Report counts use trustworthy stored publication dates where available, or collection time
when the source date is unknown. CISA catalog addition dates are identified separately from publication
dates. Day-only dates retain their precision; they do not imply a publication hour. RSS publication dates
are not retained by the existing importer, so these reports use the clearly labeled collection fallback.
Late arrivals with older known dates are identified separately from current-period reporting.
Counts include visible current reports, omit the
synthetic demo and invalid or future dates, and describe reporting rather than unique incidents.

The composer considers at most 10,000 current reports across the edition and its earlier comparison
windows. Other bounded evidence queries and any truncation are disclosed. Partial data makes no rising
or falling claim. Stories show at most five report references. A historical preview uses currently stored
revisions and cached facts that meet the cutoff; it cannot reconstruct overwritten catalogue or cache
versions. A saved edition preserves what was actually issued.

Coverage notes describe stored source checks: the last success, a later failed check, no success within
24 hours, or no recorded success. Feeds that lack required credentials are shown as **Not configured**,
separately from failed checks. They do not reduce the success rate for configured sources. Stored check
records are retained, and coverage details omit connector errors and credentials. Reading a digest, opening an archive
or manually publishing an edition makes no source fetch or outside lookup. Scheduled editions wait for
the source jobs already enabled for their slot and the enabled EPSS checks. Source collection and
enrichment keep their own opt-in controls. A quiet digest does not establish that there were no threats
or that collection is fresh.

## Publish, archive and schedule

The landing view shows an available published edition or a clearly marked preview. A preview creates no
edition, schedule or audit event. Signed-in analysts and admins can choose **Publish latest edition** to
save an eligible completed slot. Publication always uses TLP:CLEAR sources, even when the publisher can
read more restricted intelligence. Publishing the same cadence and window returns the original edition;
later imports do not rewrite its text. The archive keeps stable edition links and shows when it was issued.

**Edition archive** shows the newest visible edition for each UTC day in Daily digest or each week
starting Monday in Weekly digest. **Latest edition** already covers the newest period. Choose **Show
all updates** to see individual refresh times. Use **Older editions** and **Newer editions** to move
between pages. Grouping does not change a digest's reporting window. A saved link still opens that
exact edition if it remains available.

All contributing report IDs are retained, including reports used only for counts and comparison history.
Every archive read checks their current visibility and that of the latest source-item revisions. If a
contributor is missing or restricted, the edition becomes unavailable, just as a missing edition would.
**Withdraw edition** lets an analyst or admin explicitly remove an edition from view with an audited
reason. Its stored snapshot remains unchanged and cannot be silently replaced under the same window.
Archive pages are bounded; **Older editions** may remain available even when a page has no visible items.

Admins configure **Settings → Digest publication**. Daily and weekly schedules both start off. Choose
**Every two hours (UTC)** or **Calendar schedule** for each digest, then turn publishing on and save.
The two-hour option fixes UTC and even-hour slots; the calendar time, zone and weekday controls are hidden.
For one edition a day and one a week, choose **Calendar schedule** for both digests. Set a time
that matches source collection and choose the weekly publication day. Sources can sync more often.
Enabling schedules the next future collection slot; it does not turn source schedules on. Set matching
source schedules in the same Settings area. Without an aligned source schedule, publication is blocked.

The existing runner records the required source jobs and waits for all to succeed. An unchanged feed is
a successful check. Once sources finish, enabled EPSS lookups process the eligible CVEs, including newly
collected ones. An explicit no-score answer satisfies the check but is still shown as missing. A failed,
disabled or changed required source blocks the edition. Settings shows the state; **Recent sync activity**
explains individual source failures. The previous published edition remains available.

Waiting does not consume publication retries. Collection has a six-hour limit, and publication must occur
before the next refresh slot. In two-hour mode, the next two-hour slot is the earlier limit. Otherwise the
edition is blocked. Restarts retain the required
jobs, frozen evidence cutoff and
edition identity. Daily and weekly editions at the same time share one collection batch. After downtime,
only the latest eligible slot is considered; missed slots do not produce a flood of editions. Changing or
disabling a calendar invalidates its pending work. Repeated publication returns the same saved edition.

Public-view visitors can read CLEAR editions, previews and available evidence. They gain no publication,
withdrawal, settings, download or API access. Public reads never write. Publishing, withdrawing and schedule
changes check the existing role permissions and record the actor in the audit trail.

Back up before upgrading. Migration `0034` adds editions, calendars and collection-run records at start-up,
with both calendars off. Downgrading below it removes saved editions, calendar settings and collection-run
records. Migration `0035` adds the optional refresh interval; existing schedules keep calendar mode until
an admin changes them. Downgrading `0035` turns off two-hour digest and source schedules and clears their
next slot, since older code cannot represent this mode. Legacy calendars and source intervals stay
unchanged. This feature adds no digest HTTP API or external email/webhook delivery.

## Explore intelligence and focus on a subject

**Explore intelligence** retains the wider overview from [ADR 0020](adr/0020-threat-landscape.md) and
[ADR 0041](adr/0041-guided-threat-hunt-workspace.md). It starts with **Last 30 days**, with **Last 7 days**
available. The executive summary, evidence-backed attention highlights, threat trends and vulnerability
details support deeper exploration under the reader's TLP limit. These are live views, separate from the
saved CLEAR digest editions. The toolbar's **Import Intel** keeps the existing import dialog.



The top search bar looks across **All focus types** by default. It shares nine choices with Threat Hunt:
**Sector / Industry**,
threat type, threat actor, software flaw (CVE), report or advisory, exploit activity, malware or tool,
indicator and campaign. Choose a type to narrow the search, or enter a sector, name, alias, identifier, report title
or source and select **Search**. Select **Choose a match**, then **Show brief**.

The focused view shows the selected subject and period, its sharing label, up to three concise takeaways,
up to two limits or context notes, and at most five supporting reports. Report buttons open the evidence
in **Investigate → Reports**. For a focused brief, the 7/30-day window uses the dates current reports were added to Insight.
Catalog information and saved background facts are identified as background, not evidence of activity
during that window. Changing the query or type clears the previous focus; **All intelligence** returns to
the general overview.

Actor briefs also show compact profile sections and catalog source links when available: who the group is,
reported targets, methods in plain English, what to watch for, tools, aliases and catalog update context.
Methods and watch guidance retain their technique references. Missing fields do not produce empty profile
headings. A separate coverage section states when no explicitly linked reports were added in the selected
period; this does not mean the actor has no known background. Industry mappings still respect analyst
additions, removals and sharing labels. Catalog update dates are not last-seen dates.

Sector briefs use the existing 15 industry categories and their source aliases. Select **Sector / Industry**
with an empty query to browse them. The brief shows cited groups known to target that sector, their documented
methods and fixed watch guidance. These are background facts, not a ranking of current attacks. Up to five
groups are shown, with recent explicitly linked reports first and names breaking ties.

Sector evidence has two separate routes: reports that mention a reviewed sector phrase, and reports explicitly
linked to a group with a visible target mapping. The report buttons state why they matched. Mentions establish
relevance only; group links do not prove that a report describes an attack on this sector. Neither route creates
new links or attribution. A report matching both appears once. At most the latest 500 visible current reports
in the period are scanned, with up to 100 matching references retained and five displayed. Scan and result caps
are disclosed. Publisher body text is inspected locally but never copied into the brief. Target additions,
removals, links and reports preserve their sharing labels. [ADR 0044](adr/0044-sector-intel-briefs.md)

Focused briefs review at most 100 matching current reports and show the latest five, with a note when the
review cap is reached. Actor, software and campaign report evidence follows explicit visible links;
a shared name, method or indicator does not establish attribution.

An empty all-types search shows a hint instead of loading every choice; sector and threat-type choices can
be browsed with no query. All-types results show at most
five matches per type; a single type shows up to 50. The interface explains these limits so the reader can
narrow the query. Choices and brief content respect the caller's and instance's sharing limits. The brief
uses saved intelligence and fixed wording; it is not an AI chat and performs no new source fetch.

The focused view is separate from the general API and briefing export. It does not replace their full
summaries or expose a general-brief download as though it described the chosen subject.

## Existing API and exploration details

Existing API responses and the downloadable Markdown briefing retain their full
summaries. The brief API also retains all five detail sections and its coverage metadata; the landscape
API retains its tactic data. The Markdown briefing still includes attacker tactics and all five detail
sections. Removing these panels does not delete reports, indicators, watch terms or other stored intelligence.

Sharing badges explain the audience, retaining the standard token: **Public · TLP:CLEAR** for public
disclosure, or a restricted audience for other levels. Copyright and source terms still apply to public
material. Restricted briefs retain their warning. This wording changes no stored label, access limit or
publisher reuse rule. Long labels wrap on phones.

Next steps depend on the reader's situation: check whether the product is used, read the relevant advisory,
then consider the applicable fix or mitigation. Insight does not know the operator's asset inventory,
exposure or patch status. A mentioned product is not automatically an affected asset, and an extracted
indicator is not automatically malicious.

## Where the words come from

The exploration brief uses fixed wording, stored reports, extracted indicators, configured watch terms and
the locally stored public CISA Known Exploited Vulnerabilities (KEV) catalogue. It does not send report text
to an AI provider, request a model completion, fetch full articles or start a source sync when rendered.
Manual and scheduled source syncs remain separate, existing operations.

"Collected reports" includes authorized reports pasted by the operator as well as reports imported by
connectors. This is a summary of evidence stored in this workspace, not a claim to cover every public feed.
Synthetic demo reports are excluded. Source counts use connector keys where present, otherwise source names
normalized for case and whitespace. Two source identities must not be assumed to be two independent
investigations.

Digest reads live in `services/digests.py`; `digest.py`, `digest_editorial.py` and `digest_facts.py` compose fixed wording and dated
context through typed `digest_types.py` snapshots. `services/digest_editions.py` owns publication and archive
visibility; `digest_calendar.py` and `services/digest_schedules.py` supply calendar bounds and queued work.

Exploration/API reads remain in `src/insight/services/brief.py`. `src/insight/brief_facts.py` applies the date and
counting rules; `src/insight/brief_highlights.py` supplies explanations and coverage notes; and
`src/insight/brief.py` composes the summary and sections, with shared response types in
`src/insight/brief_types.py`. `src/insight/brief_digest.py` creates the shorter workspace takeaways from the
already-filtered `BriefData`, using the same `_facts` date and counting rules. It selects facts for a concise
display rather than clipping the full summary's text. The API and export summary composition is unchanged.
Focused subject briefs use `services.focused_brief` and the same filtered choice service as Threat Hunt;
the interface renders the returned facts and report references without composing new claims.

The exploration highlights keep their fixed priority: known ransomware use and other exploitation, the most-mentioned
CVE (or a vendor to check when no CVE repeats), stored attack forecasts, the highest reported severity,
then watch-term relevance. No recent-receipt highlight is generated, including for an empty collection.
Each highlight has at most five evidence items.
The severity explanation translates a small set of explicitly named weaknesses into plain English; when
no precise translation applies, the supporting highlight quotes the source description or directs the
reader to the advisory. The executive summary omits untranslated quotations and sends the reader to the
source. Exact CVE identifiers and numeric severity scores remain in **Most severe**. The brief does not
infer an attack technique from a severity number, or current attacks from a historical CISA listing.

## Existing exploration and API time rules

| Value | Interpretation |
| --- | --- |
| Seven- or 30-day exploration | The workspace defaults to 30 days. Existing API callers can request 1–30 days; their default remains seven days. |
| Reference time (`as_of`) | The end of the reporting window, in UTC. It is not proof that every source was synced at that time. |
| Report count | Included current reports after visibility, date and demo filtering. It is not a count of unique incidents. |
| API receipt metadata (`recent_reports`) | Included reports received during the previous 24 hours. Retained for compatibility, not displayed as a separate card or highlight. It does not date the underlying attacks. |
| Source count | Distinct source identities among included reports, not all configured or currently healthy connectors. |

The exploration/API publication-date rules keep historical imports from appearing to be new intelligence. KEV
reports use the date CISA added the vulnerability; CISA advisories use their first release date, not a later
revision date. Where the publisher's date is unavailable, the receipt date is the fallback. A first sync of
an old advisory therefore does not make it a new advisory in the brief. Publisher dates have day-level
precision. Invalid dates and dates after the reference time are excluded rather than treated as fresh
evidence. The API's last-24-hour count is a subset of the reports included after those rules, based on their
received timestamps; an updated report's current version can count as a recent receipt.

The existing brief query considers at most 2,000 current reports received in the requested window, newest first.
Counts and themes describe this bounded selection. Coverage notes disclose when the query limit makes
counts and topic rankings partial. The detail sections show at most five items each.
Stored public KEV additions can appear even when the report count is zero; a public catalogue fact must not
inflate the count of reports or expose a report the caller cannot read.

An empty or quiet brief describes the available collection. It does not prove that no threats exist or
that a source is up to date. Coverage notes report stored source-check history: the last successful check,
a later failed check, no success within 24 hours, or no recorded success. They do not include connector
error details and do not trigger a check. Synchronization remains the way to bring in newer source material.

## Keep the signals distinct

| Signal | What it supports | What it does not establish |
| --- | --- | --- |
| Known exploitation | A vulnerability is on the stored CISA KEV list, including recent additions and older entries discussed in included reports. | Current attack frequency, a new attack wave, or compromise of the operator's systems. |
| Ransomware use | CISA's KEV entry says it knows of ransomware campaigns that use the weakness (**Used in ransomware attacks**). | That the operator is targeted, or that a campaign is active today. |
| Technical severity | A CISA advisory or NIST NVD supplies a CVSS base score of at least 9 for the **Most severe** section. | Proof that the vulnerability is being exploited or is present in the operator's environment. |
| Attack likelihood | FIRST's EPSS estimates a 10% or higher chance of exploitation attempts in the next 30 days (**Forecasts worth checking**). | That the operator uses the product, or that an attempt will reach them. |
| Repeated reporting | A vulnerability, indicator or product appears repeatedly in the selected collection. | More attacks than last week, independent corroboration, or broader prevalence outside the collection. |
| Watch-term match | A configured literal term occurs in an included report. | An asset inventory match, exposure assessment or risk score. |
| API receipt metadata | Insight received an included report in the last 24 hours; no receipt card or highlight is shown. | The event's time, a fresh vulnerability disclosure or a verified current threat. |

`GET /api/brief` has no previous-period comparison. The exploration overview (`GET /api/landscape`) compares
reporting with earlier periods. In both cases, "trending" refers to the collected reporting, not a measured
increase in attacks. Publisher deadlines for US federal
agencies, when reported, retain that scope rather than becoming a universal deadline.

## Evidence and access

Highlights carry the same `BriefItem` navigation data used by detail sections: report ID, indicator value
or search term. Readers can open the report, inspect related observations or search the collection to check
the explanation. Report-derived counts, themes and links respect the API key's TLP limit. Restricted reports
must not contribute to a limited caller's explanation, count or evidence list.

The public KEV catalogue is separate from restricted report content. When a caller cannot read a stored KEV
report, the brief may still state a public catalogue fact but must not link to that hidden report. A watch
term is a literal match; reviewing the source and deciding what to do remain operator actions.

## API compatibility and review

`GET /api/brief` retains `days`, `since`, `summary`, `sections`, `as_of`, `recent_reports`,
`report_count`, `source_count`, `highlights` and `coverage`. Existing routes and Markdown exports keep their
contracts; saved daily and weekly editions use workspace callbacks and migrations `0034` and `0035`. The
[API reference](API.md#executive-brief) defines the JSON types and item fields.

Review the behavior through the focused brief unit tests, API tests and UI/accessibility tests. The useful
checks are factual and behavioral: receipt-time boundaries, exclusion of demo/old reports, TLP visibility,
linked evidence, severity versus exploitation, and wording that does not invent exposure or attack growth.
The UI should keep both themes, larger text, phone layouts and existing evidence navigation usable.
Test results belong in the pull request's validation record; this document describes the behavior
and interpretation rather than certifying a particular deployment.
