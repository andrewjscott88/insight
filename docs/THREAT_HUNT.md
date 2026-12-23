# Build a threat hunt guide

Actor and software guides include **Catalog sources**, separate from the selected imported reports.
All 528 bundled actor citations appear with their original reference names and URLs. Publisher/date
fields say when the catalog did not supply them. Analysts can choose **Link this source** to connect an
exact reference to a current imported report, preserving notes and labels. The preview then rebuilds.
[Source workflow, permission checks and JSON fields](HUNT_GUIDE_SOURCES.md).

**Threat Hunt** turns intelligence already in Insight into a plan for your own hunting tools. Choose a
focus, review the plan, then download Markdown or PDF or save it as a draft hunt package. The builder uses
the full panel width. Insight does not search your systems, run an exploit or execute detection rules.
It does not use AI to write the guide.

## Guide coverage (R37)

Every preview also has a **Guide coverage** panel with the full technique count, exact shown-playbook
coverage and separate display/selection cap reasons. **See all techniques** opens a paged list with a
source link and reason for each method. **Runnable here: Not assessed** is intentional: printed examples
are unverified and no local log inventory has been assessed. Current access is rechecked on every list
action. [Coverage fields, API and limits](HUNT_GUIDE_COVERAGE.md).

## Precision-first indicators (R22)

**Reviewed indicators to check** uses accepted observations in current reports you may read. Accepting
a mention means it was copied correctly; it does not establish a harmful verdict. Documentation
addresses, reserved/private values and reference domains or URLs are left out. For guides, a report's
own source host and its subdomains are reference values too. This guide policy leaves the separate
blocklist's rules unchanged.

Explicit source context can also exclude a value. Lists headed **Unrelated IPs**, **Excluded IP
addresses**, or **IP addresses not associated with this campaign**, and introductions such as **The
following IP addresses are not related to this activity**, are honoured within that report. Reference
sections are treated the same way. Blank lines do not end the list; the next Markdown/colon heading or
a plain **Indicators of compromise** heading does. An inline negative clause covers its own line.
The parser recognises these patterns; it does not interpret all natural language.

A negative occurrence removes that value's contribution from the same report even if another
occurrence was accepted. The negative occurrence can itself be unreviewed or rejected: it is source
context. A separate positive report can still contribute the indicator. A hidden exclusion never
changes the visible guide. If selected source metadata or access changes while a guide is built,
the build is refused so stale source text or a lower label cannot escape the current checks.

Each printed value shows the first and last **dates its contributing reports were added**, an
**Activity window: unknown** notice, age weight, half-life, chosen source report and its age in days,
UTC evaluation date and use guidance.
Insight has not stored publisher-observed activity dates for these source reports, and does not infer
them from import time or from local telemetry. Recently adding an old report does not prove recent
activity. In the separate sweep JSON/CSV, the existing `first_seen`/`last_seen` fields retain their
report-added meaning; `observed_first_seen` and `observed_last_seen` are null.

The age factor follows [ADR 0033](adr/0033-confidence-and-source-reliability.md): a report's weight halves
every 30 days for an IP, 60 for a URL and 90 for a domain. File hashes do not decay. A source's configured
half-life overrides the default for ageing kinds. The strongest visible contribution supplies the
displayed weight and half-life; fewer age days and stable report IDs break ties. This is only an age
factor, not the full confidence score, a harmfulness score or a claim about your systems.

At one half-life or older, an otherwise eligible value says **Retro-hunt only; check past logs.** For
example, an IP report added 30 UTC dates ago has weight `0.500000`; at 60 days it has `0.250000`.
Younger values say **Review before use.** Invalid added dates get no age credit and are retro-only.
Benign and expired verdicts still remove a value; an old report does not override those decisions.

Age uses UTC calendar dates and six decimal places. It is stable within a day and participates in
content hashes and saved indicator comparisons. A new day or source half-life change can require a
new preview even without an edited report. The one-hour preview deadline still applies separately.
Unknown activity dates remain unknown at every age.

An indicator's required date/age/use guidance stays together under the guide's size limits. A value
too long to fit is replaced by **value too long for this guide; open source report**, with its report
IDs and full guidance. The [separate sweep export](THREAT_GUIDES.md#indicator-sweep-list) retains the
exact value. If a whole indicator line cannot fit the guide budget, it is omitted with the existing
size-limit notice. Static query blocks and coverage retain their existing bounds.
The 100-indicator notice describes the selection cap; guide size limits may show fewer complete rows.
[Decision and compatibility contract](adr/0084-precision-first-guide-indicators.md).

## Guide identity and checked downloads (R15)

Every guide carries a stable subject ID and a SHA-256 content hash. The hash covers the bounded plan,
its sharing label, selected evidence, catalog-source link state, schema version, build commit and
ATT&CK release. The creation time does not change that content version by itself. JSON includes the
full fields; Markdown and PDF include the identity and dates alongside the plan.

The review deadline is one hour after the guide was built. It is a prompt to review again, not a promise
that evidence stays valid until then. Each download checks current access and evidence using the current
clock. An unchanged guide keeps the preview's content and original dates. If evidence changes or the
review window ends, no file is sent: the preview refreshes and says which parts changed. Read it and
choose the download again. Removed private text is never repeated in the warning.

Changing focus while a file renders cancels delivery for the old preview. Changes to session, public
access or sharing ceilings are checked again before delivery. Public downloads still use only CLEAR
data and write no audit events. Saving a hunt package continues to create a fresh draft; it is not a
frozen guide archive.

API clients can read JSON, retain `content_hash`, then request a file with `expected_hash` to require that
same content revision. A mismatch returns `409` with the current visible hash; fetch and review JSON
again before retrying. All successful guide responses use `Cache-Control: no-store` and the dedicated
`X-Insight-Guide-Hash` header. This semantic hash is neither a download credential nor a signature.

Official wheels and images embed their build commit. Unstamped development installs say `unknown`.
Developers may run `python scripts/stamp_build.py --commit COMMIT` before packaging, using the full
lowercase source commit ID. [Design and limits](adr/0073-guide-identity-and-checked-downloads.md).

## Typed plans and JSON compatibility (R17)

Guides now use `insight-hunt-guide-2`. Each planned hunt has explicit fields for its question, required
data, example queries, supporting and null results, follow-up checks, limits and sources. Markdown and
PDF derive the playbook text from those same validated fields. Changing only a result criterion or
guardrail changes the content hash and refreshes a previously reviewed preview.

All hunts remain **unverified planning**. Example queries keep their fixed text, and required logs are
marked **not assessed**. A guide with no selected example still contains a plan; Insight does not invent
a query to fill the space. A supporting match needs review, and no matching results cannot resolve gaps
in logging or coverage. No field means that a hunt has run, passed a test or reached a silver/gold tier.

API clients receive version 2 by default. The authenticated `GET /api/hunt-guides/schema` route returns
the generated JSON Schema and performs no stored write. For one transition release, request
`?format=json&version=1` for the earlier JSON fields. That representation has its own content hash.
Use a version 2 preview hash for Markdown/PDF downloads; version 1 is JSON only. The workspace continues
to rebuild under current access before sending a file. No database migration or dependency is added.

The [typed contract](HUNT_GUIDE_SCHEMA.md) explains fields, evidence kinds, bounds and offline rendering.
The [R02 score](#guide-quality-score-r02) uses typed matches and subject evidence to assess relevance.
[R21 template tiers](HUNT_TEMPLATES.md#verification-tiers-r21) control which hunts print.

## Choose a starting point

| Start from | API `kind` | What it uses |
| --- | --- | --- |
| Sector / Industry | `industry` | Cited target mappings, documented group methods and related current reports added in the last 30 days. |
| Threat type | `theme` | Fixed threat guidance, plus reports matching the theme's words or tagged techniques. |
| Threat actor | `actor` | Catalog methods and current reports an analyst explicitly linked to the group. |
| Software flaw (CVE) | `cve` | A flaw mentioned in a current, visible report, with saved exploitation context. |
| Report or advisory | `document` | One current, visible report, its tags, flaw references and eligible indicators. |
| Exploit activity | `exploit` | A visible CVE with saved evidence of public exploit code or known exploitation. |
| Malware or tool | `software` | Catalog methods and reports explicitly linked to the selected software. |
| Indicator | `indicator` | A value with a non-rejected mention in a current, visible report. |
| Campaign | `campaign` | The campaign's explicit report and technique links. |

1. Open **Threat Hunt** and choose **Start from**.
2. Type a name, alias, ID or report in **Search this list**. Matches appear as you type. Select a match.
3. Choose **Build guide**. Read why it matters, the proposed steps, logs to gather, source links and gaps.
4. To keep the plan in Insight, choose **Save as hunt package**. It creates an editable draft with the
   selected focus, guidance and eligible facts. The draft editor opens; the button then becomes **Open
   saved package** for that built guide. Saving does not publish the package or run a hunt.
5. Choose **Download Markdown** to edit the plan outside Insight, or **Download PDF** to read and share it.
   Both buttons are available for every built guide, including TLP:CLEAR guides in the public view.
   Files download from this page without opening a new tab. Each click rechecks access and rebuilds the
   guide from the evidence visible at that time. If it changed, review the refreshed preview and click
   again. An unchanged download keeps the preview's version and dates. Sign in to save a hunt package.
6. Set the scope and dates in your hunt tool. Check that you have the right logs before running any checks.

From **Investigate → Threat groups**, open a group's guide and choose **Start a hunt**. Threat Hunt opens
with that exact group selected, ready for **Build guide**. This works for catalog groups and actors you
track. It clears the previous guide and does not build, save or run anything. **Create hunt record** in
the group guide remains the separate action for recording a hunt.

Choices are limited to 50 per kind. Search covers the full catalog before this cap; use a narrower query to
reach a choice outside the first list. Searches are at most 120 characters. Report searches use the existing title,
source and body search. An FBI bulletin, for example, must first be added as an authorized report or imported
through a configured source. This feature adds no FBI feed and does not fetch a bulletin on demand.

For an industry guide, choose **Sector / Industry** and browse the 15 categories, or search for a sector
name such as healthcare, energy or banking. Select the match and choose **Build guide**. The same guide
can be downloaded or saved as a draft package. It has no single actor assigned: choosing a sector does not
attribute its reports or indicators to a group.

The sector guide separates source-backed targeting history from recent report context. A report can match
because it mentions a reviewed sector term or because an analyst linked it to a group with a visible target
mapping. The guide states the match reason; neither route proves an attack on the sector. Only current,
visible reports added in the last 30 days are considered. This is a report window, not a claim about when
attacks happened. [Sector guide decisions](adr/0045-sector-threat-hunt-guides.md)

Sector plans scan at most 500 recent visible reports, retain up to 100 matches and use the latest 20.
They show up to five cited groups using the evidence order below. Reports may link to other groups in
the full cited sector profile. Tagged methods from included reports precede catalog methods from every
eligible group. The first twelve have detailed entries; additional report-tagged IDs stay visible in a
compact appendix. Caps and missing evidence are stated.

## Sector evidence order (R11)

Industry hunt guides place groups with an ATT&CK sector claim first, then groups with a MISP galaxy
claim, then analyst-only or other cited mappings. Each group keeps its actual source label. This is a
selection policy, not a source reliability score. Within each category, the newest explicitly linked
report in the existing visible 30-day scan comes first, then the newest catalog update, then stable group
ID. Group names and report counts do not break ties. Missing or invalid dates remain **unknown**.
The dates shown mean report ingestion and catalog editing; they are not dates of attacks on the sector.

Technique selection uses every eligible group's exact catalog mappings, including groups outside the
display five. An ATT&CK group counts once even when several analyst actor records refer to it. An actor
without catalog methods remains an explicit zero-method member of the population. Current, visible
analyst removals exclude their mapping and retain their TLP in the guide; a hidden decision has no effect
on a lower-TLP guide.

Selected report tags retain priority. The remaining industry methods are ordered by how many distinct
sector groups list them, largest first, then starter availability, tactic spread and stable technique ID.
The JSON `catalog_groups` and `catalog_group_total` fields describe that full eligible sector population;
the reason says **cited sector groups**. Other guide kinds retain their full-catalog frequency scope.
The finance and government lists therefore differ, and the bundled telecommunications display includes
Salt Typhoon without a name-based exception. These associations do not prove a method was used against
that sector. This changes neither the separate Intel Brief nor Industry threats profile ranking.
[Decision and regression contract](adr/0075-sector-evidence-and-method-prevalence.md)

## Technique ranking

All nine guide kinds use the same ranker. Exact tags on the selected current reports come first.
Industry guides then use the sector-prevalence policy above. Other kinds put methods with an existing
starter example next, then methods recorded for fewer catalog groups, then a spread across tactics.
Stable technique IDs break otherwise equal ties. Names do not affect the order. Each of the first twelve
has its rank and reason, grouped under its primary tactic.
The order within each tactic preserves rank; the rank numbers retain the overall selection order.

An included report's method remains visible even when it has no example. When more than twelve methods
have report tags, the remaining IDs print under **Additional report techniques**. That appendix and
the technique/evidence-limit sections have reserved space within the existing text budget. JSON adds
the complete ordered `techniques` list, including all known catalog candidates, their report IDs,
tactics, source URLs and ranking inputs. Draft packages still attach at most twelve techniques.

Only current, visible reports inside the existing selection cap supply tags. Actor, software and
campaign links are explicit. A theme or sector match is contextual; it does not attribute a report.
Hidden links, removed tags, superseded reports and reports outside the selected twenty do not change
the technique evidence order. Industry group recency uses visible links within the full bounded scan.
A technique ID must exist in a pinned Enterprise, Mobile or ICS catalog. Parent methods,
software relationships and report prose never create more specific technique mappings.

Starter availability means an example exists in the reviewed template set, even when that guide kind
does not print it. It does not mean that a query is verified, applicable or has run. Catalog rarity
uses exact group associations (`1 / (1 + group count)`); zero means no recorded association in that
catalog, not novelty. Neither rarity nor rank is a threat, risk or attribution score.
[Decision and test contract](adr/0063-evidence-first-guide-ranking.md)

## Sourced actor and software context

The **Why this hunt matters** section for an actor or software item now includes its catalog description.
Every context line starts with **Source id:** so the background remains attributable in the preview,
JSON, Markdown and PDF. The bundled edition shows all 178 actor descriptions and all 842 software
descriptions in full. These are the descriptions stored in that edition; some bundled source excerpts
already end with an ellipsis. Open the source record for the original text and its reuse terms.

Actor context also shows sector claims grouped by catalog source, campaigns attributed by the catalog,
known campaign dates and directly linked malware/tools. ATT&CK group, software and campaign records use
`attack:G…`, `attack:S…` and `attack:C…` source IDs. `misp-galaxy:G…` identifies the MISP Galaxy catalog
mapping attached to that ATT&CK group; it is a provenance key, not a MISP entry identifier. A direct
group/software relationship names both records when both are loaded. An absent target record is
labelled as missing rather than assigned invented metadata.

| Date or relationship | How the guide presents it |
| --- | --- |
| Attributed campaign first/last seen | Attached to that campaign and its source ID; a missing or malformed date is `unknown`. |
| Group catalog modification date | Labelled **Catalog record updated** and **record date**; never used as actor activity. |
| Direct software first/last seen | `unknown`, because the loaded software model has no activity dates. |
| Actor uses software | A direct catalog relationship; it does not give the software that actor's sectors, campaigns or dates. |

For an actor profile created in Insight, its visible description uses `actor:<id>` and stays separate
from any explicitly linked catalog group. Current, visible analyst sector additions and removals use
`industry-claim:<id>`, with their citation or report ID. A visible removal filters the structured catalog
sector list; it does not rewrite the attributed catalog description. The guide retains the effective
TLP of every contributing correction, even when its only effect is an exclusion or a size cap omits its
line. A correction above the reader's limit has no effect on that reader's output. Private reasons and
report bodies are never copied into this context.

The context has a separate limit of 80 lines and 12,000 characters, with at most 1,200 characters per
line. Descriptions come first. A longer synced description gets a visible text-shortening notice;
additional relationships get an omission notice. The full guide and saved-package limits below still
apply. Nothing is fetched while building the guide. This background supplies no additional technique
tags or query text and does not establish a recent attack or a verified hunt.
[Design and source rules](adr/0064-sourced-hunt-guide-context.md).

## Empty actor catalogs and software-derived planning (R13)

When a selected catalog group has no direct technique mappings, the guide's summary says so first.
It then uses exact known techniques from software that the catalog directly links to that group as
**software-derived planning**. Each method retains its supporting software IDs in JSON and its ranking
reason labels the source. The separate planning section names the software and links its ATT&CK record.
Descriptions, names, indirect relationships and missing software records never supply extra methods.

The bundled ATT&CK 20.1 catalog has four such groups:

| Group | Directly linked software in this catalog | Distinct software-derived planning techniques |
| --- | --- | --- |
| DragonOK (`G0017`) | PoisonIvy (`S0012`), PlugX (`S0013`) | 54 |
| NEODYMIUM (`G0055`) | Wingbird (`S0176`) | 9 |
| TEMP.Veles (`G0088`) | Mimikatz (`S0002`), PsExec (`S0029`) | 22 |
| APT-C-23 (`G1028`) | Micropsia (`S0339`) | 16 |

These are planning possibilities from the loaded catalog, not new claims that a group used each
software method. The shared pipeline supplies mapped behavior checks, logs and technique sources.
The detailed list still shows the first twelve ranked methods, while JSON retains the full list.
An actor with direct catalog mappings keeps its existing candidate set. A custom actor without an
explicit catalog link receives no software fallback. Missing or empty linked software leaves an honest
gap, with no invented methods. A later full catalog sync may change the available records and counts.

Software-derived methods do **not** select actor query examples. Existing query selection uses only
direct group mappings and tags on current, visible reports explicitly linked to the actor. Those report
tags keep their ranking priority, source IDs and sharing labels; reports linked only to the software
do not become actor evidence. If a method has both report and software support, JSON preserves each
basis separately. Saving a draft starts its guidance with the gap and software-derived nature of the
plan. Detailed source lines remain subject to the existing 10,000-character hypothesis limit and its
shortening notice. The technique-item cap stays in place; saving creates no actor-technique relationship.

The current TEMP.Veles fallback does not supply a TRITON or industrial-control hunt. That content and
its verification remain part of [R25](https://github.com/andrewjscott88/insight/issues/168). No query has
gained a verification tier from this fallback. [Design decision](adr/0071-software-derived-actor-planning.md).

## Actor playbooks

Actor guides choose up to six playbooks from distinct telemetry families. Each has a hypothesis, its evidence basis,
required logs, numbered steps, likely benign matches and follow-up checks. The initial catalog covers
encoded PowerShell, possible LSASS dump commands, password-filter registry changes, scheduled tasks,
Run/RunOnce keys, WMI child processes, DLL loads from user/data folders and archive tools. It is a reviewed
starter set, not complete technique coverage.

The eight starters and all 32 backend examples live in the [packaged template catalog](HUNT_TEMPLATES.md).
Each data record names its stable ID, pinned ATT&CK components, telemetry family and Windows platform.
The build converts authored Sigma drafts. A separate emulator checks the drafts against synthetic fixtures.
All eight templates are [silver](HUNT_TEMPLATES.md#verification-tiers-r21). Gold requires a named
reviewer. The examples in guide exports keep their `unverified` label. Editing the catalog requires
the documented schema, source-hash and relationship checks.

Selection considers the actor's whole direct technique list, plus exact tags on current, visible reports
explicitly linked to the actor. A template needs an exact or immediate parent/sub-technique match and
pinned ATT&CK detection witnesses for every required data component and platform. Siblings never match.
Missing detection metadata leaves a gap. The shipped snapshot supplies these witnesses even after an
operator syncs a fuller library; report prose cannot supply a technique or change a query.

Linked-report matches come first, then exact matches, fixed priority and stable template ID. At most one
playbook per telemetry family is selected, up to six. The current eight Windows templates use only process,
registry and module-load telemetry, so a guide can show fewer examples than the earlier four-behavior-family
policy. The full coverage list explains these omissions. R23–R29 remain responsible for broader families.

A **Parent match** or **Sub-technique match** is an explicit planning inference. For example, a source's
T1059 may support consideration of the T1059.001 template when the component/platform evidence agrees;
it does not add T1059.001 to that source's reported actor methods. JSON keeps the source method, template
method, relation, components, detection-strategy IDs and pinned source digest separately. Coverage also
separates methods with shown exact examples from methods supported only by shown inferred examples.
Software or campaign methods and reports that merely name an actor do not select actor examples.
Catalog history does not mean recent actor activity; a current report is its current revision, not proof
of a recent attack. [ADR 0082](adr/0082-component-and-telemetry-selection.md).

Open the platform panel for the tool you use, then choose **Copy query**. Copy rechecks current access and
requires the example to remain in the rebuilt guide. Both downloads include all supported formats:

| Example | Where to use it and what it needs |
| --- | --- |
| Microsoft Defender KQL | Defender XDR advanced hunting; the named process, registry or image-load table and fields. This is Kusto, not Kibana KQL. |
| Splunk SPL | Mapped CIM Endpoint process/registry data. The DLL example instead needs raw Sysmon event 7, its named fields and the index/source adapted to your deployment. |
| Elastic EQL | An EQL-capable Elastic search surface with ECS endpoint events and the named process, registry or library fields. Set its index, dates and result limit. |
| Security Onion Hunt | The 2.4 SOC Hunt search box using OQL's Lucene base syntax. It needs the matching ECS endpoint logs, correct time range and result controls. A network-only sensor cannot answer these host checks. |

Defender and Splunk examples include a seven-day window and show up to 200 rows or grouped results. Narrow
dates and systems or adapt the caps for a full review. Elastic and Security Onion use their own time/result
controls. Check field mappings and that expected benign events appear before interpreting an empty result.
Examples were checked against official documentation and offline fixtures; they have not run against your
telemetry. They are leads, not attribution or proof that a technique succeeded.

The Security Onion workflow also explains conditional pivots from Alerts/Hunt to Zeek or Suricata network
logs, packet capture, CyberChef, Cases and host checks with Elastic Agent/osquery. Use the candidate's host,
address, process and time to scope follow-ups. Packet capture depends on sensor visibility and retention;
encrypted traffic may hide content. Live host state does not reconstruct past activity. These are steps
for the analyst's own tools, not connections or jobs that Insight runs.

Code is kept separate from report text. There are at most twenty-four examples, four per playbook, each up to
2,500 characters, 40 lines and 100 columns. Unsupported/oversized code is omitted whole with a notice,
never shortened into a different query. Markdown fences and PDF monospaced blocks preserve the syntax.
In a new draft, open **Original hunt plan** and expand a hunt to see its hypotheses, data needs and
exact example queries. Planning-only hunts have no example queries. A saved example describes what the
guide showed when saved. Check your current logs, permissions and field names before using it.

Primary schema and workflow references: [Defender tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables),
[Splunk CIM Endpoint](https://help.splunk.com/en/splunk-cloud-platform/common-information-model/6.3/data-models/endpoint),
[Elastic ECS](https://www.elastic.co/docs/reference/ecs),
[Security Onion Hunt](https://docs.securityonion.net/en/2.4/hunt.html) and
[Security Onion analyst workflow](https://docs.securityonion.net/en/2.4/introduction.html).
Each playbook also links its technique and product sources. [Design decision](adr/0049-actionable-actor-hunts.md).

## Read the plan as a starting point

Every guide places one **Gaps and limits** block after **Why this hunt matters**. Its four lines explain
what the intelligence supports, what it does not prove, what has not run and the sharing/source terms.
Lines wrap to fit the screen or page. Guides with examples state that those queries have not been
verified against your systems. Guides with no supported query blocks omit query-language setup and the
PDF query-syntax note. The Security Onion follow-up workflow appears only with a supported example for
that tool.

**Evidence selection** keeps the separate report windows, caps, source dates and indicator exclusions.
Each playbook retains its own technical **Limits**, benign causes and safe handling steps; the shared
block does not replace them. These notes do not establish a verification tier or earn verification
credit. [Design decision](adr/0062-conditional-guide-overview-and-evidence-limits.md).

The guide is deterministic: fixed advice, the pinned ATT&CK library and saved evidence produce its sections.
It uses up to 20 matching current reports, 100 eligible reviewed indicators and 12 techniques. It explains
when a list is cut short. Campaign plans inspect up to 200 visible explicit links; indicator and software
links are noted for review on the campaign page, rather than silently added to the report-based indicator
list. A report-based plan considers up to 12 CVE references for saved flaw context.

Technique guidance names its source. When a sub-technique has no check but its parent does, the guide says
it uses the parent as a starting point. Missing log guidance stays missing; Insight does not invent a query.
A shared method, name, report or indicator does not establish actor attribution or link two events to a
campaign. Theme matches describe report context, not proof of an attack.

The indicator list requires accepted review and excludes known-safe, warning-listed and expired-verdict
values. These current plans apply the verdict's explicit expiry or, if none is set, the default lifetime:
30 days for IP addresses and 90 days for domains and URLs. File hashes have no default expiry. The older
actor threat-guide sweep remains a retrospective view with its existing explicit-expiry-only policy.
An accepted mention can still have an unknown verdict. Choosing an indicator as the starting point
does not make it accepted or malicious. A match in your logs is a lead to review, and no match does not prove
that your systems are safe. Record the actual work and findings in your hunt or case tool; send sightings
or requests for information back to Insight when needed.

Guide text is bounded: up to 24 source sections, 150 lines per section, 1,200 characters per line and 40,000
characters of section text. A size-limit note is added if text is shortened. The title and summary are also
capped. PDF uses the built-in fonts; a visible note explains any characters rendered as `?`, while Markdown
keeps the text. Network indicators are defanged in downloads to prevent accidental opening.

### Copyable references and fields (R14)

Markdown and PDF keep the exact official reference URLs marked by the guide builder. Markdown renders
these as links, so copying an ATT&CK technique URL gives its original address. Fixed field and table
names, such as `process.command_line` and `Endpoint.Processes`, appear as Markdown code and retain their
dots and underscores. Static query blocks keep their original syntax too.

This exception requires both an explicit reference annotation and an exact HTTPS host from this list:
`attack.mitre.org`, `cisa.gov`, `www.cisa.gov`, `learn.microsoft.com`, `www.microsoft.com`,
`cloud.google.com`, `unit42.paloaltonetworks.com`, `blog.talosintelligence.com`, `help.splunk.com`,
`docs.splunk.com`, `www.elastic.co` or `docs.securityonion.net`. Credentials, explicit ports, host lookalikes and markup
characters are refused. The exception identifies a public reference; it is not a safety verdict about
all content on that host. Unknown hosts and unmarked references remain defanged.

Report titles, indicator evidence and other untrusted prose keep the existing defanging rules, even
when they mention one of these hosts. A field name inside an untrusted URL is not treated as a schema
identifier. User text cannot add HTML or Markdown sections. The same text caps apply, and omitted tokens
lose their annotations. No source is opened, imported or executed by rendering a guide.
[Design and bounds](adr/0072-copyable-guide-references.md).

Saving rebuilds the guide with the evidence visible at that moment. A changed hash requires a fresh review.
The original plan and guide hash stay together as read-only [guide items](GUIDE_CHANGES.md). Edit the
separate **Hypothesis** field before publishing to describe what to look for in the shared package.
The title is capped at 200 characters. Up to 12 techniques, 20 current reports and 100 eligible reviewed
indicators become structured package items. Only an actor-based guide sets the package's group reference.
Each new save operation creates a draft; **Open saved package** reopens the draft already saved from the
current built guide.

## Sharing and source rights

Every guide uses the stricter of the reader's limit and the instance limit. Hidden choices are absent from
lists; a hidden or missing subject produces the same `404`. The guide retains the strictest label of its
subject, evidence and metadata used to describe limits. Cutting a list short does not lower that label.
The PDF repeats the TLP label on each page; Markdown and JSON retain it too.

Guides share metadata, attributed catalog descriptions and fixed guidance, not report bodies, publisher
summaries or private analyst notes.
Report titles, source names, dates, identifiers and references let the reader open the original context in
Insight. **Public · TLP:CLEAR** means the sharing label allows public disclosure; copyright and source terms
still apply. A restricted label remains restricted. No stored report is relabelled by this workflow.

For signed-in readers, building a preview or requesting a download records `hunt.guide`, with the caller,
subject, output format and sharing label. Public previews and file downloads are read-only and create no
audit event. They use only current TLP:CLEAR evidence and never grant API access. Files are sent directly to
the current browser, without a server file or reusable download link. These actions create no saved package.
**Save as hunt package** is a separate, explicit write: it creates an audited draft using the focus and eligible
evidence, within the caller's and instance's sharing limits. Existing package creation/item audit entries
record the write; `hunt_package.from_guide` records the starting kind and reference. The draft retains its
handling label. Review and edit it before using the existing **Publish** action. Neither building nor saving
makes an outbound request, executes a rule or records hunt findings.

## Where the other workflows went

- **Intel Brief** is the opening section, with a 7/30-day overview. It has no separate last-24-hour receipt
  card or attention highlight. The existing receipt count remains API metadata for compatibility.
- **Threat Hunt → Saved hunt packages** holds drafts and published packages. Save a built guide to start
  with its content, or choose **Start a blank package** for manual authoring. Publishing remains a separate
  action that makes the package available to external tools over TAXII.
- **Threat Hunt → Advanced: intelligence reports** holds the separate written products: assessments,
  alerts, profiles and summaries, with evidence, judgements and immutable published versions. Their
  case/product APIs remain. Saving a hunt guide creates a hunt-package draft, not one of these reports.
- **Settings → Intelligence questions (advanced)** holds requirements and requests for information.
  Existing report links still open the matching question there.
- **Share** retains IOC exports, TAXII connection details, API access and MISP sharing.

See the [API reference](API.md#hunt-guide-previews-and-downloads), [curl examples](API_GUIDE.md#hunt-guide-previews-and-downloads),
[actor threat guides](THREAT_GUIDES.md) and [ADR 0041](adr/0041-guided-threat-hunt-workspace.md).

## Guide Quality Score (R02)

The offline [guide census](TESTING.md#hunt-guide-census-r01) scores every built guide under policy
**`guide-quality-evidence-2`**: six fixed weights that total 100, each a formula over the guide JSON and
structured evidence. The score measures documentation and recorded evidence. It is not a probability of
success, a risk score, a result of running any query, or a claim that a guide suits a particular
environment. It adds no score badge. The [R03 gate](TESTING.md#guide-quality-gate-r03) fails CI when a
kind's exact mean drops by more than 0.5 against the reviewed baseline.
[ADR 0088](adr/0088-evidence-guide-quality-score.md) records this policy and
[ADR 0059](adr/0059-partial-guide-quality-score.md) the earlier documentation-only one.

| Component | Weight | Formula | Unit and evidence |
| --- | --- | --- | --- |
| Actionability | 30 | `30 × H / (5 × N)` | Unchanged from version 1: filled hypothesis, step, other cause, match review and limits slots in `N` distinct printed query sections. |
| Verification | 20 | `20 × V / (2 × T)` | `T` distinct printed template hunts. Gold earns 2 units, silver 1, everything else 0. See below. |
| Relevance | 15 | `15 × R / (2 × T)` | Exact match with direct subject evidence earns 2 units, one inference step 1, otherwise 0. |
| Context | 15 | `15 × (B + S + L) / 3` | Unchanged: rationale, a labelled source URL, and limits text. |
| Telemetry | 10 | `10 × D / N` | Unchanged: query sections with a filled `Requires:` line. |
| Freshness | 10 | `10 × F / (275 × T)` | Age of each verified hunt's verification date; see the formula below. |

Every component records its weight, integer `numerator` and `denominator`, exact score, displayed score,
status, evidence `basis` and sorted missing-credit `reasons`. The three evidence components also list
per-hunt `details`. A zero denominator scores zero with status `no_examples`. Unavailable points are never
moved to another component.

### Evidence units and duplicate resistance

`T` counts distinct `template_id` values among the guide's typed hunts that print query examples. A
template repeated in several hunts counts once, using its weakest copy: all its printed queries must be
covered and linked, and only matches present in every copy count. So repeated hunts, repeated examples and
extra languages cannot raise the score. An extra language that the evidence does not cover removes
verification credit for that hunt. Planning hunts with no template print no query and are not in `T`.
Actionability, context and telemetry keep their version 1 units, including the rule that several
languages in one section form one unit.

### Verification

Verification uses R21's [append-only event log](HUNT_TEMPLATES.md#verification-tiers-r21) replayed **as of
the measurement date**. Events recorded after that date are ignored and counted in `future_events`. For each
template, the latest event on or before that date counts only if all of these hold:

1. its tier is silver or gold;
2. its evidence SHA-256 equals the template's current evidence (otherwise `stale_evidence`);
3. current evidence still supports that tier (otherwise `evidence_no_longer_supports_tier`);
4. **every printed query** in the hunt has a `(language, SHA-256 of the exact text)` pair that appears in
   that evidence with no checker problems (otherwise `printed_query_not_covered_by_evidence`).

Credit per hunt: **gold 1 (2 units), silver ½ (1 unit)**. Silver means automated static checks: closed-subset
syntax and schema-profile fields. Gold adds behavioural fixture emulation and a named human reviewer's
event, so it earns twice silver's credit. Bronze, no event (`bronze`), only future events
(`verification_after_measurement_date`) and the failures above earn 0. Being eligible for gold is not gold:
without a reviewer's gold event the hunt is silver.

### Relevance

Relevance uses only typed data: the hunt's `template_matches` and its own typed `evidence`. For each match,
the subject-side technique gets an evidence strength:

- **direct (2)**: a `catalog_mapping` whose `subject_ref` is the guide's subject, a `report_tag` from a report
  the guide may show for this subject at the caller's TLP, or a `software_relationship` whose software is the
  guide's subject;
- **indirect (1)**: a catalog mapping or software relationship for a *different* subject;
- **none (0)**.

A `parent` or `subtechnique` match subtracts one, because the template detects a related method rather than
the documented one. Units = `max(strength − step, 0)`. The hunt takes the best credit whose supporting
evidence every printed query cites, so an exact match with direct evidence earns 2 (`direct_exact`), one
inference step earns 1 (`inferred_one_step`), and two steps earn 0. A query that cites only a weaker
match's evidence limits the hunt to that weaker credit; one that cites no support makes the hunt earn 0
(`printed_query_not_linked_to_relevance_evidence`). Titles, actor names, technique IDs or keywords in prose
or query text are never read.

### Freshness

Only hunts that earn verification credit can earn freshness. With `a` = whole days from the verifying
event's recorded date to the measurement date:

```text
F(a) = 275            if 0 ≤ a ≤ 90      (full credit)
     = 365 − a        if 90 < a < 365    (linear decay; reason aging_verification)
     = 0              if a ≥ 365         (stale_verification)
     = 0              if a < 0           (future_dated_verification)
     = 0              if no date         (missing_verification_date)
```

The date is the event that established the counted tier: a promotion, or a later re-verification. Guide
creation, report ingestion and catalog dates are never used. Examples: 1 day old earns `10 × 275/275 = 10`;
200 days earns `10 × 165/275 = 6`; 201 days earns `10 × 164/275 = 328/55 ≈ 5.9636`.

### The census clock

Census format 4 measured at the fixed time `2026-12-04T12:00:00+00:00`. Every R21 event is dated
`2026-12-21`, so at that time no verification existed and this policy would award 0 verification and
freshness (a test keeps that visible: FIN7 scores 70 there). Format 5 measures at
**`2026-12-22T12:00:00+00:00`**. Every other census measurement is byte-identical at both times; only the
recorded time and the evidence that exists change. No event or evidence was rewritten. `--now` still
accepts any explicit time.

### Exact arithmetic and aggregation

Unchanged from version 1. `score_exact` keeps exact fractions; 10,000 integer units per point; each
component is floored to a unit and the units are summed for the displayed total. `quality_summary` keeps
empty and synthetic seeded data separate, averages built guides with equal weight per kind and per
archetype (the exact mean, and the reported mean floored once), keeps missing subjects out of every mean,
and never mixes policies. A synthetic guide with complete documentation, a gold hunt, direct exact
evidence and a recent verification scores **100/100** in the tests; real guides earn only what their
evidence supports.

### Worked census examples

`guide-census-fixture-1`, the bundled ATT&CK 20.1 catalog, the event log of 21 December 2026, and the
census time `2026-12-22T12:00:00+00:00`. Tests assert these six rows.

| Dataset | Guide | Hunts `T` | Actionability | Verification | Relevance | Context | Telemetry | Freshness | **Score** | Version 1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Empty | Salt Typhoon (`G1045`) | 1 | 5/5 → 30 | 1/2 → 10 | 1/2 → 7.5 | 3/3 → 15 | 1/1 → 10 | 275/275 → 10 | **82.5** | 55 |
| Empty | FIN7 (`G0046`) | 2 | 10/10 → 30 | 2/4 → 10 | 4/4 → 15 | 3/3 → 15 | 2/2 → 10 | 550/550 → 10 | **90** | 55 |
| Empty | Telecommunications | 0 | 0/0 → 0 | 0/0 → 0 | 0/0 → 0 | 3/3 → 15 | 0/0 → 0 | 0/0 → 0 | **15** | 15 |
| Synthetic seeded | Salt Typhoon (`G1045`) | 2 | 10/10 → 30 | 2/4 → 10 | 4/4 → 15 | 3/3 → 15 | 2/2 → 10 | 550/550 → 10 | **90** | 55 |
| Synthetic seeded | FIN7 (`G0046`) | 2 | 10/10 → 30 | 2/4 → 10 | 4/4 → 15 | 3/3 → 15 | 2/2 → 10 | 550/550 → 10 | **90** | 55 |
| Synthetic seeded | Telecommunications | 0 | 0/0 → 0 | 0/0 → 0 | 0/0 → 0 | 3/3 → 15 | 0/0 → 0 | 0/0 → 0 | **15** | 15 |

- **Salt Typhoon, empty.** Its one hunt, `password-filter`, matches the subject's T1556 to the template's
  T1556.002 (`parent`). The catalog mapping for G1045 is direct, so relevance is `2 − 1 = 1` of 2:
  `15 × 1/2 = 7.5`. The template is silver: `20 × 1/2 = 10`. Verified on 21 December, 1 day before the census:
  `10 × 275/275 = 10`. Total `30 + 10 + 7.5 + 15 + 10 + 10 = 82.5` (exact 165/2).
- **FIN7, empty.** `encoded-powershell` (exact T1059.001, with a parent T1059 match) and `run-key` (exact
  T1547.001) both have direct G0046 catalog mappings cited by every printed query: relevance `15 × 4/4 = 15`.
  Both are silver: `20 × 2/4 = 10`. Both are 1 day fresh: `10 × 550/550 = 10`. Total **90**. The missing 10
  points are gold credit, which needs a reviewer's event.
- **Salt Typhoon, seeded.** The synthetic report's tags give exact, direct `report_tag` evidence for
  T1059.001 and T1547.001, so the guide selects those two templates and scores like FIN7: **90**.
- **Telecommunications, both.** It prints no query sections and no template hunts. Every evidence and slot
  component has a zero denominator and scores 0 (`no_printed_template_hunts`); only its 15 context points
  count. Nothing is redistributed.

Keep the full-catalog R01 measurements beside the score: a 90 for FIN7 does not mean its two playbooks
cover its 67 available methods.

| Dataset | Guide | Playbook-covered / available techniques | Shown / available logs | Shown / available references | Complete source description shown |
| --- | --- | --- | --- | --- | --- |
| Empty | Salt Typhoon | 1 / 58 | 30 / 115 | 31 / 123 | Yes |
| Empty | FIN7 | 3 / 67 | 30 / 114 | 31 / 141 | Yes |
| Empty | Telecommunications | 0 / 319 | 30 / 239 | 30 / 750 | Yes |
| Synthetic seeded | Salt Typhoon | 2 / 74 | 30 / 126 | 32 / 156 | Yes |
| Synthetic seeded | FIN7 | 3 / 80 | 30 / 122 | 32 / 168 | Yes |
| Synthetic seeded | Telecommunications | 0 / 325 | 30 / 239 | 31 / 763 | Yes |

### Averages by guide kind and archetype

Mean score per built guide (reported mean, version 1 in brackets). Saved-subject kinds do not exist in the
empty database.

| Kind | Empty | Synthetic seeded |
| --- | --- | --- |
| Actor (178) | **69.1221** (43.9887); min 15, max 90 | **90** (55) |
| Software (842), theme (13), industry (15) | **15** (15) each | **15** (15) each |
| Document, CVE, exploit, indicator, campaign (1 each) | not built | **15** (15) each |

| Archetype (empty database) | Actors | Mean | Version 1 |
| --- | --- | --- | --- |
| edge-network | 7 | 88.9285 | 55 |
| ransomware | 18 | 81.6666 | 50.5555 |
| endpoint-apt | 66 | 79.6590 | 49.5454 |
| ecrime | 49 | 68.4183 | 43.5714 |
| endpoint-intrusion | 51 | 61.7647 | 40.0980 |
| ics | 2 | 52.5 | 35 |
| mobile | 4 | 51.5625 | 35 |
| identity-cloud | 10 | 45 | 31 |
| hacktivist | 1 | 15 | 15 |

On the synthetic seeded database every archetype averages 90, because the fixture links one report with
tags for four template techniques to every actor. That exercises code paths; it is not attribution.
Archetype buckets overlap, so their totals are not additive. Today no guide can exceed 90: all eight
templates are silver, and gold needs a reviewer.

## Starter techniques for the six sparse threat themes (R12)

The fixed MITRE ATT&CK methods below give the analyst a **starting list to inspect**,
not a claim that a matching report, actor or industry used them. The guide shows an ATT&CK
source URL for each method, and does not generate or execute a query from those names.
These broad starter mappings are **not used to select reports by theme**: existing reviewed
theme keywords and the original narrow technique tags still determine which reports match.
Read the sources, confirm the technique applies to the environment and review each lead.

| Theme | Starter techniques and why they matter |
| --- | --- |
| Zero-day | [T1190](https://attack.mitre.org/techniques/T1190/) public application exploitation; [T1203](https://attack.mitre.org/techniques/T1203/) client execution; [T1210](https://attack.mitre.org/techniques/T1210/) remote-service exploitation; [T1068](https://attack.mitre.org/techniques/T1068/) privilege escalation through a flaw; [T1189](https://attack.mitre.org/techniques/T1189/) drive-by compromise. None proves the flaw was unknown or unpatched. |
| Espionage | [T1078](https://attack.mitre.org/techniques/T1078/) valid accounts; [T1005](https://attack.mitre.org/techniques/T1005/) local data collection; [T1114](https://attack.mitre.org/techniques/T1114/) mail collection; [T1041](https://attack.mitre.org/techniques/T1041/) exfiltration through command-and-control; [T1021](https://attack.mitre.org/techniques/T1021/) remote movement. These actions alone do not establish state backing. |
| Botnets | [T1583.005](https://attack.mitre.org/techniques/T1583/005/) acquiring botnet capacity; [T1584.005](https://attack.mitre.org/techniques/T1584/005/) compromising botnet capacity; [T1071](https://attack.mitre.org/techniques/T1071/) application-layer command traffic; [T1105](https://attack.mitre.org/techniques/T1105/) moving tools into a system; [T1498](https://attack.mitre.org/techniques/T1498/) network denial of service. |
| Hacktivism | [T1498](https://attack.mitre.org/techniques/T1498/) network disruption; [T1499](https://attack.mitre.org/techniques/T1499/) endpoint disruption; [T1485](https://attack.mitre.org/techniques/T1485/) data destruction; [T1190](https://attack.mitre.org/techniques/T1190/) public application exploitation; [T1071](https://attack.mitre.org/techniques/T1071/) application-layer communication. Behaviour never proves the actor’s motive. |
| Cryptomining | [T1496](https://attack.mitre.org/techniques/T1496/) compute-resource hijacking; [T1078](https://attack.mitre.org/techniques/T1078/) account abuse; [T1059](https://attack.mitre.org/techniques/T1059/) script execution; [T1053](https://attack.mitre.org/techniques/T1053/) scheduled execution; [T1105](https://attack.mitre.org/techniques/T1105/) tool transfer. Only T1496 directly describes the mining objective. |
| Insider threats | [T1078](https://attack.mitre.org/techniques/T1078/) valid accounts; [T1005](https://attack.mitre.org/techniques/T1005/) local data access; [T1114](https://attack.mitre.org/techniques/T1114/) mail collection; [T1048](https://attack.mitre.org/techniques/T1048/) data transfer by another protocol; [T1537](https://attack.mitre.org/techniques/T1537/) transfer to a cloud account. These may be legitimate actions and cannot alone establish insider intent. |

All references are public MITRE ATT&CK Enterprise technique pages (bundled release 20.1).
The five selected methods per theme are broad, human-reviewed planning examples. Themes may still have
**zero runnable queries** until matching template families exist and pass R21 checks.
R01 census denominators now include these starter
methods, without changing the existing report-selection semantics.

## Choose a hunt for your time and skills (RM-66)

Template-backed hunt cards show a level, an estimated time range, useful skills and suggested roles.
Choose a level or the time available to narrow the displayed hunts, then sort by level or time if useful.
A time filter uses the top of the estimated range. Ties keep the guide order. **Not rated** identifies a
generic planning outline or an older document whose effort is unknown; restricted filters omit it.

These are authored estimates for a scoped review when the logs are already ready. Log setup, extra
results and escalation can take longer. A level or time badge does not certify a query or grant access.
Filters leave the full guide used for downloads and package creation unchanged. Each filter or sort
checks current access, content and the review deadline; changed guides require another review.
[Template data and bounds](HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66).
