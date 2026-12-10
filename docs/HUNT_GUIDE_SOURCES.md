# Catalog sources in a hunt guide

Actor and software guides show **Catalog sources** directly after **Reports used**. Reports used lists
current, reader-visible reports selected for the guide. Catalog sources lists the public catalog profile
and its citations, whether or not your team has imported or linked them. A catalog citation supplies
background; it is not evidence that your systems are affected or that an analyst has reviewed a report.

## Read a source entry

Each entry shows a local source ID, display title, publisher, publication date, link state and original
URL. Actor citations retain their catalog names as display titles; these names are not reconstructed
article titles. The primary ATT&CK profile names MITRE ATT&CK as its publisher.

The bundled actor catalog contains **528 citation associations across 178 actors**, representing 508
distinct URLs. Every association is shown by the empty and synthetic seeded guide census. The primary
actor profiles are additional sources and are excluded from the 528 count. Software guides show their
ATT&CK profile; this catalog has no separate software citation list.

The bundled citations supply names and URLs but no structured publisher or publication date. Those fields
show **Not supplied by catalog**. Insight does not guess from a hostname, citation name, campaign date or
catalog modification timestamp. A full catalog may supply an explicit `publisher` string and an ISO
`published_at` date (`YYYY-MM-DD`) on a reference. Invalid publication metadata rejects that full edition
through the existing fallback to the bundled library. Reference names and URLs retain their existing
schema; old editions remain readable.

Source IDs are local provenance keys:

| Example | Meaning |
| --- | --- |
| `attack:G0016` | The ATT&CK actor profile |
| `attack:G0016:reference:1` | The first citation in that actor's current catalog reference list |
| `attack:S0154` | The ATT&CK software profile |

The `reference:N` suffix is an Insight catalog index, not an official ATT&CK object ID. After a catalog
reload, the link action rechecks both that ID and its URL. A changed or removed reference requires a
fresh guide. Catalog URLs are plain text in the preview. Approved reference URLs remain intact in
exports under the policy below; other URLs remain defanged. Rendering makes no network request and
does not verify that a publisher still serves the URL.

## Copyable references

Markdown shows approved generated source URLs as inline code; copying them retains their original
characters. PDF keeps the same reference text. The exception applies to the source URL field, not the
source title, description or an indicator that happens to use the same host. Ordinary code spans still
defang indicators. Field names from exact authored technical instructions retain their dots and
underscores; arbitrary catalog/report prose cannot declare itself technical guidance.

Document guides include a source-reference field in their opening. Sector guides show each displayed
claim URL on its own target-mapping reference line, with group and publisher labels kept separately.
Each line must contain one whole approved URL. Text inside a URL cannot create another source field.
The sector display still has at most five groups and three citations per group; all contributing
sharing labels remain in the guide's aggregate label, including those from groups not displayed.

Approval uses exact hosts, with no subdomain wildcard:

| Reference owner | Reviewed hosts |
| --- | --- |
| ATT&CK / CISA | `attack.mitre.org`, `cisa.gov`, `www.cisa.gov`, `us-cert.cisa.gov` |
| Microsoft | `learn.microsoft.com`, `www.microsoft.com`, `msrc.microsoft.com` |
| Query platforms | `help.splunk.com`, `docs.splunk.com`, `docs.securityonion.net`, `www.elastic.co` |
| Security publishers | `securelist.com`, `www.mandiant.com`, `cloud.google.com`, `www.crowdstrike.com`, `www.secureworks.com`, `www.welivesecurity.com`, `blog.talosintelligence.com`, `www.proofpoint.com`, `unit42.paloaltonetworks.com`, `researchcenter.paloaltonetworks.com`, `research.checkpoint.com`, `www.trendmicro.com`, `documents.trendmicro.com`, `blog.trendmicro.com`, `www.fireeye.com`, `www.symantec.com`, `www.security.com`, `symantec-enterprise-blogs.security.com`, `www.sentinelone.com`, `www.cybereason.com`, `www.group-ib.com`, `www.recordedfuture.com`, `www.clearskysec.com` |

The URL must use HTTP(S), with no credentials, ambiguous host spelling or non-default port. Unlisted
publishers, news sites and shared hosts remain defanged, including `web.archive.org`, `github.com`,
`medium.com` and `storage.googleapis.com`. Current catalog examples left defanged also include
`www.justice.gov`, `download.microsoft.com` and `www.volexity.com`; approval of one publisher host does
not extend to its other hosts. This list is a formatting policy, not a claim that every URL on an
approved host is safe or current. Additions require review; no source is opened by this feature.
If inline-code boundaries split an indicator, that line is exported as safely defanged plain text.
Ambiguous report lines with multiple source URL field labels also remain fully defanged. Shortened
lines carry an in-budget notice and receive no reference or authored-field exception. If the remaining
budget cannot fit text plus that complete notice, the line is omitted instead of emitting a partial
notice; the guide's size-limit notice still explains the omission.
[ADR 0068](adr/0068-guide-reference-and-code-hygiene.md).

## Link an imported source

Analysts and admins with **HUNTING** permission see **Link this source** for an unlinked entry.

1. Build the actor or software guide and review the catalog source.
2. Choose **Link this source**. Insight offers up to the latest 50 current reports whose saved source URL
   exactly matches the catalog URL and whose TLP is within your current sharing limit.
3. Choose the imported report and select **Confirm source link**. This records an explicit actor/report
   or software/report association, preserves existing analyst notes and never lowers its TLP.
4. The preview rebuilds from current data. A linked report enters Reports used only if it falls within
   the guide's existing report selection and 20-report cap.

If there is no matching imported report, use **Import Intel** to add the report with that exact source
URL, then rebuild the guide. This action does not fetch, import or rewrite source content. Similar URLs,
redirect targets, hostname matches and names alone do not establish a match. A report with multiple
revisions must be current at confirmation; an old revision cannot be linked through this control.

Both opening and confirming the dialog recheck permission. The transaction checks the current caller,
the stricter reader/instance TLP ceiling, the catalog reference and current report. Revoked sessions and
role changes invalidate stale controls. Viewers and public visitors can read sources but have no link
action. Existing actor/software link audit events remain; each successful confirmation also records
`hunt.source.link` with the acting person, subject, local source ID and report ID. Repeated confirmations
do not create duplicate associations or replace an existing note.

## What the link marker means

**Not linked in this instance (within your sharing limit)** means no current association visible to this
reader has the exact URL. It does not reveal whether a restricted report or restricted link exists.
**Linked to a current report in this instance** requires both the report and the association to be
visible. Superseded reports do not count.

A visible source association can be older than the 20 reports selected for the guide. The marker still
reflects that association, and the guide's aggregate TLP includes both its report and link labels. Its
private note and body are never copied into the guide. A custom actor linked to an ATT&CK profile uses
that profile's public citations while retaining its own separate analyst associations.

## JSON, bounds and measurement

The existing guide JSON adds a `catalog_sources` array. Each item is
`{source_id, title, url, publisher, published_at, linked}`. Missing publication metadata is an empty
string; `linked` is a boolean scoped to the requesting reader. Non-catalog guide kinds return an empty
array. The same facts render in preview, Markdown and PDF. This is an additive guide export field; it
does not introduce a write API route or alter existing report-link APIs.

The source list is capped at 25 entries and 10,000 source-line characters per guide. Titles are capped
at 160 characters, publishers at 100, source IDs at 80 and source URLs at 600. URLs must be valid HTTP(S)
URLs without credentials or whitespace; they are never opened by this feature. An omission notice
identifies excluded references. All bundled citations fit without omission. The guide's shared 40,000
prose-character budget reserves source text so a large earlier report cannot silently consume its space.
Ranked techniques, additional report-tagged IDs and shared evidence limits keep their existing reserves.
The 24 source-section limit is unchanged. Repeated preview and export rendering retains one explicit
size-limit notice when content has been shortened; the notice does not consume a source-section slot.

Run the offline census:

```sh
python scripts/measure_hunt_guides.py --output guide-census.json
```

Each row's `metrics.catalog_references` records `available`, `shown` and a scope description. This counts
actor citation associations, not unique URLs across actors, and excludes primary profiles. Sum actor
rows separately for the empty and seeded datasets: both show **528 / 528**. Missing evidence, query
verification and relevance remain explicit; printing a citation does not certify any query or earn
missing verification/freshness credit. See [testing](TESTING.md#hunt-guide-census-r01) and
[ADR 0065](adr/0065-catalog-sources-and-explicit-links.md).
