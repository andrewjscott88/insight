# Saved guide items and changes (R39 and R40)

Choose **Save as hunt package** on a guide to keep the plan you reviewed. Open the draft and expand a
hunt under **Original hunt plan** to read the hypotheses, required data and complete example queries.
The package keeps the guide's content hash. A planning hunt without a query still retains its question
and data needs. No query runs in Insight.

The **Hypothesis** field is your editable description for sharing. Editing it, adding evidence or
saving a later review leaves the original plan intact. STIX and TAXII use that editable description
and the usual linked evidence. They do not include the saved guide items. The MCP package tool
also keeps its previous set of fields.

Open a saved hunt package and choose **Check guide changes**. Insight compares the last explicit guide
review with a guide built from the evidence you may read now. It shows added and removed techniques,
hunt plans, sources and indicators. An expired review window or changed content asks you to review
the current guide. **Open current guide** enables **Save this guide review**; saving appends a review and
an audit event. It does not change package items, publish the package or run a query.

A package saved before this feature, or created through the blank-package form, has no historical
baseline. Its page explains that comparison is unavailable. Save a newly built guide to begin a history.
A content hash cannot reconstruct earlier content and is never an access credential.

## What a comparison means

**Hunt plan changes** shows added or removed hunts, plus the previous and current values of changed
fields on a matching hunt. For example, if just a data requirement changes, the two descriptions
appear together. Use the guide hashes to compare earlier reviews. The original plan stays available
in the draft even after you save a newer review, subject to current source access.

| Member list | Stable member identity | Facts compared |
| --- | --- | --- |
| Techniques | ATT&CK technique ID | The bounded guide's ranked technique IDs and names, including declared overflow |
| Hunt plans | Version 2 typed hunt ID | All bounded typed facts: hypotheses, requirements, examples, criteria, pivots, guardrails, steps, selection notes and evidence, including plans without queries |
| Sources | `report:<document ID>` or `catalog:<source ID>` | Displayed report titles and public catalog-source metadata |
| Indicators | Entity ID | Eligible accepted kind/value, verdict and expiry, contributing report IDs and added dates, label/scope, and R22 daily age/use facts |

Members come from structured selectors and planning objects. No report text or rendered section is
parsed into evidence. A changed member with the same stable identity appears in both removed and added
lists. Labels are defanged and bounded. The digest lists stay compact while the separate item
comparison shows the saved values. The full previous guide prose is never reconstructed or served.

R22 adds the structured sweep's report-age facts to new indicator member digests. A UTC-day transition
or source half-life edit can therefore show the same indicator ID in both lists with changed digests.
Its report dates still mean dates added, while the observed activity window remains unknown. Earlier
captures keep their original kind/value-only digest projection; they are never rewritten. A first
comparison against a newer capture can reflect this richer representation as well as changed facts.
The age factor stays stable throughout one UTC day, so seconds passing alone do not create a new
indicator version. [Age policy and limits](THREAT_HUNT.md#precision-first-indicators-r22).

`content_changed` separately compares the authoritative guide hashes. Other prose, build metadata,
catalog editions or the schema can change without changing these four lists. The page explicitly says
so; empty deltas do not prove the whole guide is unchanged. `expired` compares the saved `valid_until`
with the current clock, independently of the content hash.

Removed indicators are **historical former membership**, not current accepted IOC recommendations.
Normal visible review rejection, verdict expiry, retained tag removal or report supersession can
produce meaningful removals. Current previews still use the existing accepted/current selectors.
If a document, CVE or indicator origin no longer has a current eligible source, a current comparison
may be unavailable. Two retained authorized captures of that origin can still be compared by hash.

## Access and provenance

Package details, edits, lists, timeline entries and exports recheck the first capture. That includes
the title, which can name a saved report. If access is lost, the package disappears from lists and
feeds. Authorized readers get the stricter current marking, even after the linked report is removed
from the editable evidence. A read leaves the stored package untouched.

Comparisons check the package and every retained dependency of both operands against the stricter
caller and instance TLP ceiling. A stored aggregate label does not replace those checks. Scalar SQL
reads avoid stale ORM authorization. Dependencies include observations and their reports, actor and
software links, sector claims, assessments, campaign links, origin associations, technique tags and
exploit signals. Actor and industry captures also retain every visible alias approval contributing to
their subject labels, including sector groups beyond the display cap. Contributors beyond the visible
report/indicator limits remain dependencies.

Historical eligibility is separate from access: a retained rejected observation or superseded report
can still authorize its old membership when its current source and relationship labels are readable.
A retained alias review may be rejected without erasing history; hiding or deleting that review denies
comparisons that depended on it, even when the current guide no longer uses the name.
Physical deletion of a captured relationship or source makes that comparison unavailable. A source
label raised beyond the caller's ceiling, a hidden package, a missing package, an unknown hash and a
corrupt capture all return the same sanitized `404` body. No partial old list is returned.

If the caller can read a newly raised source label, the comparison's top-level `tlp` rises accordingly.
`before.captured_tlp` and `after.captured_tlp` retain immutable capture provenance. Earlier capture labels
also form a floor when an analyst explicitly lowers the parent package after removing its items.
The UI rechecks the package and historical sources before opening a current guide or saving a review,
and clears its comparison when that check fails.

Capture uses the public guide's identified representation and one build clock. Pending transaction
writes are flushed before two isolated ORM readers use the same owning connection. Each build has a
fresh identity map, so it re-reads source titles, descriptions and labels without expiring unrelated
caller objects. Closing these `rollback_only` readers never commits or rolls back the caller's
transaction or savepoint. A changed digest during capture refuses the write. A late source-label
raise above the encoded capture floor also refuses the write. Saving a package, its items, capture and
audit records is one atomic write; every review append is atomic too.

## Bounds and repeated reviews

There are at most **32 captures per package**, **2,048 semantic members per capture**, **4,096 complete
dependencies**, and **512 KiB of canonical payload**. Bounded source scans fail explicitly when their
result cap is exceeded, including multiplied exploit-signal joins. The service never truncates an
authorization set to make a capture fit. A full package history asks you to save a new package; it does
not silently evict old reviews. Deleting a package through the existing deletion workflow removes its
attached captures.

R15 excludes `created_at` and `valid_until` from its content hash. Explicitly reviewing unchanged content
after expiry therefore appends a **new snapshot ID and revision with the same hash**. Hash lookup always
selects the newest stored matching revision in this package. It never guesses an earlier capture time.
The current-status route always compares the latest capture with a live build, even when hashes match.

Review writers take a persistent package lock before reading a baseline. The submitted
`previous_snapshot_id` must still be latest. Concurrent writers cannot both acknowledge the same
baseline: one appends and the other gets `409` (or `404` if its current access was lost). A unique
package/revision constraint supplies a second guard. Read and preview routes never create captures.

## Authenticated API

All five routes require current authentication. There is no public or MCP write surface. Reads require
`READ`, writes require `HUNTING`, and scoped keys retain the existing route-scope mapping. Browser writes
also require `X-CSRF-Token`. Successful JSON and service errors use `Cache-Control: no-store`.

| Route | Request | Result |
| --- | --- | --- |
| `POST /api/hunt-packages/from-guide` | `{kind, ref, expected_hash}` | `201`, existing package metadata, with first reviewed capture attached |
| `GET /api/hunt-packages/{id}` | No body | Package, mutable evidence references and original read-only `guide_items` |
| `GET /api/hunt-packages/{id}/guide-changes` | No body | Latest capture versus live guide, or `available: false` for a legacy package |
| `GET /api/hunt-packages/{id}/guide-changes/compare` | `from_hash` and `to_hash`, each lowercase 64-digit SHA-256 | Newest stored `from_hash` versus newest stored `to_hash`; if `to_hash` has no stored match, the currently rebuilt guide must match it |
| `POST /api/hunt-packages/{id}/guide-reviews` | `{expected_hash, previous_snapshot_id}` | `201`, immutable capture metadata and next revision |

The `guide_items` object contains `guide_hash` and up to six `hunts`. Each hunt contains `id`, `title`,
`template_id`, `hypotheses`, `requirements` and `queries`. Each list uses the corresponding
[typed guide records](HUNT_GUIDE_SCHEMA.md), including exact query language and text. Existing
packages without these records return `guide_items: null`. A later review never creates a missing
original plan.

Available comparisons return `package_id`, `available`, current effective `tlp`, `before`, `after`,
`content_changed`, `expired`, `notice`, `item_changes` and four `deltas`. Each delta has `kind`, `added`
and `removed`. Each member has `kind`, stable `id`, bounded `label` and a semantic `digest`. Capture metadata
contains `snapshot_id`, `revision`, `guide_id`, `kind`, `ref`, `content_hash`, `guide_schema`, `created_at`,
`valid_until` and `captured_tlp`. Live operands have null snapshot ID and revision. The private dependency
manifest is not part of an API response.

Each `item_changes` entry contains `hunt_id`, the changed `fields` and the two hunt records `before`
and `after`. An added hunt has a null `before` and a removed hunt has a null `after`. An empty list
means the saved item fields match. A null list means at least one side lacks structured items.

Both hashes are package-scoped. A `from_hash` must have been explicitly captured by this package; passing
a hash from another package grants nothing. A same-hash stored comparison selects the same newest
capture on both sides. Clients needing the latest expiry state should use the current-status route.

Missing/hidden/invalid stored evidence returns `404`; forbidden roles/scopes return `403`; a stale hash,
stale baseline, retired package or full history returns `409`; malformed input or an exceeded capture
size/source bound returns `422`. Clients must fetch and review fresh state before retrying a `409`.

## Migration and integration

Migration **0038** adds `hunt_guide_snapshots` after R16's `0037` alias-review migration. There is no backfill,
no new dependency from saved reviews, and no model or telemetry execution. R17 retains version 1 JSON
for its documented transition while current previews and files use version 2. Back up before migrating.
Downgrading removes the review captures and their guide items. Package rows and linked evidence remain.
The release fixture creates
an explicit reviewed guide so schema/upgrade validation covers the new table on SQLite and PostgreSQL.

The migrations form one sequence: `0036` scoped API keys, `0037` actor alias decisions, then `0038` guide
snapshots. Downgrading to `0037` removes guide snapshots while preserving alias reviews. Downgrading to
`0036` also removes alias reviews. The schema, reversibility, release-upgrade and both-database gates cover
this order.

R17's `insight-hunt-guide-2` keeps the same subject UUID but uses a new hash domain and typed hunt facts.
New captures obtain the hash/schema from the public builder and digest each complete bounded `hunts`
entry, including query-free planning. Version 2 hunt IDs remain the contract's typed IDs; old version 1
captures retain their original selected-template IDs and query-only facts. No read or review rewrites
old bytes, digests, IDs or schema labels, or claims that an old hash covered newly recorded facts.

R39 writes `insight-guide-snapshot-2` in the same table. This is a storage format independent of the
guide schema. Older `insight-guide-snapshot-1` captures can describe either guide schema. Their original
bytes and digest lists remain readable. Back up before upgrading because old builds cannot decode new
captures. See [ADR 0089](adr/0089-structured-guide-packages.md).

Mixed-schema comparisons expose both schema versions and explain that newly recorded planning facts
can produce hunt additions or changes. The old capture remains an authentic record of its own format.
Both stored operands require current source access regardless of comparison direction or schema.
The compatibility fixture was generated with the original version 1 R40 implementation; tests retain
its exact canonical payload through reads and an explicit version 2 review.

See [ADR 0080](adr/0080-saved-guide-comparisons.md), [API recipes](API_GUIDE.md#saved-guide-comparisons),
and the source/unit/API/UI regression suites. Local pure/static checks do not substitute for required
CI, PostgreSQL, milestone and security gates.
