# Saved guide changes (R40)

Open a saved hunt package and choose **Check guide changes**. Insight compares the last explicit guide
review with a guide built from the evidence you may read now. It shows added and removed techniques,
hunt examples, sources and indicators. An expired review window or changed content asks you to review
the current guide. **Open current guide** enables **Save this guide review**; saving appends a review and
an audit event. It does not change package items, publish the package or run a query.

A package saved before this feature, or created through the blank-package form, has no historical
baseline. Its page explains that comparison is unavailable. Save a newly built guide to begin a history.
A content hash cannot reconstruct earlier content and is never an access credential.

## What a comparison means

| Member list | Stable member identity | Facts compared |
| --- | --- | --- |
| Techniques | ATT&CK technique ID | The bounded guide's ranked technique IDs and names, including declared overflow |
| Hunt examples | Selected template key | The actual selected technique IDs and fixed queries present in the bounded actor guide |
| Sources | `report:<document ID>` or `catalog:<source ID>` | Displayed report titles and public catalog-source metadata |
| Indicators | Entity ID | The exact kind/value of eligible, accepted observations in the guide's structured sweep |

Members come from structured selectors and planning objects. No report text or rendered section is
parsed into evidence. A changed member with the same stable identity appears in both removed and added
lists. Labels are defanged and bounded; stored digests compare the structured facts without exposing
extra query or report text. The full previous guide prose is not reconstructed or served.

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

Each read reauthorizes the package and every retained dependency of both operands against the stricter
caller and instance TLP ceiling. A stored aggregate label does not replace those checks. Scalar SQL
reads avoid stale ORM authorization. Dependencies include observations and their reports, actor and
software links, sector claims, assessments, campaign links, origin associations, technique tags and
exploit signals. Contributors beyond the visible report/indicator limits remain dependencies.

Historical eligibility is separate from access: a retained rejected observation or superseded report
can still authorize its old membership when its current source and relationship labels are readable.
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

All four routes require current authentication; there is no public or MCP write surface. Reads require
`READ`, writes require `HUNTING`, and scoped keys retain the existing route-scope mapping. Browser writes
also require `X-CSRF-Token`. Successful JSON and service errors use `Cache-Control: no-store`.

| Route | Request | Result |
| --- | --- | --- |
| `POST /api/hunt-packages/from-guide` | `{kind, ref, expected_hash}` | `201`, existing package metadata, with first reviewed capture attached |
| `GET /api/hunt-packages/{id}/guide-changes` | No body | Latest capture versus live guide, or `available: false` for a legacy package |
| `GET /api/hunt-packages/{id}/guide-changes/compare` | `from_hash` and `to_hash`, each lowercase 64-digit SHA-256 | Newest stored `from_hash` versus newest stored `to_hash`; if `to_hash` has no stored match, the currently rebuilt guide must match it |
| `POST /api/hunt-packages/{id}/guide-reviews` | `{expected_hash, previous_snapshot_id}` | `201`, immutable capture metadata and next revision |

Available comparisons return `package_id`, `available`, current effective `tlp`, `before`, `after`,
`content_changed`, `expired`, `notice`, and four `deltas`. Each delta has `kind`, `added` and `removed`;
each member has `kind`, stable `id`, bounded `label` and a semantic `digest`. Capture metadata contains
`snapshot_id`, `revision`, `guide_id`, `kind`, `ref`, `content_hash`, `guide_schema`, `created_at`,
`valid_until` and `captured_tlp`. Live operands have null snapshot ID and revision. The private dependency
manifest is not part of an API response.

Both hashes are package-scoped. A `from_hash` must have been explicitly captured by this package; passing
a hash from another package grants nothing. A same-hash stored comparison selects the same newest
capture on both sides. Clients needing the latest expiry state should use the current-status route.

Missing/hidden/invalid stored evidence returns `404`; forbidden roles/scopes return `403`; a stale hash,
stale baseline, retired package or full history returns `409`; malformed input or an exceeded capture
size/source bound returns `422`. Clients must fetch and review fresh state before retrying a `409`.

## Migration and integration

Migration **0037** adds `hunt_guide_snapshots` after main's 0036. There is no backfill, no change to existing
guide v1 JSON/files, no new dependency, and no model or telemetry execution. Back up before migrating.
Downgrading removes these review captures; packages and their items remain. The release fixture creates
an explicit reviewed guide so schema/upgrade validation covers the new table on SQLite and PostgreSQL.

R16's independent, pending branch also proposes migration 0037. Whichever branch lands second **must
renumber and chain its migration to the new main head before merge**, then rerun schema, reversibility,
upgrade and both-database gates. These branches must not be merged with competing Alembic heads.

R17's pending `insight-hunt-guide-2` keeps the same subject UUID but uses a new hash domain and typed hunt
facts. R40 obtains hash/schema from the public builder instead of recomputing a v1 hash, so captured v1
provenance remains distinct from v2 provenance. When integrating R17, extend the hunt-member adapter to
its typed `hunts` projection, including query-free planning entries, and rerun mixed-schema comparisons.
Do not relabel old captures or claim their hashes covered facts absent from their schema.

See [ADR 0080](adr/0080-saved-guide-comparisons.md), [API recipes](API_GUIDE.md#saved-guide-comparisons),
and the source/unit/API/UI regression suites. Local pure/static checks do not substitute for required
CI, PostgreSQL, milestone and security gates.
