# ADR 0088. Structured items in saved hunt packages

- Status: Accepted
- Date: 2026-12-22
- Roadmap: R39, issue #181
- Extends ADRs 0034, 0077 and 0080. Replaces the package prose and query omission decisions in
  ADRs 0041, 0049 and 0071 for new saves.

## Context

Copying a rendered guide into the editable hypothesis lost structure at the text limit and omitted
query blocks. A digest could report a changed hunt without showing the old and new values. The
hypothesis also becomes the description in a shared STIX grouping.

## Decision

Store read-only `guide_items` on the package's first reviewed capture. Version 2 of the snapshot
payload records the originating content hash and a bounded list of hunts. Project hypotheses,
requirements and exact query examples from the same validated typed hunts used for the member
digests. A query-free plan stays query-free. The editable hypothesis starts with a short reminder.
Mutable technique, report, indicator and rule references keep their current validation and limits.

The original package items remain at revision one. Each explicit review records a separate projection
for comparison. Compare by stable hunt ID and name the fields that changed, preserving both values.
The four existing member lists still describe changes to the rest of the guide. A legacy snapshot
retains its canonical bytes. When either projection is absent, item changes are unknown.

Reuse the package savepoint, review preconditions, audit, size checks and package-scoped retention
from ADR 0080. Validate the stored hash and hunt identities against the manifest. Check the original
sources on package reads and edits, and both operands for comparisons. Also check each original
capture before sharing a title on the timeline, package list or feeds. A report title may have been
copied to the package even if its editable evidence link was later removed. Use the stricter current
marking for authorized readers and related sightings. A reader who loses access gets
the same response as for missing data. Keep query text out of audit metadata, the MCP read tool,
STIX and TAXII. Nothing runs on save, display or comparison.

## Consequences

No schema migration, backfill or new dependency is needed. A snapshot that exceeds 512 KiB fails
as a whole. Earlier builds cannot interpret version 2 snapshots. Back up before upgrade and retain
a compatible reader for any reviews recorded after upgrade. Deleting a package removes its reviews
and saved guide items under the existing cascade.
