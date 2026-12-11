# ADR 0076: Source-bound actor name candidates with explicit reviewed relations

Status: Accepted

## Context

R16 asks for alias candidates from catalog descriptions and references, a same-cluster or partial-overlap
relation, and analyst approval before matching. Equating overlapping activity would merge groups that the
catalog intentionally keeps apart. Free-form text extraction would also silently widen name matching.

## Decision

Use a small reviewed rule set that requires exact catalog clauses and named HTTPS references. The initial
seven candidates cover Salt Typhoon, Medusa Group and RedEcho. Both catalog editions derive them using the
same pure function. Catalog names and existing source-backed aliases remain unchanged. Each candidate's
content hash includes its group, name, relation, clause and source references; it is not a signature.

Migration `0037` adds a unique `(group_ref, candidate_id)` review row. An analyst explicitly approves or
rejects the candidate, supplies the last reviewed revision and a handling label, and may leave a note.
The notes-and-links permission governs writes. Services apply the caller and instance limits, raise labels
for markings in notes, retain the strictest existing label, and audit every change with the session actor.

Only current candidates with visible approvals participate in searches and literal report-name matching.
Partial-overlap approvals remain explicit relations, outside unqualified alias lists. Approved names never
merge identities, change links or supply query/indicator evidence. Reader-filtered group subjects carry the
review labels into derived guides and industry profiles. Hidden decisions read exactly like absent ones;
a caller cannot replace a decision they cannot see.

An atomic insert-or-conflict and revision-checked update prevent lost decisions on both supported databases.
Changed or removed source identities stop old approvals from matching. Earlier rows remain stored; they
are not automatically moved to new source content. Downgrading drops the review table and disables these
candidate matches, preserving original catalog behavior.

## Consequences and validation

Three of the 38 alias-empty bundled groups gain candidates; 35 still have neither aliases nor candidates.
The initial catalog still has no automatic approvals. Expanding the rule set is a reviewed source/data
change with exact-clause and reference tests. No dependency, network request, model call or telemetry
execution is added.

Tests cover seed identity and rejection, approval/revocation, whole-word matching, distinct overlapping
groups, TLP propagation and hidden-decision equivalence, stale source/revision rejection, concurrent first
reviews and updates on both backends, real API permissions/CSRF, and the workspace review/reject workflow.
The general migration suite checks forward/backward upgrades and model parity. The release fixture contains
a review row so upgrades exercise the new table.
