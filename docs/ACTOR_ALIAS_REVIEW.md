# Review actor name candidates

Insight keeps catalog group identities separate. Different publishers may use names for the same activity,
or for activity that only partly overlaps. A candidate records that distinction and its source evidence;
it is not an automatic alias or an attribution decision.

## Review in the workspace

1. Open **Investigate → Industry threats**, find the group and open its threat guide.
2. Under **Name candidates**, read the quoted catalog clause and linked sources. The relation is either
   **Same cluster** or **Partial overlap**. The relation comes from the reviewed source recipe and cannot
   be changed through the approval form.
3. Select **Review [name]**, add a note and choose a sharing label. **Approve name** allows literal mention
   matching for readers permitted to see that review. **Reject name** stops its use, including an earlier
   approval. Neither choice links a report, combines groups, adds techniques, or changes a query.

The API and workspace use the same service. Every changed decision records its actor and time in the audit
trail. Viewers can read permitted reviews; only the notes-and-links permission allows a change. A review
above the caller's limit looks unreviewed on reads and cannot be overwritten by that caller.
If the instance's write limit is lowered below an existing review, the workspace explains why that review
cannot be changed; it never lowers the stored label to fit the form.

## What matching means

An approved name is eligible for actor search and the existing whole-word report-mention matcher. Ordinary
single-word names retain case-sensitive matching. A partial-overlap name remains in a separate relation
list; it is never presented as an unqualified **Also called** alias. JSON and Markdown actor guides retain
the relation, source basis and sharing label. Mention counts, guides and industry profiles include the
review's label when using it.

A report naming an approved candidate still establishes only a mention. Existing explicit report links
remain the source of actor technique evidence and default indicator sweeps. Two groups can both be returned
for one approved overlapping name; both keep their IDs, reports and catalogs.

## Source-bound candidates and coverage

The initial reviewed recipes are in `src/insight/actor_alias_candidates.py`. They require an exact catalog
description clause and its named HTTPS references. No report text, fuzzy name match, shared tool, or generic
similarity rule seeds a name. Missing or changed evidence fails closed. The candidate ID is a SHA-256 digest
of its group ID, name, relation, exact clause and sources. This digest identifies content, not trust.

| Group | Candidate names | Relation |
| --- | --- | --- |
| Salt Typhoon (`G1045`) | OPERATOR PANDA, RedMike, GhostEmperor, UNC5807 | Partial overlap |
| Medusa Group (`G1051`) | Spearwing, Medusa Actors | Same cluster |
| RedEcho (`G1042`) | APT41 | Partial overlap |

These seven candidates are based on the bundled ATT&CK 20.1 descriptions and their existing reference lists.
The raw catalog still has 38 of 178 groups without aliases. Three of those groups now have review candidates,
leaving 35 with neither aliases nor candidates. No names become active until an analyst approves them.
`scripts/update_actors.py` reports candidate and uncovered-group counts when rebuilding either edition.
The [published catalog schema](schemas/insight-threat-library-2.schema.json) describes candidate IDs,
relations and citations; candidate metadata cannot contain an approval decision.

When a candidate's source identity changes or the recipe no longer matches, its earlier decision remains
stored for audit purposes but no longer enables matching. A new candidate needs a new approval. Existing
ATT&CK/MISP aliases retain their earlier behavior and provenance under [ADR 0038](adr/0038-adversary-library.md).

## Concurrent changes and upgrades

Each decision has a revision. A request supplies the revision that was reviewed (`0` for no decision).
Two competing saves cannot overwrite each other: the first succeeds and the other receives a conflict.
Refresh and read the current review before saving again. A retry with the current revision and identical
decision, note and label is idempotent. Labels stay at the most restrictive level seen for that decision.

Migration `0037` creates `actor_alias_decisions` on SQLite and PostgreSQL. It has no default approvals and
changes no existing group or report. Downgrading removes these decisions; candidate names then cease to
participate in matching. See [ADR 0076](adr/0076-reviewed-actor-aliases.md), the
[API reference](API.md#actor-alias-review-r16) and [curl examples](API_GUIDE.md#review-actor-name-candidates).
