# Guide coverage (R37)

Every Threat Hunt preview has a **Guide coverage** panel above its planning sections. It shows the
techniques in scope, how many have a complete static playbook in this guide, and the separate reasons
why other methods have less detail or no example. **See all techniques** opens the full ranked list in
pages of 25, with the source link and selection reason for every method. It works for all nine guide kinds.

## What the counts mean

| Count | Meaning |
| --- | --- |
| Techniques in scope | All exact methods retained by the R08 ranking, before its detailed-reference cap. |
| With a shown playbook | Methods explicitly matched by a selected actor playbook whose complete query bundle survives output bounds unchanged. |
| Runnable here | **Not assessed**. Neither query verification nor local log inventory has been established. The API returns `null`, never an invented zero or pass. |
| Outside the detail cap | Methods after rank 12. They remain in the full list and JSON, and may still have a shown playbook. |
| Left out by the playbook cap | Matching methods whose telemetry family is outside the six selected playbooks. |
| Left out by the family rule | Matching methods whose telemetry family already has a higher-priority playbook. |

The last two counts describe techniques, not numbers of query languages. A selected playbook currently
has four platform examples. Multiple methods may share a playbook; a method is counted once. A method
outside the detailed-reference cap can still have a shown playbook, because query selection precedes
that separate display cap.

`GuideTechnique.has_playbook` only says that a component-qualified catalog starter exists. It does not establish that the
current guide prints it. Coverage reuses the selector's exact structured matches and compares the entire
selected `GuideQuery` tuple, including titles, languages and query bytes, against the bounded output.
Report prose, section titles, unsupported parent IDs and `has_playbook` never create coverage credit.
A parent/sub-technique match needs the pinned detection witnesses and remains a labelled inference.
A software-only planning method cannot inherit credit from another method that selected the same template.

## Reasons in the full list

Each row has an independent `detail_status` (`within_cap` or `detail_cap`) and `hunt_status`:

| `hunt_status` | Meaning |
| --- | --- |
| `example_shown` | A complete, exact static query bundle is shown for this selected method. It remains unverified. |
| `family_cap` | Another matching playbook for the same telemetry family was selected first. |
| `playbook_cap` | The six-playbook limit was filled by higher-priority matches. |
| `render_bound` | The supplied structured source contains the complete expected bundle, but output bounding removes it. |
| `unknown_provenance` | The supplied guide does not contain the complete expected bundle. No exact mapping is credited. |
| `software_only` | Only linked software supplies this method; it cannot select an actor example. |
| `guide_kind` | This guide kind currently has no query playbooks. |
| `no_template` | No exact or immediate parent/sub-technique match has the required component/platform evidence. |

For typed guides, coverage uses the same authoritative version 2 display sections as the workspace and
Markdown/PDF. Typed detections determine the query blocks; legacy compatibility sections do not supply
an independent copy. A complete typed bundle cut by the final display cap is reported as `render_bound`.
Services already return bounded guides. If a bundle was removed before that DTO reached the projection,
the earlier content is unavailable: its status stays `unknown_provenance`, not an inferred rendering cause.
The pure projection can prove `render_bound` only when its own supplied source retains that bundle.
Unmatched, renamed or partial query bundles remain visible as unknown provenance and receive no credit.

The panel measures the plan that was produced. It is not a measure of defence coverage, backend query
correctness, available telemetry or operational results. R21 verification, R30 inventory and R36
environment readiness remain separate unfinished items. Existing static examples retain their current
unverified planning status; this feature introduces no verification tier.

## Read the coverage API

`GET /api/hunt-guides/{kind}/{ref}/coverage` requires the same read permission and current sharing ceiling
as the guide. It returns `insight-guide-coverage-1`, separately from the existing guide JSON contract.
Its `content_hash` is the current version 2 hash, including typed planning facts; the version 1 compatibility
hash cannot be used as a coverage precondition. No guide fields or semantic hash rules change.

The response has `guide_id`, `content_hash`, `kind`, `ref`, `tlp`, `summary`, `total`, `offset`, `limit`,
`next_offset` and `items`. `offset` defaults to 0; `limit` defaults to 50 and is bounded to 1–100. Every
page repeats the summary for the full current guide. An offset after the end yields an empty page.

`summary` contains `techniques_in_scope`, `techniques_with_examples`, `shown_playbooks`, `shown_queries`,
`unmapped_queries`, `detail_cap`, `outside_detail_cap`, `playbook_cap`, `omitted_by_playbook_cap`,
`omitted_by_family_cap`, `omitted_by_render_bounds`, `without_exact_bundle`, `without_exact_template`,
`runnable_here: null`, `readiness: "not_assessed"`, `readiness_reason`, `techniques_with_exact_examples`
and `techniques_with_inferred_examples`. The last two are disjoint: a shown exact match takes precedence,
and the inferred count includes only methods with shown examples but no shown exact match.
`without_exact_template` retains its exact-template availability meaning, even if a parent match exists
or a software-only method is ineligible for selection.

Each item has `id`, `name`, `rank`, `source_url`, `detail_status`, `detail_reason`, `template_ids`,
`shown_template_ids`, `hunt_status`, `hunt_reason` and `template_matches`. Each match names its
`template_id` and the typed `match` witness from [the guide contract](HUNT_GUIDE_SCHEMA.md). Candidates
may be visible for software-only methods, but cannot earn coverage credit. The full set stays in R08
ranking order.
`shown_queries` counts emitted query blocks, including any unmatched blocks; `unmapped_queries`
identifies those that lack a complete recognized bundle. Neither count grants verification credit.

```bash
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/actor/G0016/coverage" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'limit=25' -o guide-coverage.json
coverage_hash=$(python -c 'import json; print(json.load(open("guide-coverage.json"))["content_hash"])')
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/actor/G0016/coverage" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'offset=25' --data-urlencode 'limit=25' \
  --data-urlencode "expected_hash=$coverage_hash"
```

Use `next_offset` from each response. Supplying `expected_hash` prevents joining pages from different
evidence sets. If currently visible content changed, the route returns `409` with a current hash and no
rows; restart from page zero. Hidden and missing subjects return the same `404`, before hash comparison.
Successful responses and hash conflicts use `Cache-Control: no-store`; success also carries
`X-Insight-Guide-Hash`. The hash identifies content and never grants access to an older page.

The UI rechecks session/role, the stricter current sharing ceiling and current guide content on every
list action. Changed or expired previews clear the old rows and return to guide review; a new list starts
from page zero. Reads write no guide snapshot, package, finding or coverage audit event. Public visitors
can inspect the same panel for CLEAR guides under the existing public budget, but gain no API access.

There is no migration, dependency, source fetch, model call, query execution or telemetry search.
[Design](adr/0079-guide-coverage-projection.md).
