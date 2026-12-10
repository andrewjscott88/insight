# 0064: Sourced catalog context in actor and software hunt guides

Status: Accepted, 9 December 2026.

## Context

[R09](https://github.com/andrewjscott88/insight/issues/141) calls for the guide's **Why this hunt matters**
section to use catalog data already loaded in Insight. The bundled edition has descriptions for all
178 groups and 842 software records, but the guide omitted them. Group records also have sourced sector
claims, attributed campaigns with dates, direct software links and a catalog modification date.
Software records have descriptions, platforms and direct group relationships, but no direct sector,
campaign or activity-date fields.

Actor profiles and sector corrections are stored intelligence with current TLP constraints. A correction
can reveal restricted information by removing a public catalog claim even when the correction text is
not printed. Catalog descriptions are source text, not new report evidence or verified query provenance.

## Decision

Add a pure `hunt_guide_context.py` projection and use it from the existing guide service. Actor and
software **Why this hunt matters** lines carry source IDs before the text. The current bundled
descriptions fit in full. This adds no catalog synchronization, network read or source-content inference.

Use these identifiers consistently:

- `attack:Gxxxx`, `attack:Sxxxx` and `attack:Cxxxx` identify ATT&CK groups, software and campaigns.
- `misp-galaxy:Gxxxx` labels the MISP Galaxy catalog mapping attached to the group. It is an explicit
  catalog provenance key, not a claim that the group ID is a MISP entry ID.
- `actor:<id>` labels an analyst profile. An explicitly linked catalog description remains separate.
- `industry-claim:<id>` labels a visible analyst sector decision, with its citation URL or report ID.

Keep campaign first/last dates with that campaign. Only complete, valid ISO calendar dates are shown as
dates; missing, partial and malformed values remain `unknown`. The group's catalog modification date is
labelled a record date and never becomes an actor activity date. Software has explicit unknown activity
dates and missing direct sector/campaign history. Direct group uses links do not transfer the actor's
description, sectors, campaigns, dates or other software to it. Missing relationship targets retain
their known identifier without invented names or source objects.

Use the existing current visibility checks for analyst sector decisions. Filter structured catalog
sector claims by visible removals, show visible additions/removals separately and retain every such
decision's effective TLP in the aggregate guide label. This includes the actor and source report labels
and applies when an exclusion is the only visible effect or a context bound omits the decision's line.
Hidden corrections cannot affect a lower-scope guide. The projection accepts metadata only, with no
private reason or report-body field. Do not rewrite attributed catalog prose to apply an analyst mapping.

Bound this context to 80 lines and 12,000 characters in total, with at most 1,200 characters per line.
Descriptions come first. Keep explicit notices for shortened lines and omitted later records. The
source ID precedes its text so line shortening preserves attribution; an unsupported identifier is
explicitly unavailable. The existing whole-guide and saved-package bounds still apply. Full synced
editions may need these notices even though every description in the bundled edition fits. Bundled
excerpts that already end in an ellipsis remain excerpts, not claims to reproduce the original source.

Keep selection and execution boundaries unchanged. Descriptions, sector context, related software names
and dates cannot supply technique tags, new playbooks or query bytes. Existing HTML/Markdown escaping,
download defanging, PDF text handling, authentication, authorization, handling labels and auditing remain
in force. Source and publisher reuse restrictions still apply.

## Contract and compatibility

The existing `HuntGuide` fields and section shape remain unchanged. Only actor/software context prose
changes, consistently in previews and JSON/Markdown/PDF exports. Building stays read-only apart from
the existing signed-in read audit. Saving a package remains a separate action and uses the existing
size limits. No database migration, dependency, route, permission, telemetry execution or model call
is added. R10's separate public source metadata and linking action remain distinct work.

The R01 census now records complete descriptions for all 178 actor and 842 software subjects in both
empty and synthetic seeded datasets. Preserve the full-catalog denominators, unavailable verification
tiers and partial R02 scoring policy. A source description's presence does not prove relevance,
freshness or query verification. The six worked census examples change description coverage only.

## Validation

Check every bundled description and every current catalog sector/campaign/software relationship for
source labels, without a picker cap. Test long synced data, missing records, malformed dates, direct
software provenance and explicit bounds. Regressions cover current source-report TLP changes, private
correction exclusions and excluded-sector labels when context is truncated. API tests use the real
middleware for all formats and sharing ceilings; UI tests build and download the selected actor and
software guides. Injected source markup remains escaped/defanged and cannot alter query selection.
