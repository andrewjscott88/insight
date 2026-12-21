# 0087: Evidence-bound bronze, silver and gold hunt tiers with an append-only event log

Status: Accepted, 21 December 2026. Implements R21 ([#148](https://github.com/andrewjscott88/insight/issues/148)).
Builds on [ADR 0078](0078-data-driven-hunt-templates.md) (catalog) and [ADR 0086](0086-build-time-sigma-conversion.md)
(conversions).

## Context

R21 asks for three tiers (bronze proposed; silver: syntax plus a field check against a backend schema; gold:
silver plus positive and negative fixtures passing in a backend emulator or recorded dataset, plus a named
reviewer), that only silver and gold hunts print, and that every promotion or demotion is an append-only typed
event with actor, reason and evidence hash. Until now every template was `tier: unverified` and printed.

Constraints:

- No vendor parser for KQL, SPL, EQL or Security Onion OQL is available as a dependency-free library, and the
  runtime takes no new dependency or network access.
- The printed queries are the 32 reviewed overrides, not the R20 conversions, so the tier must describe them.
- The maintainer chose to enforce printing by tier and to let automation grant silver in the same change.

## Decision

- **Tier unit:** a template (hunt). A guide prints all of a hunt's queries together, so a hunt is silver only
  if all of its printed queries pass.
- **Silver** (`hunt_verify_syntax`, checker `insight-query-check-1`): Insight's own closed-subset checkers.
  Each tokenizes the query, balances brackets, allows only the commands and functions the templates use,
  compiles every regular expression (Python `re`, an approximation of RE2/PCRE/Lucene), and checks every
  field against the schema profile the override declares. Anything outside the subset fails closed.
- **Schema profiles** (`data/hunt-schema-profiles.json`), field names only, with sources:
  - `defender-device-events`: DeviceProcessEvents, DeviceRegistryEvents and DeviceImageLoadEvents columns
    from Microsoft Learn (retrieved 21 December 2026).
  - `splunk-cim`: Endpoint.Processes and Endpoint.Registry fields from the CIM 6.3 Endpoint reference, plus
    `_time`.
  - `sysmon-event-7`: the OTRF OSSEM event 7 schema at commit `d0e449c`, plus Splunk's default fields and
    the XmlWinEventLog `EventCode` and `Computer` fields.
  - `ecs`: every field and the allowed `event.category` and `event.type` values from ECS 9.1.0
    (`ecs_flat.yml` at commit `d3d3c52`, SHA-256 recorded).
- **Gold** needs silver, every fixture case giving its expected outcome in the Sigma-subset emulator
  (`insight-sigma-subset-emulator-1`), and a promotion by a named reviewer (a GitHub login). The emulator
  implements the closed draft subset exactly as the Sigma specification describes. Automation never grants
  gold.
- **Evidence** is one canonical document per template: hashes of the template (excluding its tier), draft,
  fixtures and profiles; checker and emulator versions; per-query problems and fields used; per-case results.
  Its SHA-256 is what an event binds to.
- **Event log** `hunt_templates/hunt_events.jsonl`, format `insight-hunt-event-1`: one canonical JSON line
  per event, with sequence, previous-line SHA-256, `promote`/`demote`/`reverify`, from and to tier, actor
  type and actor, reason, evidence hash and date. The loader rejects a broken chain, a wrong starting tier,
  dates out of order, non-canonical lines, gold without a reviewer, or the verifier acting as a reviewer.
  CI also requires the file to extend the base branch's copy byte for byte.
- **Effective tier** is the latest event's tier, but only while its evidence hash equals current evidence and
  that evidence still supports it; otherwise bronze. Template metadata `tier` (now `bronze`, `silver` or
  `gold`; `unverified` is retired) must equal the log. `hunt_queries.TEMPLATES` prints a template only when
  both say silver or gold, so a hand-edited metadata tier cannot print anything.
- `scripts/verify_hunt_templates.py` reports evidence and tiers, `--check`s them (used by the new CI job
  **Hunt template tiers verify (append-only log)**), `--sync`s automated silver, re-verification and
  demotion events, and records a reviewer's gold `--review`.

## Consequences

- First run: all 32 printed queries pass, so all eight templates were promoted to silver by the verifier on
  21 December 2026. All 27 fixture cases pass, so all eight are eligible for gold once a reviewer promotes
  them. Guides print the same eight hunts as before.
- Any change to a template, draft, fixture, profile or checker makes the affected tiers stop counting until
  `--sync` records a re-verification, and CI fails until then. A gold tier with changed evidence drops to
  silver through automation and needs another review.
- The checkers flag the R20 generated EQL and SPL (missing event category, unescaped quotes, macros), which
  is why generated text stays unprinted.
- Silver is not a run on real data. The checkers are not the vendors' parsers, and regex compilation uses
  Python's engine. Guide exports therefore keep `verification: "unverified"` and the R02 score keeps zero
  verification credit. Exposing tiers in guide contracts, census counts and quality credit is a follow-up.
- Refreshing a profile is deliberate: update the data file with its sources, then `--sync` and review.
