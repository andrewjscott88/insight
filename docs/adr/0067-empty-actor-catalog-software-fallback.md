# 0067: Empty actor mappings and software-derived planning leads

- Status: Accepted
- Date: 2026-12-09
- Scope: R13 ([#163](https://github.com/andrewjscott88/insight/issues/163))
- Refines: [0049](0049-actionable-actor-hunts.md)

## Context

The pinned ATT&CK actor catalog has four groups with no direct techniques: DragonOK (G0017), NEODYMIUM
(G0055), TEMP.Veles (G0088) and APT-C-23 (G1028). Their forward software links contain known methods, but
the actor hunt builder previously returned no starter checks unless a visible, explicitly linked report
supplied an exact technique tag. The guide did not make the catalog gap prominent.

A software capability is useful for planning without proving which capabilities a group used. The actor
plan must preserve that distinction, along with exact method matching, report priority and handling rules.

## Decision

For a resolved catalog group whose direct technique tuple is empty, begin the guide summary and its first
explanation line with: “No direct techniques are listed for this group in the ATT&CK catalog.” The service
then passes a separate source map built only from that group's exact forward software IDs and each
software record's exact known technique IDs. Duplicate relationships collapse deterministically.

Never follow a reverse relationship, match a software name, read a description as an assertion or expand a
parent technique to a child. Missing software and unknown IDs add no methods. A nonempty direct mapping,
even one containing unknown IDs, does not enable fallback. An analyst-created actor uses this path only
through an explicit analyst match to a catalog group, subject to the actor's own visibility limit. If no
linked software supplies known methods, explain that second gap in the opening.

The pure selector keeps direct catalog IDs, linked-report matches and software matches separate. Existing
current, visible report matches retain priority; the four-playbook limit and one-family-per-playbook rule
remain. A software method can match the same fixed starter templates as direct evidence, but the playbook
names its source software, links the software and group records and states that the link does not prove
the group used the method. The shared technique list also labels each software-derived method. Source
labels show at most four software records per method and state how many more support it. The full ranked
JSON list retains that software basis in each technique's reason. These annotations do not change R08's
report priority, direct catalog-group frequency or candidate population.

The preview, JSON section lines, Markdown, PDF and draft package hypothesis retain this explanation.
Known techniques with no starter remain available for planning, with the existing missing-check wording.
No new query text, attribution relationship, verification record or API endpoint is added. Reads remain
read-only; saving a draft uses the existing audited write and current access checks. TLP ceilings, report
filters, indicator rules, text limits, package caps and all query bytes remain unchanged.

## TEMP.Veles and future ICS content

The current group links Mimikatz (S0002) and PsExec (S0029), not TRITON. R13 consequently exposes the
existing LSASS command starter through Mimikatz and labels it software-derived. It does not invent a
TRITON relationship or claim industrial-safety coverage. R25 must supply the sourced catalog relationship
and suitable ICS content. The fallback accepts exact known techniques from all bundled ATT&CK domains,
so that future data and content can use the same path without broadening attribution.

The R04 TEMP.Veles snapshot gains one credential-access starter and four unrated examples. Its desired
industrial-safety family and every missing ICS technique stay unchanged. Across the 13 golden cases the
observed total becomes 14 playbooks and 56 unrated examples; 26 of 32 desired case-family expectations
still have no matching example technique. The original [0061](0061-golden-archetype-baselines.md)
decision records the earlier baseline. R04's absent families and R21's verification remain open.

## Verification and consequences

Regression cases cover all four groups, exact forward relationships, duplicate and missing sources,
unknown methods, unchanged direct mappings, analyst-created actors, report priority, report removal,
hidden reports and aggregate TLP. Integration checks preserve R09 context and R10 source-link handling.
API cases exercise JSON, Markdown and PDF; the UI case reads the actual
preview and downloaded Markdown. Tests compare static query bytes, read-only behavior and the saved
package's explanation. A synthetic ICS source verifies propagation without a fabricated starter.

More planning leads become visible while direct actor evidence remains absent. The current starters are
still unrated pending R21 and must be adapted and checked in the analyst's own tools. Insight continues
to execute no telemetry searches or detection rules and performs no network lookup while building guides.
