# ADR 0071: Empty actor catalogs and software-derived planning

Status: Accepted

## Context

R13 asks for an explicit empty-catalog state and a useful fallback for DragonOK, NEODYMIUM, TEMP.Veles
and APT-C-23. In the bundled ATT&CK 20.1 data these four groups have no direct technique mappings, but
they have direct links to software with known techniques. Treating every software method as a direct
actor method would overstate that evidence and cross ADR 0049's query-selection boundary.

## Decision

- Start the guide's summary and actor-planning overview with an explicit no-direct-mappings notice.
  This state applies to a loaded catalog group whose direct technique tuple is empty, including an
  analyst profile explicitly linked to it. A custom actor without that catalog link keeps its existing
  honest empty guidance. Invalid direct IDs are not reinterpreted as permission to expand the group.
- Use only the group's exact direct software IDs present in the loaded catalog. Include only known
  exact Enterprise, Mobile or ICS technique IDs. Do not traverse reverse links, infer from names or
  descriptions, expand parent techniques, or invent absent records. Existing group mappings remain
  unchanged. The fallback adds no report, software or actor relationship to stored intelligence.
- Add the software-derived IDs to the shared planning/ranking candidate set, with explicit reasons and
  additive `GuideTechnique.software_ids` metadata. Report IDs and evidence kinds remain separate, even
  for a method with both bases. A source section names the software and its ATT&CK URL. Standard guide
  caps continue to bound text; all candidate IDs and software basis remain in JSON.
- Choose the conservative query behavior: software-derived IDs do not select or add actor query
  blocks. The existing exact direct-group/report matching, priority, distinct-family cap and fixed
  query text stay in place. Current linked-report methods can still select existing examples.
  Software-linked reports do not become actor-linked evidence. Verification tiers remain pending R21.
- Preserve current TLP, report selection, audit, package and export behavior. Saved package prose starts
  with the empty-catalog notice and software-derived nature of the plan; detailed source lines stay
  subject to its existing text cap. Attached techniques remain planning items, not an actor attribution.
  No source fetch, model call, telemetry query, migration or dependency is added.

## Consequences and checks

The four bundled groups gain technique pages, behavior checks and log requirements while their lack of
direct technique evidence stays visible. TEMP.Veles gets only its loaded Mimikatz/PsExec planning
methods; TRITON and the industrial-control family remain R25 work. Query counts do not rise merely
because a software relationship exists, and no new verification claim is made.

Tests cover all four groups, unchanged nonempty/custom actors, exact links, missing software, invalid
and parent IDs, stable source metadata, explicit report priority, unchanged query bytes and hidden or
software-only report links. API exports and the actual workspace preview/download preserve the gap,
software provenance, reader ceiling and attributed read audit. All repository gates still apply.
