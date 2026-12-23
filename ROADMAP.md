# Roadmap

Planned work for Insight, release by release. The goal: a self-hosted workbench that matches premium threat
intelligence platforms (TIPs) in **workflow and interoperability**, without cloning the telemetry, incident
response and dark-web collection they sell.

- **TIP n.n** refers to a section of [docs/ROADMAP-TIP.md](docs/ROADMAP-TIP.md), the detailed plan: what to
  build, why, which modules to touch, new tables and routes, sources, effort and acceptance criteria.
- **Review Xn** refers to the 0.5.0 architecture review (B2 policy in services, C2 CVE scores, D2 indicator kinds,
  J3 redistribution rules).
- **Rnn** refers to an item of the hunt-guide plan below (tracking issue [#154](https://github.com/andrewjscott88/insight/issues/154)).
- **RM-nn** refers to an item of the improvement program (8 December 2026), detailed in Phase 5 of
  [docs/ROADMAP-TIP.md](docs/ROADMAP-TIP.md#phase-5--blue-team-improvement-program-planned-8-december-2026).
- **#n** links the GitHub issue where one exists.

Background: [docs/CI_CD.md](docs/CI_CD.md) (pipeline), [docs/VALIDATION.md](docs/VALIDATION.md) (what is not yet
verified) and the README's "Scope and known limits".

## Workspace enhancement: agent-ready hunt guides, all guide kinds (proposed)

Proposed, not scheduled. Roadmap v2 from an evaluation of the hunt-guide path of PR #137 (merged as 3ec562a):
make **every** hunt guide great, not only Salt Typhoon. Tracking issue [#154](https://github.com/andrewjscott88/insight/issues/154);
42 items in seven phases (R43 was removed: Insight uses no AI), each with its own issue, size (S up to 2 days, M up to 1 week, L over 1 week), dependencies
and acceptance criteria. Baseline (2026-12-04): 124 of 178 groups get at least one playbook and 54 get none, but the
playbooks are eight Windows templates covering 5.5% of group-technique pairs; no hunt is tiered; seven of nine guide
kinds have no queries. Targets after P3: silver or gold hunts for 95% of groups, at least half of printed hunts gold,
a CI quality gate (R03) that blocks regressions. R17 supplies the typed `insight-hunt-guide-2` planning
foundation. The remaining proposal adds query conversion, verification tiers, STIX and Shift mapping so a
human-approved, read-only agent can run hunts, plus environment tailoring from a metadata-only telemetry inventory.
[ADR 0049](docs/adr/0049-actionable-actor-hunts.md) (no runtime model content) stays in force. Nothing here adds
telemetry execution inside Insight.

**P0 Measure**

- [x] [#156](https://github.com/andrewjscott88/insight/issues/156) **R01** (S) Guide census script for every kind.
  The [census](docs/TESTING.md#hunt-guide-census-r01) covers complete bundled catalogs and saved samples
  on empty and seeded databases. Fixed-time JSON measures actual printed content and, since format 4,
  counts printed hunts by current R21 tier for all nine kinds, listing hidden templates with reasons. The
  full census has a 120-second execution budget (about 31 seconds locally).
- [x] [#157](https://github.com/andrewjscott88/insight/issues/157) **R02** (S) Guide Quality Score (GQS) defined and computed. Depends on: R01.
  [Policy `guide-quality-evidence-2`](docs/THREAT_HUNT.md#guide-quality-score-r02) scores all six weights
  from guide JSON and structured evidence: query-bound R21 verification (gold 1, silver ½), typed
  relevance (direct exact 1, one inference ½) and freshness from the recorded verification date. Results
  are per guide, per kind and per archetype on both databases, with worked Salt Typhoon, FIN7 and telecom
  examples. [ADR 0088](docs/adr/0088-evidence-guide-quality-score.md).
- [x] [#158](https://github.com/andrewjscott88/insight/issues/158) **R03** (S) CI regression gate on guide quality. Depends on: R01, R02.
  [The gate](docs/TESTING.md#guide-quality-gate-r03) fails CI when the share of groups with a silver or gold
  hunt, the gold share, any kind's exact mean GQS (by more than 0.5) or a golden fixture's printed templates
  drop against the reviewed `tests/quality/baseline.json`, on both databases. Reductions need an ADR entry.
  [ADR 0090](docs/adr/0090-guide-quality-regression-gate.md).
- [ ] [#159](https://github.com/andrewjscott88/insight/issues/159) **R04** (S) Golden archetype fixtures. Depends on: R01.
  Partial: [13 named offline baselines](docs/TESTING.md#golden-archetype-baselines-r04) preserve actual
  selected families and separately record sourced family expectations and missing examples. Complete
  archetype-family acceptance still needs the missing R23–R29 families and their verification evidence.
- [x] [#160](https://github.com/andrewjscott88/insight/issues/160) **R05** (S) Archetype labels as data, not name heuristics. Depends on: none.
  [Reviewed static labels](docs/ACTOR_ARCHETYPES.md) give every bundled group one to three sourced
  operational tags. Exact-ID enrichment groups R01 coverage and R02 scores by overlapping archetype.
  Future unmapped groups stay explicitly unclassified. No label establishes query verification.

**P1 Quick wins**

- [x] [#138](https://github.com/andrewjscott88/insight/issues/138) **R06** (S) One planning pipeline: restore behaviours and logs on actor guides. Uses the shared bounded planning sections in previews and exports.
- [x] [#139](https://github.com/andrewjscott88/insight/issues/139) **R07** (S) Conditional overview and one evidence-limits block. All nine guide kinds share four general limit lines; zero-query plans omit language setup. Query-specific limits and handling rules remain ([ADR 0062](docs/adr/0062-conditional-guide-overview-and-evidence-limits.md)).
- [x] [#140](https://github.com/andrewjscott88/insight/issues/140) **R08** (M) Evidence-first technique ranking for every kind. Shared ranking, tactic-grouped top twelve, visible report overflow and complete JSON provenance ([ADR 0063](docs/adr/0063-evidence-first-guide-ranking.md)).
- [x] [#141](https://github.com/andrewjscott88/insight/issues/141) **R09** (S) Why block from catalog data already loaded.
  [Source-tagged context](docs/THREAT_HUNT.md#sourced-actor-and-software-context) shows all bundled actor
  and software descriptions, sourced sectors, attributed campaigns and direct relationships. Missing
  activity dates stay unknown; current analyst corrections retain their handling labels. [ADR 0064](docs/adr/0064-sourced-hunt-guide-context.md).
- [x] [#149](https://github.com/andrewjscott88/insight/issues/149) **R10** (S) Catalog references as unlinked public sources. Depends on: R09.
  All 528 bundled actor citations print separately from imported reports. Publisher/date fields retain
  explicit unknowns when absent. The HUNTING action links an exact source to a current visible report
  without fetching it; [workflow, JSON and bounds](docs/HUNT_GUIDE_SOURCES.md).
- [x] [#161](https://github.com/andrewjscott88/insight/issues/161) **R11** (M) Industry guides ranked by evidence.
  Source category, visible linked-report recency and catalog dates select the displayed groups.
  Every eligible sector group contributes exact-method prevalence; explicit report tags retain priority.
  [Ordering and limits](docs/THREAT_HUNT.md#sector-evidence-order-r11); [ADR 0075](docs/adr/0075-sector-evidence-and-method-prevalence.md).
- [x] [#162](https://github.com/andrewjscott88/insight/issues/162) **R12** (S) Fill the six empty themes. Depends on: none.
  Six themes now include five source-linked ATT&CK planning starters each; report classification is unchanged.
  These are not verified runnable hunts. [Starter rationale](docs/THREAT_HUNT.md#starter-techniques-for-the-six-sparse-threat-themes-r12).
- [x] [#163](https://github.com/andrewjscott88/insight/issues/163) **R13** (S) Explicit empty-catalog state and software fallback.
  Zero-technique actor catalogs state the gap first, then show source-linked software-derived planning
  methods and logs. Software relationships supply no new actor query examples or report attribution.
  [Fallback limits](docs/THREAT_HUNT.md#empty-actor-catalogs-and-software-derived-planning-r13); [ADR 0071](docs/adr/0071-software-derived-actor-planning.md).
- [x] [#142](https://github.com/andrewjscott88/insight/issues/142) **R14** (S) Markdown and defang hygiene.
  Explicit reference URLs and fixed field names stay copyable; evidence remains defanged.
  [Handling rules](docs/THREAT_HUNT.md#copyable-references-and-fields-r14).
- [x] [#143](https://github.com/andrewjscott88/insight/issues/143) **R15** (S) Guide identity and frozen downloads.
  Stable content hashes, source-build/catalog metadata and review deadlines are shared by preview and
  exports. Current-access rebuilds must match the preview, otherwise review is required again.
  [Identity and API preconditions](docs/THREAT_HUNT.md#guide-identity-and-checked-downloads-r15).
- [x] [#144](https://github.com/andrewjscott88/insight/issues/144) **R16** (M) Alias candidates with overlap relation.
  Seven exact-source candidates cover three alias-empty catalog groups. Matching requires a current,
  visible analyst approval; partial overlap never becomes a same-cluster claim or a group merge.
  Reviews are audited, labelled, revision-checked and invalidated by changed source identity.
  [Workflow, coverage and limits](docs/ACTOR_ALIAS_REVIEW.md); [ADR 0076](docs/adr/0076-reviewed-actor-aliases.md).

**P2 Foundations**

- [x] [#145](https://github.com/andrewjscott88/insight/issues/145) **R17** (L) insight-hunt-guide-2 typed model and JSON Schema.
  Default version 2 plans have typed hypotheses, requirements, examples, criteria, pivots, guardrails and
  local evidence links. Pure Markdown/PDF rendering and content hashes use those validated facts.
  Authenticated schema reads add no write; legacy JSON remains for one transition release with its own
  hash. Exports label examples unverified. R02 checks R21 evidence against the exact printed queries.
  [Contract and compatibility](docs/HUNT_GUIDE_SCHEMA.md); [ADR 0077](docs/adr/0077-typed-hunt-guide-contract.md).
- [x] [#146](https://github.com/andrewjscott88/insight/issues/146) **R18** (M) Template catalog as data files. Depends on: R17.
  Eight packaged templates preserve all 32 legacy queries and add pinned data-component metadata,
  eight Sigma source drafts and 27 fixture expectations. Closed schemas and installed-package checks
  validate the inputs. R20 converts the drafts and R21 checks the templates.
  [Catalog contract](docs/HUNT_TEMPLATES.md).
- [x] [#164](https://github.com/andrewjscott88/insight/issues/164) **R19** (M) Selection by data component and telemetry family. Depends on: R18.
  Exact and labelled parent/sub-technique matches require pinned detection components and platforms.
  Up to six distinct telemetry families share one selection across typed facts, exports and coverage;
  original subject methods stay separate from template methods. Examples remain unverified.
  [Selection policy](docs/THREAT_HUNT.md#actor-playbooks); [ADR 0082](docs/adr/0082-component-and-telemetry-selection.md).
- [x] [#147](https://github.com/andrewjscott88/insight/issues/147) **R20** (M) Build-time Sigma conversion
  for the eight hunt templates. Depends on R18.
  Pinned pySigma 1.5.1 backends convert all eight drafts at build time (31 of 32 succeed) into packaged,
  byte-stable files checked by a dedicated CI job. The 32 reviewed overrides stay the guide queries, with a
  pinned diff test against the generated text. RM-20's stored report rules, extra backends and real-engine
  validation remain open. [Conversion contract](docs/HUNT_TEMPLATES.md#build-time-sigma-conversion-r20);
  [ADR 0086](docs/adr/0086-build-time-sigma-conversion.md).
- [x] [#148](https://github.com/andrewjscott88/insight/issues/148) **R21** (L) Verification harness and silver/gold tiers. Depends on: R18, R20.
  Closed-subset syntax and schema-profile field checks (silver), a Sigma-subset fixture emulator plus a named
  reviewer (gold), and an append-only, hash-chained event log that binds each tier to its evidence. Only
  silver and gold hunts print. All eight templates are silver and gold-eligible.
  [Tiers](docs/HUNT_TEMPLATES.md#verification-tiers-r21); [ADR 0087](docs/adr/0087-hunt-verification-tiers.md).
- [x] [#165](https://github.com/andrewjscott88/insight/issues/165) **R22** (M) ADR 0007 precision-first rules for guide indicators. Depends on: R17.
  Current accepted sources honour explicit exclusions and omit documentation/reference values.
  Report-added dates stay distinct from unknown activity dates; daily half-life weights mark stale
  values for retro-hunts only and participate in guide hashes and saved comparisons.
  [Policy and limits](docs/THREAT_HUNT.md#precision-first-indicators-r22);
  [ADR 0084](docs/adr/0084-precision-first-guide-indicators.md).

**P3 Template families**

- [ ] [#166](https://github.com/andrewjscott88/insight/issues/166) **R23** (M) Ransomware and eCrime family. Depends on: R19, R21.
- [ ] [#167](https://github.com/andrewjscott88/insight/issues/167) **R24** (M) Identity and cloud control-plane family. Depends on: R19, R21.
- [ ] [#168](https://github.com/andrewjscott88/insight/issues/168) **R25** (L) ICS family with T0xxx techniques. Depends on: R19, R21. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59).
- [ ] [#169](https://github.com/andrewjscott88/insight/issues/169) **R26** (M) Edge and network-device family. Depends on: R19, R21. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59).
- [ ] [#170](https://github.com/andrewjscott88/insight/issues/170) **R27** (M) Linux, ESXi, macOS and container host family. Depends on: R19, R21.
- [ ] [#171](https://github.com/andrewjscott88/insight/issues/171) **R28** (M) Endpoint APT and living-off-the-land expansion. Depends on: R19, R21.
- [ ] [#172](https://github.com/andrewjscott88/insight/issues/172) **R29** (M) Hunts for theme, industry, software and subject guides. Depends on: R19.

**P4 Tailoring and feedback**

- [x] [#173](https://github.com/andrewjscott88/insight/issues/173) **R30** (L) Telemetry inventory model. Depends on: R17.
  [Inventory API and YAML import](docs/API_GUIDE.md#telemetry-inventory) record backend and source
  metadata per environment with the same access and TLP rules as hunt packages.
- [ ] [#174](https://github.com/andrewjscott88/insight/issues/174) **R31** (M) Can't-run flags per hunt. Depends on: R30, R18.
- [ ] [#175](https://github.com/andrewjscott88/insight/issues/175) **R32** (L) Exposure-aware ranking. Depends on: R30, R08.
- [ ] [#150](https://github.com/andrewjscott88/insight/issues/150) **R33** (L) Hunt results contract and endpoint. Depends on: R17.
- [ ] [#176](https://github.com/andrewjscott88/insight/issues/176) **R34** (M) Outcome-weighted ranking. Depends on: R33, R32.
- [ ] [#177](https://github.com/andrewjscott88/insight/issues/177) **R35** (S) Template feedback and auto-demotion. Depends on: R33, R21.

**P5 Analyst UX**

- [ ] [#178](https://github.com/andrewjscott88/insight/issues/178) **R36** (M) Environment-aware builder. Depends on: R31. Also covers RM-70: a readiness panel (ready, partial or missing with the reason, a score, a "what to enable" list, a "show only hunts I can run" filter).
- [x] [#179](https://github.com/andrewjscott88/insight/issues/179) **R37** (S) Coverage panel. Scope, exact
  shown-playbook counts, distinct cap reasons and a current-access full list for every guide kind.
  Local readiness still needs R31 and R36. [Contract](docs/HUNT_GUIDE_COVERAGE.md).
- [ ] [#180](https://github.com/andrewjscott88/insight/issues/180) **R38** (M) Hunt run workspace. Depends on: R33.
- [x] [#181](https://github.com/andrewjscott88/insight/issues/181) **R39** (M) Structured packages from guides. Depends on: R17.
  [Saved guide items](docs/GUIDE_CHANGES.md) retain the original hash and per-hunt hypotheses, queries
  and requirements. Rebuilds show field changes. Existing packages keep their original contents.
- [x] [#182](https://github.com/andrewjscott88/insight/issues/182) **R40** (S) Guide diff and what changed since. Depends on: R15.
  [Explicit saved-guide history](docs/GUIDE_CHANGES.md) compares four semantic member sets, with current
  source authorization, expiry prompts and audited review. Legacy packages have no fabricated baseline;
  captures are bounded and never created by a preview or GET. [ADR 0080](docs/adr/0080-saved-guide-comparisons.md).

**P6 Exchange**

- [ ] [#152](https://github.com/andrewjscott88/insight/issues/152) **R41** (M) STIX and TAXII carry runnable hunts. Depends on: R17, R21.
- [ ] [#151](https://github.com/andrewjscott88/insight/issues/151) **R42** (L) Shift-Harness export. Depends on: R17, R21, R33. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59). Approved (8 December 2026): Shift may post hunt results back through a scoped REST write path (R33, #150), never through MCP.

Delivery order: land P0 and P1 (R01 to R16) first; this is RM-06 in the improvement program.

Guardrails on every item: no model text ships in a guide; query text is never built from report text or
indicators; precision first ([ADR 0007](docs/adr/0007-extraction-precision-first.md)); only silver and gold hunts print;
TLP and permission rules are unchanged.

Dependency graph (item ids; issue numbers are in the lists above):

```mermaid
graph LR
  R01 --> R02
  R01 --> R03
  R02 --> R03
  R01 --> R04
  R06 --> R08
  R09 --> R10
  R08 --> R11
  R15 --> R17
  R17 --> R18
  R18 --> R19
  R18 --> R20
  R18 --> R21
  R20 --> R21
  R17 --> R22
  R19 --> R23
  R21 --> R23
  R19 --> R24
  R21 --> R24
  R19 --> R25
  R21 --> R25
  R19 --> R26
  R21 --> R26
  R19 --> R27
  R21 --> R27
  R19 --> R28
  R21 --> R28
  R19 --> R29
  R17 --> R30
  R30 --> R31
  R18 --> R31
  R30 --> R32
  R08 --> R32
  R17 --> R33
  R33 --> R34
  R32 --> R34
  R33 --> R35
  R21 --> R35
  R31 --> R36
  R08 --> R37
  R33 --> R38
  R17 --> R39
  R15 --> R40
  R17 --> R41
  R21 --> R41
  R17 --> R42
  R21 --> R42
  R33 --> R42
```

## Workspace enhancement: guided hunts (proposed)

Proposed, not scheduled. From the improvement roadmap of 8 December 2026 (main at 3ec562a). This is the flagship
theme and builds on the hunt-guide plan above (R01 to R42). It adds the *experience* around correct, complete,
agent-readable guides: a six-stage guided hunt (hypothesis, telemetry prerequisites, pivots, decision tree,
evidence, write-up), more query formats with field-mapping profiles, visuals, rehearsal with sample logs, a
notebook and write-up, a hunt-to-detection loop, a shareable pack format and quality gates. Everything is
deterministic: built from reviewed templates, pinned catalogs and cited evidence. Insight writes nothing with a
model, never builds query text from report text, and never runs a hunt; the analyst runs queries in their own
tools. Item IDs are `RM-nn` and are detailed in [docs/ROADMAP-TIP.md](docs/ROADMAP-TIP.md#phase-5--blue-team-improvement-program-planned-8-december-2026).

Reconciled with the hunt-guide plan, not duplicated:

- **RM-06** (land P0 and P1) is the delivery order of R01 to R16: land those first.
- **RM-20** (Sigma translation beyond hunt guides, real tool validation) is folded into **R20**
  ([#147](https://github.com/andrewjscott88/insight/issues/147)): the same conversion step also covers every
  stored Sigma rule, more pySigma backends, and validation with the real tools in a network-less sandboxed
  subprocess. Acceptance: conversions labelled "machine-converted, review before deploying"; an invalid rule cannot
  enter a hunt package.
- **RM-70** (telemetry readiness) is folded into **R36** ([#178](https://github.com/andrewjscott88/insight/issues/178))
  on top of R30 and R31: ready, partial or missing per prerequisite with the reason, a readiness score, a "what to
  enable" list and a "show only hunts I can run" filter. The inventory stays metadata only.
- Builds on, adds a distinct deliverable: RM-64 on R17 and R38; RM-65 and RM-66 on R18; RM-67 on R38; RM-68 on R20
  and R30; RM-69 on R37; RM-71 on R21 fixtures; RM-72 on R38; RM-73 on R33; RM-74 on R15 and R40; RM-75 on R17 and
  R41; RM-77 on R03 and R21.

**Next (1–3 months)**

- [ ] **RM-64** (L) Guided-hunt flow: hypothesis to write-up. Depends on: R01–R16, R17 (#145), R38 (#180).
- [ ] **RM-65** (M) Decision trees for benign versus malicious. Depends on: R18 (#146).
- [x] **RM-66** (S) Difficulty levels and estimated time. Depends on: R18 (#146).
  All eight shipped templates carry authored level/time/skill/role data in typed guides and file exports.
  Current-access cards support level/time filters and stable sorting; generic outlines stay unrated.
  [Contract and limits](docs/HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66).
- [ ] **RM-67** (M) Progress tracker and checklists. Depends on: RM-64, R38 (#180). Stays; needs the hunt and incident support ADR (approved in principle, not written) that amends ADR 0036.
- [ ] **RM-68** (L) Query formats, one-click copy and export, and field-mapping profiles. Depends on: R20 (#147).
- [ ] **RM-69** (M) ATT&CK technique context and visuals. Depends on: RM-21, R37 (#179).
- [ ] **RM-74** (M) Links to actors, campaigns, CVEs and threat guides, plus a freshness signal. Depends on: R15 (#143), R40 (#182).
- [ ] **RM-76** (M) Hunt-guide UX polish: layout, flow view, shortcuts, dark mode, print. Depends on: RM-64.
- [ ] **RM-77** (M) Hunt-guide quality gates: linting, backend validation, review and approval. Depends on: RM-68, R20 (#147), R21 (#148), R03 (#158).

**Later (3–6 months)**

- [ ] **RM-71** (L) Sample logs and expected hits for rehearsal. Depends on: RM-41, RM-36.
- [ ] **RM-72** (L) Hunt notebook, evidence capture and template-generated write-up. Depends on: RM-64, RM-29, R38 (#180). Assembled from stored fields and templates only; no model writes any text. Stays; needs the hunt and incident support ADR (approved in principle, not written) that amends ADR 0036.
- [ ] **RM-73** (M) From hunt to detection and sightings. Depends on: RM-16, RM-52, RM-41.
- [ ] **RM-75** (L) Shareable hunt-guide format and community packs. Depends on: R17 (#145), R41 (#152), RM-68.
- [ ] **RM-78** (M) The "wow" demo path. Depends on: RM-64, RM-68, R36 (#178), RM-71, RM-72, RM-76, RM-36.

Flagship sequence (estimate): Next adds the guided flow, decision trees, difficulty, progress tracker, query formats and
profiles, ATT&CK visuals, links and freshness, UX polish and quality gates; Later adds rehearsal, the notebook and
write-up, hunt to detection, packs and the demo path.

## Improvement program: the blue team's TIP (proposed, 8 December 2026)

Proposed, not scheduled. Insight is single-user for now (maintainer's decision, 8 December 2026): one analyst runs
it, plus the read-only public view. The plan makes it the TIP that analyst works from every day, and keeps the way
open for a whole blue team once Insight goes multi-user: triage, the indicator lifecycle, detection engineering, vulnerability prioritisation, incident
support, adversary tracking, finished intelligence, sharing, integrations with any SIEM, SOAR, EDR or ticketing
stack, a read-only interface for outside agents, and analyst training. It is vendor- and SIEM-agnostic: Sigma is the
portable detection format and STIX 2.1, TAXII 2.1 and MISP are the exchange formats. Based on main at 3ec562a.
The guided-hunt flagship is in the section above.

- **`RM-nn`** is the item ID. The detail (what, why, current state, acceptance criteria, dependencies, success metrics,
  risks and the dependency graph) is in [docs/ROADMAP-TIP.md](docs/ROADMAP-TIP.md#phase-5--blue-team-improvement-program-planned-8-december-2026),
  Phase 5. `TIP n.n` and `Rnn` IDs keep their meaning.
- Effort (estimate, one maintainer): **S** up to 2 days, **M** up to 1 week, **L** 1 to 4 weeks, **XL** more than a month.
  Here L is narrower than in the hunt-guide list above, where L means more than one week.
- Retired IDs RM-35, RM-37, RM-38, RM-39, RM-40, RM-47 and RM-60 are not used: each needed model features inside
  Insight, multiple workers, or an agent write path, which the constraints below rule out. New IDs continue from RM-79.

**Standing constraints (maintainer decisions of 26 November 2026, reaffirmed 8 December 2026).** Insight is
single-user for now: items that only serve several people (RM-26, RM-57, RM-58, RM-59) wait. Existing OIDC,
roles, MFA and permissions remain in force; this priority does not remove them. Insight stays single-worker
(TIP 3.5, #16), with in-memory rate limits and an in-process job runner. Insight calls, embeds and runs no
model and writes nothing with one (TIP 3.6, [no-model boundary](docs/LLM_EXTENSION.md), ADR 0049).
Outside agents, such as Shift, read through the read-only MCP endpoint
([ADR 0039](docs/adr/0039-read-only-mcp.md)); MCP gains no write tools. No item below may contradict these.

**Separate approved work (8 December 2026).** R33/R42 may add a scoped REST hunt-result write path for
Shift, never through MCP. [ADR 0058](docs/adr/0058-integration-posture.md) records the accepted RM-05
integration posture: future delivery of labelled, expiring indicators and detection content to explicitly
enabled SIEM/EDR destinations. The ADR implements no destination or result endpoint. The separate ADR
to amend or supersede ADR 0036 for hunt and incident support is still approved in principle and unwritten;
it must not turn Insight into a full IR or case platform.

**Now (0–30 days)**

- [ ] **RM-01** (S) Green nightly, patched image, close #91. Depends on: none.
- [ ] **RM-02** (S) Release 1.2.0 and remove documentation drift. Depends on: RM-01.
- [x] **RM-03** (M) Content-Security-Policy and the remaining browser headers. Implementation:
  [ADR 0054](docs/adr/0054-content-security-policy.md); enforced browser and axe checks, plus both strict ZAP
  header gates, passed.
- [x] **RM-04** (M) Secure by default for any non-loopback deployment. Default password MFA, release-image open-access refusal and an admin start-up self-check (ADR 0055).
- [x] **RM-05** (S) Record the standing constraints and the integration posture.
  [ADR 0058](docs/adr/0058-integration-posture.md) records the accepted direction and safeguards for future
  opt-in SIEM/EDR delivery; MCP remains read-only. No connector or result endpoint is implemented by this item.
- [x] **RM-07** (M) Extraction corpus, phase 1, and two known defects. 279 attributed entries; both hash
  regressions fixed; per-kind 95% intervals and the existing regression gate. Depends on: none.
- [x] **RM-08** (M) Named, scoped, multiple API keys ([ADR 0053](docs/adr/0053-scoped-api-keys.md)).
  Private `--token-file` delivery, audited lifecycle and bounded rotation. Depends on: none.
  A key with the `mcp` scope never carries a write scope.
- [ ] **RM-09** (S) Public metrics and trust page. Depends on: RM-01, RM-07.
- [ ] **RM-10** (M) Operator allowlists for known-good values. Depends on: none.
- [ ] **RM-11** (S) Second-maintainer readiness. Depends on: none.

**Next (1–3 months)**

- [ ] **RM-12** (L) Versioned, documented API (`/api/v1`). Depends on: RM-08.
- [ ] **RM-13** (L) Connector and plugin SDK. Depends on: RM-12. Plugins make no model calls (ADR 0049, TIP 3.6).
- [ ] **RM-14** (M) Indicator expiry and lifecycle states. Depends on: RM-10.
- [ ] **RM-15** (M) False-positive workflow. Depends on: RM-10, RM-14, RM-16. Stays; needs the hunt and incident support ADR (approved in principle, not written) that amends ADR 0036.
- [ ] **RM-16** (M) Sightings feedback, version 2. Depends on: RM-08.
- [ ] **RM-17** (L) More indicator kinds, precision-first. Depends on: RM-07.
- [ ] **RM-18** (M) Triage enrichment API and bulk lookup. Depends on: RM-12, RM-14.
- [ ] **RM-19** (L) SIEM integrations, wave 1. Depends on: RM-05 (integration posture ADR), RM-08, RM-13, RM-14.
- [ ] **RM-21** (M) ATT&CK coverage map: threat versus defence. Depends on: R20 (#147), R30 (#173), R37 (#179).
- [ ] **RM-22** (L) Vulnerability prioritisation, version 2. Depends on: RM-14.
- [ ] **RM-23** (L) Incident-support workspace. Depends on: RM-18 (parts for several people wait for RM-26). Stays; needs the hunt and incident support ADR (approved in principle, not written) that amends ADR 0036.
- [ ] **RM-24** (M) Intelligence requirements program, version 2. Depends on: none (parts for several people wait for RM-26).
- [ ] **RM-25** (M) Adversary, campaign and malware tracking, version 2. Depends on: R16 (#144).
- [ ] **RM-27** (M) Ticketing and chat integrations. Depends on: RM-13.
- [ ] **RM-28** (L) Phishing and e-mail import. Depends on: RM-17. Parsing runs in a sandboxed subprocess like `_pdf_worker.py`; Insight stays single-worker.
- [ ] **RM-29** (M) Finished-intelligence templates, dissemination and feedback. Depends on: none (recipient groups wait for RM-26).
- [ ] **RM-30** (M) PostgreSQL-first production profile and single-node capacity proof. Depends on: RM-12.
- [ ] **RM-31** (M) Observability. Depends on: none.
- [ ] **RM-32** (M) Tamper-evident audit and audit export. Depends on: none.
- [ ] **RM-33** (M) Independent penetration test and code review. Depends on: RM-03, RM-04, RM-08.
- [ ] **RM-34** (M) Read-only MCP for outside agents, version 2. Depends on: RM-08. Read-only: no write tools, ever.
- [ ] **RM-36** (M) Lab mode and synthetic datasets. Depends on: none.

**Later (3–6 months)**

- [ ] **RM-41** (L) Detection test harness with sample logs. Depends on: R20 (#147). Evaluation runs in a sandboxed subprocess; Insight stays single-worker.
- [ ] **RM-42** (L) External attack surface, brand and typosquat monitoring. Depends on: RM-13, RM-14.
- [ ] **RM-43** (L) Cloud, identity and SaaS threat intelligence. Depends on: RM-17, R24 (#167).
- [ ] **RM-44** (L) Sharing, version 2: TAXII write, MISP sync and ISAC onboarding. Depends on: none (per-partner groups wait for RM-26).
- [ ] **RM-45** (L) SOAR, EDR and XDR integrations, wave 2. Depends on: RM-05 (integration posture ADR), RM-13, RM-14, RM-16, RM-18. Pushes need an explicit per-destination switch; default action is detect or alert, not block.
- [ ] **RM-46** (L) Graph and analytics, version 2. Depends on: RM-30.
- [ ] **RM-48** (M) Backup and disaster recovery, version 2. Depends on: RM-30.
- [ ] **RM-49** (L) Purple-team scenarios and exercise scoring. Depends on: RM-36, RM-41.
- [ ] **RM-50** (M) Analyst onboarding paths. Depends on: RM-36.
- [ ] **RM-51** (L) Extraction corpus, phase 2, and a published benchmark. Depends on: RM-07, RM-17.
- [ ] **RM-52** (L) Detection-as-code export. Depends on: R20 (#147), RM-41.
- [ ] **RM-53** (M) Leadership reporting and program metrics. Depends on: RM-16, RM-21, RM-24, RM-29.
- [ ] **RM-54** (M) Sandbox and malware-analysis report import. Depends on: RM-13.
- [ ] **RM-55** (L) Air-gapped and disconnected build. Depends on: RM-13.
- [ ] **RM-56** (M) Editions and open-core boundary. Depends on: none.

**Future (6–12+ months)**

- [ ] **RM-61** (L) Federated sharing between Insight instances. Depends on: RM-44 (per-partner groups wait for RM-26).
- [ ] **RM-62** (M) Support, long-term support and services. Depends on: RM-56.
- [ ] **RM-63** (L) Connector and content marketplace. Depends on: RM-13, RM-52.

**Deferred until Insight is multi-user** (single user for now, 8 December 2026; deferred, not retired)

- [ ] **RM-26** (L) Recipient groups and per-user TLP ceilings. Depends on: none.
- [ ] **RM-57** (L) SAML 2.0 and SCIM provisioning. Depends on: RM-26.
- [ ] **RM-58** (XL) Multi-tenancy for MSSPs and federations. Depends on: RM-26, RM-30.
- [ ] **RM-59** (XL) FedRAMP, CMMC and NIST 800-53 readiness. Depends on: RM-32, RM-33, RM-48, RM-55, RM-57.

## Workspace enhancement: daily and weekly editions (unreleased)

Intel Brief opens with daily and weekly digests of the broader collected threat landscape. The leading
theme comes from the reports; CISA exploitation and ransomware facts and dated EPSS forecasts stay separate
context. Explicit publication saves immutable TLP:CLEAR editions with archives and live source-visibility
checks. Daily and weekly calendars are opt-in, use the existing job runner and start off.
**Explore intelligence** keeps the seven- and 30-day overview and focused subject briefs.
Technical feed findings share the main story list, with up to five distinct, cited cards and local checks.
The [story policy](docs/adr/0051-technical-digest-stories.md) keeps journalism excluded and preserves old editions.
The [weekly synthesis](docs/adr/0052-weekly-landscape-synthesis.md) uses the full eligible seven-day set,
with up to three evidence-linked themes and comparison limits, while daily leads remain specific.
[Behavior and limits](docs/EXECUTIVE_BRIEF.md) · [ADR 0047](docs/adr/0047-published-digests.md).

This is a workspace enhancement with migration `0034`, not an additional TIP milestone or deployment
acceptance. TIP 0.1 remains a separate, unchecked operational task. It adds no digest email or webhook delivery.

## Workspace enhancements in 1.0.0

The unreleased navigation merger brings report review and evidence exploration into **Investigate**,
with a new-report review filter and return-to-results navigation
([ADR 0050](docs/adr/0050-unified-investigate-workspace.md)). It preserves report links, review permissions
and the separate Threat Hunt builder; it requires no migration and completes no additional TIP milestone.

The unreleased actor-guide enhancement adds up to six telemetry-family playbooks, four-platform query
examples and a Security Onion analyst workflow ([ADR 0049](docs/adr/0049-actionable-actor-hunts.md)).
It improves plans and exports; it does not add telemetry execution or complete another TIP milestone.

[ADR 0041](docs/adr/0041-guided-threat-hunt-workspace.md) adds a clearer Intel Brief, an on-demand
[Threat Hunt guide builder](docs/THREAT_HUNT.md), and plain-language sharing audiences. It brings existing
packages and saved intelligence reports into Threat Hunt and keeps requirements in advanced Settings.
This is an enhancement to the existing intelligence workflow, not completion of another TIP milestone.
It adds no telemetry execution, automatic attribution, AI writing or schema migration.

1.0.0 also adds **Sector / Industry** focus to Intel Brief and makes **Last 30 days** the
workspace default. Sector mentions and explicit group links state why reports match, separately from
catalog targeting history ([ADR 0044](docs/adr/0044-sector-intel-briefs.md)).
Threat Hunt offers the same categories for downloadable guides and saved draft packages
([ADR 0045](docs/adr/0045-sector-threat-hunt-guides.md)).
Every built guide now offers PDF and Markdown files, including public TLP:CLEAR guides, while package
saving and API access retain their permissions ([ADR 0048](docs/adr/0048-public-hunt-guide-downloads.md)).

## 0.7.0: hardened, with complete vulnerability intelligence

Close the security findings first, then make the vulnerability workflow complete. Intelligence work comes first
where the operator asked for it: ATT&CK techniques were brought forward from 0.9.0.

- [x] **TIP 2.3 ATT&CK techniques** ([ADR 0019](docs/adr/0019-attack-techniques.md)): the bundled Enterprise
      catalog, tags from technique IDs written in reports, analyst tags and removals kept across revisions, the
      **ATT&CK techniques** tab with report pivots, a Navigator layer export and the API. Mobile and ICS
      catalogs arrive in 1.0.0, with domain selection, offline browsing
      and matching Navigator exports ([ADR 0042](docs/adr/0042-mobile-and-ics-attack-catalogs.md)).
- [x] **Threat landscape** ([ADR 0020](docs/adr/0020-threat-landscape.md)), at the operator's request: a
      plain-English executive summary of what is trending against the weeks before, why it matters and what to
      check, attacker behaviour by tactic, TLP-marked and downloadable as a briefing. Next: analyst-defined
      themes, and KEV ransomware use (TIP 1.1) and EPSS (TIP 1.2) in it.
- [x] **TIP 1.4 Alerts** (#15, [ADR 0022](docs/adr/0022-alerts.md)), brought forward from 0.8.0: watch-term
      matches and new KEV entries to chat webhooks, signed JSON webhooks or e-mail, once each, within each
      destination's TLP limit. CLI management is available with `insight notify`. The unreleased daily and
      weekly workspace editions above are separate from alert delivery.
- [x] **Threat-research sources** ([ADR 0021](docs/adr/0021-threat-research-sources.md)): Cisco Talos,
      Microsoft Threat Intelligence, The DFIR Report, ESET, Kaspersky Securelist and The Record, off until
      switched on, with per-source reuse rules (review J3, brought forward from 0.8.0).
- [ ] **TIP 0.1 Verify every public deployment.** Private instances redirect anonymous visitors to `/login`;
      instances with the [public view](docs/RUNBOOK.md#public-view) expose only read-only TLP:CLEAR content.
      Anonymous API access stays refused in either mode. Check the released image, secure cookies, allowed
      hosts, trusted proxies, sign-in, role permissions, migration and recovery. Keep deployment evidence
      outside this public repository; the checklist remains open until acceptance is complete.
- [x] **TIP 0.2 Fix stale session and scheduling documentation.** README and ARCHITECTURE now describe stored
      sessions, opt-in schedules and the job runner.
- [x] **TIP 0.3 Safer public-deploy defaults.** Stronger start-up warnings when Insight is internet-facing, and an
      optional `INSIGHT_REQUIRE_HARDENED=1` that refuses to start without secure cookies and MFA.
- [x] **TIP 0.4 Pin connector connections to the checked DNS addresses,** closing the DNS-rebinding gap (code
      review L1): source syncs, CVE lookups and alert webhooks connect to the address they checked.
- [x] **TIP 0.5** `/health` reports liveness. Signed-in users can read the version from `/api/session`.
- [x] **TIP 0.6 Encrypt the TOTP secret at rest.** Revision `0017` migrates existing pairings. [Upgrade and recovery](docs/RUNBOOK.md#sign-in-second-factor-mfa)
- [x] **Review B2 Throttles into one place** ([ADR 0023](docs/adr/0023-automatic-cve-lookups.md)): one throttle
      per provider in `insight.lookups`, shared by the API, the workspace and the automatic lookups. (The sync
      lock already lived in one place.)
- [x] **TIP 1.1 Complete KEV fields:** known ransomware use, vulnerability name, notes and CWEs (with TIP
      1.3, [ADR 0024](docs/adr/0024-prioritised-cves.md)), and a documented inbox policy for older entries
      ([RUNBOOK section 8](docs/RUNBOOK.md#8-sources-enrichment-and-their-failures)).
- [x] **TIP 1.2 Automatic NVD and EPSS lookups** ([ADR 0023](docs/adr/0023-automatic-cve-lookups.md)): off until
      switched on per provider; CVEs from TLP:CLEAR and GREEN reports, newest first, through the job queue;
      optional `INSIGHT_NVD_API_KEY`. With review C2: a parsed score per CVE in the reader, the dialog and
      `GET /api/cves/{cve}/scores`.
- [x] **TIP 1.3 The brief and a prioritised CVE view use them** ([ADR 0024](docs/adr/0024-prioritised-cves.md)):
      ransomware-used KEV entries first, NVD CVSS next to CSAF scores, EPSS with a plain-language caveat; the
      *Prioritised CVEs* tab and `GET /api/cves` rank by stated rules and say why.

## 0.8.0: alerts and more feeds

- [x] [#15](https://github.com/andrewjscott88/insight/issues/15) **TIP 1.4 Notifications (M4):** done in 0.7.0
      (above). Destinations are managed in the workspace or with `insight notify`.
- [x] **Review J3 Per-source redistribution rules** (public, or metadata only), applied by the report and IOC
      exports ([ADR 0021](docs/adr/0021-threat-research-sources.md)); STIX and MISP must apply them too.
- [x] **TIP 1.5 abuse.ch connectors:** URLhaus, ThreatFox and MalwareBazaar (indicators and metadata only, never
      samples; keys from the environment).
- [x] **TIP 1.6 AlienVault OTX pulses** with the operator's own key. Imports subscribed public CLEAR/WHITE
      pulses and their supported indicators. [Operator guide](docs/RUNBOOK.md#8-sources-enrichment-and-their-failures).
- [x] **Review D2 CIDR indicator kind:** IPv4 and IPv6 network ranges in report review, search and IOC export.
- [x] **Review D2 E-mail indicator kind:** review and find full addresses across reports, with a personal-data warning on each address.
- [x] [#9](https://github.com/andrewjscott88/insight/issues/9) **TIP 1.7 Extraction quality (M1), 0.8.0:**
      three attributed government advisory excerpts, four labelled syntax cases, bracketed HTTP(S) schemes,
      word-form e-mail separators, and an updated [benchmark](docs/EXTRACTION.md#measuring-quality).
      Corpus expansion is ongoing.

## 0.9.0: speaks STIX, ATT&CK and MISP

- [x] [#12](https://github.com/andrewjscott88/insight/issues/12) **TIP 2.1 STIX 2.1 export (M5),** validated on
      every export with publisher and retention checks. The offline round-trip test covers report IDs, values, handling and technique links.
- [x] **TIP 2.2 STIX 2.1 import** from a local file, CLI or API, with atomic imports, publisher restrictions,
      TLP raising and instance/key limits. [Import guide](docs/API.md#post-apiimportstix)
- [x] **TIP 2.3 ATT&CK techniques.** STIX Reports link to the catalog techniques tagged on each included
      report revision. Each exported `attack-pattern` carries that report's sharing label and MITRE technique ID.
- [x] **TIP 2.9 Network sensor export:** download Suricata or Snort 3 alert rules for the reviewed
      IP or domain blocklist. [Sensor rule formats](docs/IOC_EXPORT.md#network-sensor-rules).
- [x] **TIP 2.4 MISP export and import,** host CLI for event files and trusted MISP instances. [Guide](docs/MISP.md)

## 1.0: context around the indicators

- [x] **TIP 2.5 Actors and campaigns.** Analysts create records and explicitly link them to reports,
      indicators and ATT&CK techniques. STIX exports include the selected, visible links.
- [x] **TIP 2.10 Industry threat profiles and actor threat guides** (requested by Andrew, 2026-11-21): pick an
      industry and see the top ten threat groups known to target it, each with its evidence; open one and export
      a threat guide (aliases, targets, ATT&CK techniques and Navigator layer, tools, mitigations, your reports
      that name it, sources, TLP). The guide includes **threat hunt information** so analysts can start a hunt
      from it: hypotheses per technique with the data sources to search, an indicator sweep list from your
      reports, linked Sigma/YARA rules, and a hunt record. Needs a bundled threat-group library (ATT&CK groups
      plus sourced industry data); builds on TIP 2.3, 2.5 and 2.7.
      *Done:* [docs/THREAT_GUIDES.md](docs/THREAT_GUIDES.md), [ADR 0025](docs/adr/0025-threat-guides.md).
- [x] **TIP 2.7 YARA and Sigma rules as linked artifacts** (carried and exported, never executed).
      *Done:* attach rules to reports, actors, techniques, CVEs and malware families. Download
      the rule and its handling manifest together. [Rule files](docs/THREAT_GUIDES.md#rules)
- [x] **TIP 2.6 Optional GreyNoise enrichment** for IP addresses (operator key; never a verdict by itself).
- [x] [#13](https://github.com/andrewjscott88/insight/issues/13) **TIP 2.8 PDF report ingestion,** keeping the
      file's hash as evidence.

### Also required for 1.0: an intelligence program (Andrew, 2026-11-22)

1.0 ships when all eight items below are complete. Insight owns the intelligence cycle and feeds hunt and response
tools over TAXII and STIX; sightings and requests for information come back
([plan](docs/ROADMAP-TIP.md#phase-4--an-intelligence-program-planned-22-november-2026)).

- [x] **TIP 4.1 Intelligence requirements and requests for information,** with RFI intake for hunt tools
      (`read-rfi` keys). *Done:* [ADR 0032](docs/adr/0032-intelligence-requirements.md).
- [x] **TIP 4.2 Confidence, source reliability and sightings,** with a sightings API. *Done:*
      [ADR 0033](docs/adr/0033-confidence-and-source-reliability.md), [ADR 0035](docs/adr/0035-sightings.md).
- [x] **TIP 4.3 Hunt packages over TAXII:** Sigma, YARA and network rules as STIX indicators with their context.
      *Done:* [ADR 0034](docs/adr/0034-hunt-packages.md).
- [x] **TIP 4.4 Finished intelligence products,** replacing incident-style cases: judgements, gaps, versions,
      and PDF, Markdown and STIX exports. *Done:* [ADR 0036](docs/adr/0036-intelligence-products.md).
- [x] **TIP 4.5 Operator-defined sources.** Add RSS feeds, Atom feeds and TAXII 2.1 collections in Settings.
      Each has its own switch, schedule, TLP floor and publisher reuse policy. [ADR 0040](docs/adr/0040-operator-defined-sources.md)
- [x] **TIP 4.6 Infrastructure pivots.** Reviewed indicators support approved RDAP, RIPEstat, certificate
  transparency and credentialed CIRCL passive DNS lookups, with dated graph context. [ADR 0037](docs/adr/0037-infrastructure-pivots.md).
- [x] **TIP 4.7 Adversary library imports.** The pinned catalog includes ATT&CK software and sourced MISP
      aliases. Analysts can link software to reports, actors and campaigns, and share those decisions through
      STIX and TAXII. Actor timelines and software Navigator layers are available in threat guides.
      [ADR 0038](docs/adr/0038-adversary-library.md).
- [x] **TIP 4.8 Read-only MCP endpoint.** Eight read tools apply API-key sharing ceilings and publisher
      restrictions. [MCP guide](docs/MCP.md), [ADR 0039](docs/adr/0039-read-only-mcp.md).

## Later

- [x] **TIP 3.1 Read-only TAXII 2.1 server** over the STIX export: one *Reviewed indicators* collection for
      API keys, stable IDs, `added_after` polling ([ADR 0026](docs/adr/0026-taxii-server.md), [guide](docs/TAXII.md)).
- [x] [#17](https://github.com/andrewjscott88/insight/issues/17) **TIP 3.2 Ranked search and a graph view.** BM25-style ranking
      identical on SQLite and PostgreSQL, `GET /api/graph`, and a keyboard-friendly link map
      ([ADR 0027](docs/adr/0027-ranked-search-and-link-graph.md)).
- [x] **TIP 3.3 Exploit-availability signals,** metadata only: report signals and optional VulnCheck KEV
      ([ADR 0028](docs/adr/0028-exploit-availability.md)).
- [x] [#14](https://github.com/andrewjscott88/insight/issues/14) **TIP 3.4 OIDC sign-in and roles (M3),** with an
      authenticated ZAP active scan ([ADR 0046](docs/adr/0046-sso-sign-in-and-roles.md)): roles, the
      permission matrix and `insight users` (3.4a); OIDC sign-in and Settings → People (3.4b); the read-only
      public view (3.4c); and the milestone gate against a containerised Keycloak, with the role matrix in a
      real browser and ZAP's active scan as an analyst (3.4d).
- [x] [#11](https://github.com/andrewjscott88/insight/issues/11) **PostgreSQL datetime columns and feed cursors
      (M2):** `timestamptz` on PostgreSQL, resumable OTX syncs, a tighter PostgreSQL budget
      ([ADR 0030](docs/adr/0030-postgres-timestamps-and-feed-cursors.md)).
- [x] **TIP 3.8 Lightweight case management** ([ADR 0029](docs/adr/0029-cases.md)).
- [x] **TIP 3.7 Optional Shodan and Censys enrichment** with operator credentials. Shodan follows
      [ADR 0031](docs/adr/0031-shodan.md). Censys Platform host lookups arrive in 1.0.0,
      with per-lookup approval, private access and metadata-only caching
      ([ADR 0043](docs/adr/0043-censys-platform-enrichment.md)).


**Out of scope on purpose:** cloning CrowdStrike, Mandiant or Recorded Future collection, a malware sandbox,
automated adversary attribution, and any always-on cloud AI.

**Taken off the roadmap (26 November 2026, maintainer's decision):** TIP 3.5, multi-worker deployments
(Insight runs as one worker; rate limits and sign-in throttles stay in that process), and TIP 3.6, opt-in LLM
proposals (Insight writes nothing with a model;
[docs/LLM_EXTENSION.md](docs/LLM_EXTENSION.md) records the standing constraint).

**Reaffirmed (8 December 2026, maintainer's decision):** Insight stays single-worker and has no AI. Outside agents,
such as Shift, may read Insight only through the read-only MCP endpoint ([ADR 0039](docs/adr/0039-read-only-mcp.md));
MCP gains no write tools. [ADR 0058](docs/adr/0058-integration-posture.md) records the separate integration
posture and future scoped REST result intake. Nothing on this roadmap may contradict these constraints.

## Done

### 0.6.0 (20 November 2026)

- [x] [#10](https://github.com/andrewjscott88/insight/issues/10) **Scheduled source syncs,** opt-in
      ([ADR 0018](docs/adr/0018-opt-in-scheduled-syncs.md)).
- [x] Verdicts, warning flags and a safe blocklist; report deletion; sign-in sessions stored in the database with
      **Sign out everywhere**; CISA CSAF advisories; the intel brief; a lighter pipeline with one tag per release.
      Details in the [CHANGELOG](CHANGELOG.md).

### 0.5.0

- [x] [#4](https://github.com/andrewjscott88/insight/issues/4) **Pin GitHub Actions to commit SHAs and the base
      image to a digest.**
- [x] [#5](https://github.com/andrewjscott88/insight/issues/5) **Get the `v0.5.0-rc.1` milestone gate green.**
- [x] [#6](https://github.com/andrewjscott88/insight/issues/6) **Commit the 0.5.0 upgrade fixture,** update
      `docs/VALIDATION.md` and tag `v0.5.0`.
- [x] [#7](https://github.com/andrewjscott88/insight/issues/7) **Repository settings:** branch protection, a
      `release` environment with a required reviewer, GHCR image visibility.
- [x] [#8](https://github.com/andrewjscott88/insight/issues/8) **Fix:** a refused CVE-enrichment request no longer
      starts the enrichment window.
