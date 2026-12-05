# Roadmap

Planned work for Insight, release by release. The goal: a self-hosted workbench that matches premium threat
intelligence platforms (TIPs) in **workflow and interoperability**, without cloning the telemetry, incident
response and dark-web collection they sell.

- **TIP n.n** refers to a section of [docs/ROADMAP-TIP.md](docs/ROADMAP-TIP.md), the detailed plan: what to
  build, why, which modules to touch, new tables and routes, sources, effort and acceptance criteria.
- **Review Xn** refers to the 0.5.0 architecture review (B2 policy in services, C2 CVE scores, D2 indicator kinds,
  J3 redistribution rules).
- **#n** links the GitHub issue where one exists.

Background: [docs/CI_CD.md](docs/CI_CD.md) (pipeline), [docs/VALIDATION.md](docs/VALIDATION.md) (what is not yet
verified) and the README's "Scope and known limits".

## Workspace enhancement: agent-ready hunt guides, all guide kinds (proposed)

Proposed, not scheduled. Roadmap v2 from an evaluation of the hunt-guide path of PR #137 (merged as 3ec562a):
make **every** hunt guide great, not only Salt Typhoon. Tracking issue [#154](https://github.com/andrewjscott88/insight/issues/154);
43 items in seven phases, each with its own issue, size (S up to 2 days, M up to 1 week, L over 1 week), dependencies
and acceptance criteria. Baseline (2026-12-04): 124 of 178 groups get at least one playbook and 54 get none, but the
playbooks are eight Windows templates covering 5.5% of group-technique pairs; no hunt is tiered; seven of nine guide
kinds have no queries. Targets after P3: silver or gold hunts for 95% of groups, at least half of printed hunts gold,
a CI quality gate (R03) that blocks regressions. The proposal is a machine-readable `insight-hunt-guide-2` document
(hypotheses, data requirements, Sigma/SPL/KQL/ES|QL, outcome rules, silver/gold tiers, STIX and Shift mapping) so a
human-approved, read-only agent can run hunts, plus environment tailoring from a metadata-only telemetry inventory.
[ADR 0049](docs/adr/0049-actionable-actor-hunts.md) (no runtime model content) stays in force. Nothing here adds
telemetry execution inside Insight.

**P0 Measure**

- [ ] [#156](https://github.com/andrewjscott88/insight/issues/156) **R01** (S) Guide census script for every kind. Depends on: none.
- [ ] [#157](https://github.com/andrewjscott88/insight/issues/157) **R02** (S) Guide Quality Score (GQS) defined and computed. Depends on: R01.
- [ ] [#158](https://github.com/andrewjscott88/insight/issues/158) **R03** (S) CI regression gate on guide quality. Depends on: R01, R02.
- [ ] [#159](https://github.com/andrewjscott88/insight/issues/159) **R04** (S) Golden archetype fixtures. Depends on: R01.
- [ ] [#160](https://github.com/andrewjscott88/insight/issues/160) **R05** (S) Archetype labels as data, not name heuristics. Depends on: none.

**P1 Quick wins**

- [ ] [#138](https://github.com/andrewjscott88/insight/issues/138) **R06** (S) One planning pipeline: restore behaviours and logs on actor guides. Depends on: none.
- [ ] [#139](https://github.com/andrewjscott88/insight/issues/139) **R07** (S) Conditional overview and one epistemics block. Depends on: none.
- [ ] [#140](https://github.com/andrewjscott88/insight/issues/140) **R08** (M) Evidence-first technique ranking for every kind. Depends on: R06.
- [ ] [#141](https://github.com/andrewjscott88/insight/issues/141) **R09** (S) Why block from catalog data already loaded. Depends on: none.
- [ ] [#149](https://github.com/andrewjscott88/insight/issues/149) **R10** (S) Catalog references as unlinked public sources. Depends on: R09.
- [ ] [#161](https://github.com/andrewjscott88/insight/issues/161) **R11** (M) Industry guides ranked by evidence, not by alphabet. Depends on: R08.
- [ ] [#162](https://github.com/andrewjscott88/insight/issues/162) **R12** (S) Fill the six empty themes. Depends on: none.
- [ ] [#163](https://github.com/andrewjscott88/insight/issues/163) **R13** (S) Explicit empty-catalog state and software fallback. Depends on: none.
- [ ] [#142](https://github.com/andrewjscott88/insight/issues/142) **R14** (S) Markdown and defang hygiene. Depends on: none.
- [ ] [#143](https://github.com/andrewjscott88/insight/issues/143) **R15** (S) Guide identity and frozen downloads. Depends on: none.
- [ ] [#144](https://github.com/andrewjscott88/insight/issues/144) **R16** (M) Alias candidates with overlap relation. Depends on: none.

**P2 Foundations**

- [ ] [#145](https://github.com/andrewjscott88/insight/issues/145) **R17** (L) insight-hunt-guide-2 typed model and JSON Schema. Depends on: R15.
- [ ] [#146](https://github.com/andrewjscott88/insight/issues/146) **R18** (M) Template catalog as data files. Depends on: R17.
- [ ] [#164](https://github.com/andrewjscott88/insight/issues/164) **R19** (M) Selection by data component and telemetry family. Depends on: R18.
- [ ] [#147](https://github.com/andrewjscott88/insight/issues/147) **R20** (M) Sigma to SPL, KQL, EQL and ES|QL conversion. Depends on: R18.
- [ ] [#148](https://github.com/andrewjscott88/insight/issues/148) **R21** (L) Verification harness and silver/gold tiers. Depends on: R18, R20.
- [ ] [#165](https://github.com/andrewjscott88/insight/issues/165) **R22** (M) ADR 0007 precision-first rules for guide indicators. Depends on: R17.

**P3 Template families**

- [ ] [#166](https://github.com/andrewjscott88/insight/issues/166) **R23** (M) Ransomware and eCrime family. Depends on: R19, R21.
- [ ] [#167](https://github.com/andrewjscott88/insight/issues/167) **R24** (M) Identity and cloud control-plane family. Depends on: R19, R21.
- [ ] [#168](https://github.com/andrewjscott88/insight/issues/168) **R25** (L) ICS family with T0xxx techniques. Depends on: R19, R21. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59).
- [ ] [#169](https://github.com/andrewjscott88/insight/issues/169) **R26** (M) Edge and network-device family. Depends on: R19, R21. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59).
- [ ] [#170](https://github.com/andrewjscott88/insight/issues/170) **R27** (M) Linux, ESXi, macOS and container host family. Depends on: R19, R21.
- [ ] [#171](https://github.com/andrewjscott88/insight/issues/171) **R28** (M) Endpoint APT and living-off-the-land expansion. Depends on: R19, R21.
- [ ] [#172](https://github.com/andrewjscott88/insight/issues/172) **R29** (M) Hunts for theme, industry, software and subject guides. Depends on: R19.

**P4 Tailoring and feedback**

- [ ] [#173](https://github.com/andrewjscott88/insight/issues/173) **R30** (L) Telemetry inventory model. Depends on: R17.
- [ ] [#174](https://github.com/andrewjscott88/insight/issues/174) **R31** (M) Can't-run flags per hunt. Depends on: R30, R18.
- [ ] [#175](https://github.com/andrewjscott88/insight/issues/175) **R32** (L) Exposure-aware ranking. Depends on: R30, R08.
- [ ] [#150](https://github.com/andrewjscott88/insight/issues/150) **R33** (L) Hunt results contract and endpoint. Depends on: R17.
- [ ] [#176](https://github.com/andrewjscott88/insight/issues/176) **R34** (M) Outcome-weighted ranking. Depends on: R33, R32.
- [ ] [#177](https://github.com/andrewjscott88/insight/issues/177) **R35** (S) Template feedback and auto-demotion. Depends on: R33, R21.

**P5 Analyst UX**

- [ ] [#178](https://github.com/andrewjscott88/insight/issues/178) **R36** (M) Environment-aware builder. Depends on: R31.
- [ ] [#179](https://github.com/andrewjscott88/insight/issues/179) **R37** (S) Coverage panel. Depends on: R08.
- [ ] [#180](https://github.com/andrewjscott88/insight/issues/180) **R38** (M) Hunt run workspace. Depends on: R33.
- [ ] [#181](https://github.com/andrewjscott88/insight/issues/181) **R39** (M) Structured packages from guides. Depends on: R17.
- [ ] [#182](https://github.com/andrewjscott88/insight/issues/182) **R40** (S) Guide diff and what changed since. Depends on: R15.

**P6 Agents and exchange**

- [ ] [#152](https://github.com/andrewjscott88/insight/issues/152) **R41** (M) STIX and TAXII carry runnable hunts. Depends on: R17, R21.
- [ ] [#151](https://github.com/andrewjscott88/insight/issues/151) **R42** (L) Shift-Harness export. Depends on: R17, R21, R33. Shift side: [Shift-Harness#59](https://github.com/andrewjscott88/Shift-Harness/issues/59).
- [ ] [#153](https://github.com/andrewjscott88/insight/issues/153) **R43** (L) Propose-only currency agent. Depends on: R21, R10. **Blocked:** conflicts with the 26 November decision taking LLM proposals (TIP 3.6) off the roadmap and with ADR 0049; needs a maintainer decision first.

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
  R21 --> R43
  R10 --> R43
```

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

The unreleased actor-guide enhancement adds up to four evidence-backed playbooks, four-platform query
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
proposals (Insight writes nothing with a model; [docs/LLM_EXTENSION.md](docs/LLM_EXTENSION.md) stays as the
boundary any future work would have to meet).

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
