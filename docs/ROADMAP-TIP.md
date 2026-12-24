# Toward a premium TIP: the detailed plan

**Audience:** the maintainer (solo developer, SOC / blue team).
**Baseline:** Insight 0.6.0, public repo [andrewjscott88/insight](https://github.com/andrewjscott88/insight), reviewed 21 November 2026. Line references are as of 0.6.0; re-check them before treating any as a patch.
**Release order:** [ROADMAP.md](../ROADMAP.md) puts these items into releases, together with the remaining items of the 0.5.0 review.
**Scope:** Make Insight as effective as possible for a self-hosted, single-operator (and later small-team) workbench, and *comparable in workflow and interop* to premium TIPs. This does **not** mean reproducing CrowdStrike, Mandiant, or Recorded Future collection. Those products sell sensor telemetry, incident-response caseloads, and human/dark-web reporting that a solo developer cannot and should not try to clone.

Existing project issues are cited where they already exist (`ROADMAP.md`). Scheduled source syncs (`ROADMAP.md` #10) are **already implemented** in 0.6.0 (`src/insight/jobs.py`, ADR 0018); do not rebuild them. Sessions are already stored in the database (0.6.0, migration `0008`). No vendor list prices are included; premium TIPs are quote-based.

---

## Workspace enhancement under review

The unreleased **Investigate** workspace now includes Reports, Threat groups, Vulnerabilities, Indicators
and Techniques. Reviewers can filter new, current reports; evidence pivots return to their original results.
Existing report links, read-only roles, note drafts and hunt handoffs remain in place
([ADR 0050](adr/0050-unified-investigate-workspace.md)). This navigation change adds no migration or TIP milestone.

The unreleased actor-playbook enhancement supplies concrete, evidence-backed hunt steps and examples for
Defender, Splunk, Elastic and Security Onion, preserved in both guide exports
([ADR 0049](adr/0049-actionable-actor-hunts.md)). It adds no telemetry execution or new TIP milestone.

- [x] **R18** ([#146](https://github.com/andrewjscott88/insight/issues/146)):
  the [packaged template catalog](HUNT_TEMPLATES.md) replaces Python literals with eight validated data
  records while retaining all 32 query texts and the existing `HuntTemplate`/`GuideQuery` boundary.
  Each declares pinned ATT&CK components, platforms, a telemetry family, backend overrides, a Sigma
  source draft and synthetic fixture expectations. R20 converts all eight drafts. R21 checks 27 fixture
  expectations against the drafts. Neither establishes that a backend query runs in a specific environment.
  [ADR 0078](adr/0078-data-driven-hunt-templates.md).
- [x] **R19** ([#164](https://github.com/andrewjscott88/insight/issues/164)):
  [component-aware selection](THREAT_HUNT.md#actor-playbooks) keeps one fixed playbook per telemetry family,
  up to six. Exact and immediate parent/sub-technique matching needs pinned detection witnesses for all
  required components and platforms. Typed provenance keeps actual subject methods distinct from template
  methods, and coverage separates exact from inferred examples. No query gains a verification tier.
  [ADR 0082](adr/0082-component-and-telemetry-selection.md).
- [x] **R20** ([#147](https://github.com/andrewjscott88/insight/issues/147)):
  [build-time conversion](HUNT_TEMPLATES.md#build-time-sigma-conversion-r20) runs pinned pySigma 1.5.1
  backends (Kusto/Defender XDR, Splunk CIM, Elastic EQL and ES|QL with ECS) over the eight drafts in a
  separate hash-locked toolchain. 31 of 32 conversions succeed; one is recorded as unsupported. Packaged
  output is canonical and byte-stable, a CI job regenerates it, and a pinned diff test keeps all 32 reviewed
  overrides as the printed queries. RM-20's stored report rules, more backends and real-engine validation
  remain open; R21 owns tiers. [ADR 0086](adr/0086-build-time-sigma-conversion.md).
- [x] **R21** ([#148](https://github.com/andrewjscott88/insight/issues/148)):
  [verification tiers](HUNT_TEMPLATES.md#verification-tiers-r21) per template. Silver needs closed-subset
  syntax and field checks against pinned Defender, Splunk CIM, Sysmon and ECS profiles. Gold also needs a
  Sigma-subset fixture emulator pass and a named reviewer. Typed promote, demote and reverify events form an
  append-only, hash-chained log bound to evidence hashes, enforced in CI. Only silver and gold print. All eight
  templates are silver and eligible for gold. Exports label examples unverified. The census counts
  printed hunts by tier. R02 checks the evidence for each printed query before awarding credit.
  [ADR 0087](adr/0087-hunt-verification-tiers.md).
- [x] **R22** ([#165](https://github.com/andrewjscott88/insight/issues/165)):
  [precision-first guide indicators](THREAT_HUNT.md#precision-first-indicators-r22) use current accepted
  observations, explicit report-local source exclusions and guide-specific reference-host checks.
  Added-date windows and unknown activity dates remain distinct. Daily ADR 0033 half-life weights mark
  otherwise eligible stale values as retro-hunt only; current hashes and saved comparisons retain those
  facts. Existing expiry and TLP controls remain. [ADR 0084](adr/0084-precision-first-guide-indicators.md).
- [x] **R01** ([#156](https://github.com/andrewjscott88/insight/issues/156)): the
  [offline guide census](TESTING.md#hunt-guide-census-r01) measures every bundled catalog subject and five
  saved-evidence samples on both empty and seeded in-memory databases. It records gaps before display caps
  and preserves explicit missing-subject results. Fixed-time output is repeatable and the full census has
  a 120-second execution budget. Format 4 counts printed hunts by current R21 tier for all nine kinds and
  lists hidden templates with reasons; scoring and exports are unchanged.
- [x] **R02** ([#157](https://github.com/andrewjscott88/insight/issues/157)):
  [the Guide Quality Score](THREAT_HUNT.md#guide-quality-score-r02) (`guide-quality-evidence-2`) scores
  all six fixed weights. Verification uses R21 tiers as of the measurement date, bound to the exact
  printed queries. Relevance uses typed template matches and subject evidence. Freshness ages the
  verifying event's date. Results are per guide, kind and archetype, with explicit numerators,
  denominators, bases and reasons. Current real guides reach 90 at most because no template is gold. R03
  gates it in CI. [ADR 0088](adr/0088-evidence-guide-quality-score.md).
- [x] **R03** ([#158](https://github.com/andrewjscott88/insight/issues/158)): a
  [CI regression gate](TESTING.md#guide-quality-gate-r03) compares exact runnable-group and gold shares,
  per-kind mean GQS (0.5 tolerance) and golden template identity with a reviewed baseline on both
  databases. It runs once per CI run and in the milestone gate. Raising a metric is a one-line change;
  lowering one needs an ADR entry checked against the base branch.
  [ADR 0090](adr/0090-guide-quality-regression-gate.md).
- [ ] **R04** ([#159](https://github.com/andrewjscott88/insight/issues/159)), partial:
  [13 golden baselines](TESTING.md#golden-archetype-baselines-r04) name each actor or subject and compare
  actual family selection with a reviewed snapshot. Desired family examples remain separate and their
  gaps stay visible. Each expectation is classified as represented, partial or missing, with exact and
  inferred techniques kept apart, and each missing technique names either an unselected verified template or
  the roadmap items that must add one ([ADR 0092](adr/0092-golden-coverage-classification.md)). Losses
  fail with the case, family, template and techniques named. Of 32 expectations, 2 are represented, 1 is
  partial and 29 are missing; full coverage waits on R23–R29.
- [x] **R05** ([#160](https://github.com/andrewjscott88/insight/issues/160)):
  [static, sourced archetype labels](ACTOR_ARCHETYPES.md) cover every one of the 178 bundled groups with
  one to three tags. The census groups R01 coverage and R02 scores by these overlapping
  labels, using exact IDs and explicit unknowns. No names, report text or query-verification claims are inferred.
- [x] **R06** ([#138](https://github.com/andrewjscott88/insight/issues/138)): actor guides retain the shared
  **Behaviours to check** and **Logs and data to gather** sections, alongside their actor playbooks.
  The preview, JSON, Markdown and PDF use the same bounded plan and preserve the existing sharing limits.
- [x] **R07** ([#139](https://github.com/andrewjscott88/insight/issues/139)): all nine guide kinds use one
  four-line **Gaps and limits** block for evidence meaning, unrun checks and sharing/source rules.
  Query-language setup appears only for supported examples. Technical query limits, indicator exclusions
  and source-selection caps remain explicit ([ADR 0062](adr/0062-conditional-guide-overview-and-evidence-limits.md)).
- [x] **R08** ([#140](https://github.com/andrewjscott88/insight/issues/140)): every guide kind uses
  [evidence-first technique ranking](THREAT_HUNT.md#technique-ranking). The first twelve show tactic
  groups and reasons; extra report tags remain visible and JSON carries every ranked method and its basis.
- [x] **R09** ([#141](https://github.com/andrewjscott88/insight/issues/141)):
  [sourced actor and software context](THREAT_HUNT.md#sourced-actor-and-software-context) prints all
  bundled descriptions, source-labelled sectors, attributed campaigns and direct relationship records.
  Campaign dates remain campaign-specific, software activity dates stay unknown, and visible analyst
  corrections retain their effective handling labels. [ADR 0064](adr/0064-sourced-hunt-guide-context.md).
- [x] **R10** ([#149](https://github.com/andrewjscott88/insight/issues/149)):
  [Catalog sources](HUNT_GUIDE_SOURCES.md) shows all 528 bundled actor citations separately from imported
  report evidence. Publisher/date fields stay explicitly unknown when absent. Analysts with HUNTING
  can link an exact citation to a current visible imported report; stale access, notes, labels and audit
  attribution retain the existing controls. Source display and confirmation make no network request.
- [x] **R11** ([#161](https://github.com/andrewjscott88/insight/issues/161)):
  [sector evidence order](THREAT_HUNT.md#sector-evidence-order-r11) uses ATT&CK/MISP target claims,
  visible linked-report dates and catalog dates. Technique prevalence covers all eligible sector groups,
  with one count per catalog group ID and explicit report tags first. Telecom includes Salt Typhoon in
  its display five; finance and government print different method sets. [ADR 0075](adr/0075-sector-evidence-and-method-prevalence.md).
- [x] **R13** ([#163](https://github.com/andrewjscott88/insight/issues/163)):
  [empty-catalog actor guides](THREAT_HUNT.md#empty-actor-catalogs-and-software-derived-planning-r13)
  state the missing direct mappings first and add software-derived planning methods, source IDs and
  mapped logs. Only direct catalog software links supply this fallback. Existing actor query selection
  still uses direct group methods and current explicit report tags; software adds no query evidence.
  [ADR 0071](adr/0071-software-derived-actor-planning.md).
- [x] **R14** ([#142](https://github.com/andrewjscott88/insight/issues/142)):
  [copyable reference links and fields](THREAT_HUNT.md#copyable-references-and-fields-r14) retain their
  exact values in guide downloads. Builders mark exact reference URLs and schema identifiers;
  a fixed HTTPS host list limits the exception. Evidence remains defanged and untrusted markup stays text.

The R12 theme-guide improvement adds five source-linked ATT&CK planning methods to each of the
six sparse theme guides (zero-day, espionage, botnets, hacktivism, cryptomining and insider).
These starters do not change narrow report-to-theme matching and are not verified runnable hunts.
[Methods and evidence limits](THREAT_HUNT.md#starter-techniques-for-the-six-sparse-threat-themes-r12).

- [x] **R15** ([#143](https://github.com/andrewjscott88/insight/issues/143)): stable guide IDs and semantic
  content hashes include the schema, build and catalog edition. Downloads rebuild with current access
  and evidence, retain unchanged preview metadata, and refresh changed or expired previews for review.
  API `expected_hash` guards the same content revision. [ADR 0073](adr/0073-guide-identity-and-checked-downloads.md).

- [x] **R16** ([#144](https://github.com/andrewjscott88/insight/issues/144)):
  [reviewed name candidates](ACTOR_ALIAS_REVIEW.md) retain source clauses, references and explicit
  same-cluster/partial-overlap relations. Seven candidates cover three previously alias-empty groups.
  No pending name affects matching. Current analyst approval, handling labels and source identity are
  checked before use; rejection removes a name from matching without merging groups or changing reports.

- [x] **R17** ([#145](https://github.com/andrewjscott88/insight/issues/145)):
  [version 2 hunt documents](HUNT_GUIDE_SCHEMA.md) have typed planning fields, local evidence references
  and a generated JSON Schema. Previews and Markdown/PDF use the validated facts, including when only
  a criterion or guardrail changes. The authenticated schema route is read-only. Legacy JSON remains for
  one transition release with a representation-specific hash. Exports still label examples unverified.
  R02 scores the printed queries against R21 evidence. [ADR 0077](adr/0077-typed-hunt-guide-contract.md).

- [x] **R30** ([#173](https://github.com/andrewjscott88/insight/issues/173)) adds a metadata-only
  [inventory API and YAML import](API_GUIDE.md#telemetry-inventory). Each environment records available
  backends, products, platforms, data components, coverage, retention and owners under hunt package
  access rules. [ADR 0091](adr/0091-telemetry-inventory.md).

- [x] **R39** ([#181](https://github.com/andrewjscott88/insight/issues/181)) stores the original guide hash,
  hypotheses, exact example queries and requirements as read-only [package items](GUIDE_CHANGES.md).
  Comparisons show which fields changed. Earlier saves keep their original text and history.
  [ADR 0089](adr/0089-structured-guide-packages.md).

- [x] **R40** ([#182](https://github.com/andrewjscott88/insight/issues/182)):
  [Saved-guide comparisons](GUIDE_CHANGES.md) retain explicit reviewed baselines and show added/removed
  techniques, hunt plans, sources and indicators. Expired or moved evidence prompts another review;
  current authorization covers both complete dependency sets. No hash reconstructs a legacy preimage.
  [ADR 0080](adr/0080-saved-guide-comparisons.md).

The [guided Threat Hunt workspace](THREAT_HUNT.md), proposed in
[ADR 0041](adr/0041-guided-threat-hunt-workspace.md), brings existing evidence into bounded, on-demand
plans from nine starting kinds. It also makes Intel Brief's meaning and next steps clearer, explains TLP
audiences, moves packages and saved intelligence reports into Threat Hunt, and keeps requirements in
advanced Settings. This does not mark a new milestone complete or expand Insight into telemetry hunting.
The plans use saved metadata and fixed guidance; they make no network request, run no rule and save no
new intelligence. Existing API contracts and the milestone checklist below remain in place.

In 1.0.0, Intel Brief adds **Sector / Industry** focus and a **Last 30 days** default.
It separates catalog targeting history, reports mentioning sector terms and analyst-linked group reports.
The seven-day option remains available ([ADR 0044](adr/0044-sector-intel-briefs.md)).
The same sector categories also build Threat Hunt guides, Markdown/PDF downloads and audited draft
packages ([ADR 0045](adr/0045-sector-threat-hunt-guides.md)).
Public TLP:CLEAR guides also offer both file formats directly from the workspace, with current-access
checks and no public API access ([ADR 0048](adr/0048-public-hunt-guide-downloads.md)).

The unreleased [daily and weekly digests](EXECUTIVE_BRIEF.md) add a new opening view and immutable public
editions ([ADR 0047](adr/0047-published-digests.md), migration `0034`). Theme selection follows the broader
collected reporting and its earlier report-share baseline; CISA exploitation and ransomware records and
dated EPSS forecasts remain separate context. Publication is explicit or scheduled by an admin, with both
calendars off by default. **Explore intelligence** keeps the seven- and 30-day focused workflow. This adds
no external digest delivery, changes no API contract and closes no additional milestone, including 0.1.
The [current story policy](adr/0051-technical-digest-stories.md) combines technical feed findings and
advisories in up to five complete cards, with evidence and local checks before source statistics.
The [weekly synthesis](adr/0052-weekly-landscape-synthesis.md) adds a separate seven-day overview with up to
three evidence-linked topics. It changes no schema or schedule and closes no additional milestone.

## 1. Current state versus premium TIPs

Insight is a MIT-licensed, self-hosted workbench: NiceGUI + FastAPI + SQLAlchemy, SQLite (or PostgreSQL), four curated public connectors, deterministic indicator extraction, TLP policy, analyst verdicts, watch terms, a 7-day fact-based brief, an IOC export (`insight-ioc-v1`, **not STIX**), a blocklist API, one operator password (optional TOTP), one hashed API key, and opt-in scheduled syncs.

| Area | Insight 0.6.0 today | What premium TIPs (CrowdStrike Falcon Adversary Intelligence, Google Threat Intelligence, Recorded Future, Microsoft Defender TI) add | Realistic open-source peers (MISP, OpenCTI) |
| --- | --- | --- | --- |
| Collection | CISA KEV, CISA CSAF (25 newest), SANS ISC RSS, UK NCSC RSS; pasted reports | Proprietary telemetry, IR, dark web, human intel, malware corpora | You bring the feeds; large connector/sharing ecosystems |
| Actors / campaigns | None by design (no attribution from co-occurrence) | Actor, campaign, malware, and infrastructure profiles | Galaxies / native STIX intrusion sets and campaigns |
| ATT&CK | None | Technique mapping in product UIs and APIs | MISP galaxies; OpenCTI native attack patterns |
| IOC enrichment | Local extraction + verdicts; on-demand NVD/EPSS only | Reputation, prevalence, sandbox, risk scores | Correlation, warning lists, enrichment modules |
| Vulnerability intel | Full KEV table but incomplete fields; inbox only latest 100 KEV additions; brief "most severe" is CSAF CVSS 9+ only | KEV/EPSS/exploit context tied to actors and org exposure | You wire KEV/NVD/EPSS in; OpenCTI links vulns to adversaries |
| Sharing | Custom JSON + TLP; no STIX/TAXII/MISP | STIX APIs and/or TAXII (Google, Recorded Future, Microsoft verified) | MISP JSON + STIX 1/2; OpenCTI native STIX 2.1 + TAXII |
| Integrations | One HTTP API and `/api/iocs/blocklist` | SIEM/SOAR/EDR packs, playbooks | PyMISP, ZMQ/Kafka, 400+ OpenCTI connectors |
| Detection content | None | YARA / hunting packages / KQL (varies by vendor) | Suricata, Snort, Zeek, OpenIOC export (MISP) |
| Alerting | Watch terms highlight text only | PIR/brand monitoring, email/intel notifications | Notifications, sightings, EE PIRs |
| Search / graph | Folded literal search; entity pivots; no graph | Intel explorers and knowledge graphs | Event graphs (MISP); STIX hypergraph (OpenCTI) |
| Identity | Single operator; audit events, not tamper-evident | Enterprise IdP and roles | RBAC (MISP; OpenCTI advanced RBAC is Enterprise Edition) |
| AI | None; brief is deterministic | Gemini, Copilot, Autonomous Threat Operations, etc. | OpenCTI AI is Enterprise Edition |
| Cost / audience | Free, self-hosted, one analyst | Quote-based commercial products | Free self-hosted cores; optional paid EE/SaaS |

**Insight is already strong at:** local control, no license fee, transparent connectors, evidence-preserving extraction, raise-only TLP with instance and per-key limits, container/API hardening, and a brief that does not hallucinate.

**The gap to close first** is operational completeness (vuln fields, auto-enrichment, alerts, more free IOC feeds) and then interop (STIX, ATT&CK, MISP). Do not spend Phase 2–3 time on fake "global threat graphs."

---

## 2. Security and reliability findings (fix these first)

These were found by reading the 0.6.0 tree. They are not a pentest of the live site. File paths are under `/workspace/insight`.

### 2.1 Verify any public deployment against the repository

**Updated for 1.1.0:** the original 0.6.0 finding assumed every workspace required sign-in. The optional
read-only public view is now intentional ([ADR 0046](adr/0046-sso-sign-in-and-roles.md)). Verify the selected
access mode against the [current runbook](RUNBOOK.md#public-view):

- With public view off, `/` redirects anonymous visitors to `/login`.
- With `INSIGHT_PUBLIC_VIEW=on`, anonymous visitors read only TLP:CLEAR content. Settings, private working
  material, downloads, writes and outside lookups remain unavailable. Existing higher-labelled records
  must stay hidden from anonymous readers.
- Public view requires `INSIGHT_MAX_TLP=CLEAR` and `INSIGHT_DEV_NO_AUTH=off`. Temporary password-free
  development access is not the public deployment mode.
- API access still requires an authorized session or key. A cookie issued before sign-in does not grant
  access. Role permissions and CSRF checks apply to signed-in actions.

**What to do:** verify the released image digest and signed-in version, HTTPS and secure-cookie policy,
allowed hosts and trusted proxies, the anonymous boundary and sign-in. Check each configured role and
identity provider with approved test accounts. Rehearse the database upgrade and recovery with an isolated
backup. Keep real deployment hostnames, configuration, credentials and findings outside this repository.

### 2.2 README session documentation bug (Medium) — fixed with this plan

`README.md:74` still says Insight "has one operator password (plus optional MFA), **in-memory sessions** and rate limits: **restarting signs everyone out**."

That is wrong for sessions as of 0.6.0. Sessions live in `operator_sessions` for eight hours and **survive a restart**. Changing the password, session secret, or MFA setting ends them; "Sign out everywhere" ends them. See `src/insight/web/auth.py:96-97`, `src/insight/services/access.py:203-211, 238-243`, migration `0008_operator_sessions.py`, and the already-correct `docs/RUNBOOK.md:50` and `docs/SECURITY.md:5`.

Rate limits **are** still in-process (`src/insight/ratelimit.py`, `docs/SECURITY.md:9`), so that part of the README sentence remains true. An operator who restarts the container thinking they have revoked every session would be mistaken.

`README.md:212` is also stale: it lists "no … automated scheduling," but opt-in schedules shipped in 0.6.0 (`src/insight/jobs.py`, ADR 0018). `docs/ARCHITECTURE.md:130-132` still says sources must be run manually and that there is no durable scheduler.

### 2.3 MFA and secure-cookie defaults (Medium, for any internet-facing host)

Defaults are password-only and cookies not marked Secure:

- `INSIGHT_SECURE_COOKIES` defaults to `0` (`compose.yaml:14`, `src/insight/config.py:99, 140`).
- `INSIGHT_MFA` defaults to off (`compose.yaml:18`, `src/insight/config.py:107-109, 144`).
- The operator password is stored in plaintext in `.env` (`docs/SECURITY.md:7`).

This is acceptable for loopback use. It is not acceptable for a public hostname unless the runbook checklist is followed. `src/insight/web/app.py:99-102` already logs a reminder that MFA is off when trusted proxies are set; extend that pattern (see Phase 0.3).

### 2.4 DNS rebinding residual on connectors (Medium)

`download()` first checks that DNS answers for a curated hostname are globally routable (`src/insight/connectors.py:147-150`), then `httpx` resolves the name again (`src/insight/connectors.py:197-206`). A resolver that changes its answer in between can send the request to a non-public address. The code and docs already admit this: `connectors.py:203` and `docs/SECURITY.md:25, 45`. Redirects are disabled and `trust_env=False`, which is good, but the TOCTOU remains.

### 2.5 Unauthenticated `/health` disclosed the version (Low, resolved)

At the time of the review, the public health check included the Insight version. Phase 0.5 moved it to the signed-in session response. Docker still checks `/health` for liveness.

### 2.6 TOTP secret stored in recoverable form (Low, documented)

The review found that a database copy contained the plaintext authenticator seed. Phase 0.6 addresses this
in revision `0017`. Anyone holding both the encrypted database and the matching host secret can still
recover the seed. [Security posture](SECURITY.md)

---

## 3. How to use this roadmap

- **Phase 0** is mandatory before adding features to a public instance.
- **Phase 1** makes today's vuln-centric workflow actually complete.
- **Phase 2** is the core TIP feature set (STIX, ATT&CK, MISP, actors, detection artifacts).
- **Phase 3** is advanced (TAXII, graph, identity, LLM, optional paid enrichment APIs).

Effort: **S** (hours to a couple of days), **M** (several days to a week), **L** (more than a week, often more than one migration and UI surface). Each item lists the existing modules to touch, not a greenfield rewrite. Follow current architecture: `services/` is the only SQL layer; connectors stay on an HTTPS allowlist with size limits; do not invent actor attribution from co-occurrence (`README.md:187, 214`).

Next Alembic revision after `0008_operator_sessions.py` should be `0009_…`, generated the way `docs/ARCHITECTURE.md` and `CONTRIBUTING.md` describe, with `test_models_match_migrations` kept green.

---

## Phase 0 — Fixes (do these first)

### 0.1 Verify and lock down every public deployment

- **What to build:** An operational acceptance check for the selected access mode: private sign-in or the
  read-only public view. Correct any deployment that bypasses the configured authorization boundary.
- **Why / which TIP capability:** Basic access control. Premium TIPs assume authenticated enterprise tenants. A publicly writable inbox would undermine every later feature.
- **Implementation notes:** Follow the current [runbook](RUNBOOK.md) and [security guide](SECURITY.md).
  Confirm the application port is not publicly exposed and the TLS proxy preserves the intended boundary.
  Match the running image digest and authenticated version to the selected release. Check backup integrity,
  migration, retained records and recovery before approving an upgrade.
- **New tables or endpoints:** None required. Optional: keep `/health` unauthenticated but versionless (0.5).
- **Sources / libraries:** Existing `scripts/smoke.py` for a private test instance; the runbook's Public view
  and Staging against your identity provider procedures for those modes. Do not load demo data into a live
  instance or record its credentials in test output.
- **Effort:** S
- **Acceptance criteria:** Incognito `GET https://<public-host>/` returns 303 to `/login`, or, with the read-only public view on ([ADR 0046](adr/0046-sso-sign-in-and-roles.md)), shows the public view: anonymous visitors can read published intelligence but cannot write or reach the API. `GET /api/brief` and `POST /api/documents` without a session return 401. After sign-in, the workspace loads. `.env` has `INSIGHT_SECURE_COOKIES=1`, `INSIGHT_ALLOWED_HOSTS`, and `INSIGHT_TRUSTED_PROXIES` set correctly.

### 0.2 Fix stale session and scheduling documentation — done

Done in the change that added this plan: README and `docs/ARCHITECTURE.md` now describe stored sessions,
opt-in schedules and the job runner, and `ROADMAP.md` marks #10 done.


- **What to build:** Doc-only corrections.
- **Why:** Operators will make wrong security decisions (restart to "kick sessions," or assume schedules do not exist).
- **Implementation notes:** Rewrite `README.md:74` to match `docs/RUNBOOK.md:50`: sessions are in the database (8 hours), restarts keep the operator signed in, a new password or MFA setting signs everyone out, rate limits stay in memory, use one worker. Remove "automated scheduling" from the "not yet" list at `README.md:212`, or narrow it to "alert delivery." Update `docs/ARCHITECTURE.md:130-132` to describe opt-in schedules and the job runner. Mark `ROADMAP.md` #10 as done, with a pointer to ADR 0018.
- **New tables or endpoints:** None.
- **Sources / libraries:** None.
- **Effort:** S
- **Acceptance criteria:** A grep for "in-memory sessions" and "restarting signs everyone out" returns no current claims. `tests/unit/test_docs.py` (if it asserts README facts) is updated and green.

### 0.3 Safer public-deploy defaults and startup warnings

- **What to build:** Stronger start-up warnings (and optionally a fail-closed mode) when Insight is clearly internet-facing.
- **Why:** MFA off and non-Secure cookies are the default (`compose.yaml:14, 18`; `src/insight/config.py:99, 107-109, 140, 144`). Microsoft and other enterprise TIPs assume org identity and TLS.
- **Implementation notes:** Extend `_log_deployment_warnings` in `src/insight/web/app.py:85-109`. If `trusted_proxies` is set or `allowed_hosts` is not only loopback: warn when `secure_cookies` is false (already partially done at lines 89-90) and when `mfa` is false (already logged at 99-102). Consider refusing to start when `INSIGHT_REQUIRE_HARDENED=1` (new, default off) unless `secure_cookies` and `mfa` are on, so local `make dev` does not break. Document the flag in `.env.example` and `docs/RUNBOOK.md` section 2. Do not silently turn MFA on; pairing still requires `insight mfa setup`.
- **New tables or endpoints:** None. Optional env var `INSIGHT_REQUIRE_HARDENED`.
- **Sources / libraries:** None.
- **Effort:** S
- **Acceptance criteria:** Tests in `tests/unit/test_config.py` / `tests/api/test_app_factory.py` cover the warning and the optional fail-closed flag. Runbook "Reverse proxy" section names the flag. Loopback defaults unchanged.

### 0.4 Pin outbound connector connections to the checked DNS addresses

- **What to build:** Close the DNS-rebinding TOCTOU in `download()`.
- **Why:** Matches the residual risk already documented in `docs/SECURITY.md:25`. Premium vendors are not the point here; this is baseline connector hygiene before adding more feeds in Phase 1.
- **Implementation notes:** In `src/insight/connectors.py`, keep `_assert_public` (`147-150`) but use the resolved addresses for the actual connection (custom `httpx` transport or a connection hook): connect to the verified public IP, set TLS SNI / certificate hostname to the original name, and send the original `Host` header. Re-run the public-IP check if a fallback address is used. Keep `follow_redirects=False`, `trust_env=False`, HTTPS-only, allowlisted hosts, and the 8 MB cap (`MAX_BYTES`, `ALLOWED_HOSTS`). Update the comment at line 203 and `docs/SECURITY.md:25` to describe what is now pinned and what still needs an egress firewall (you cannot defeat a malicious public host that you intentionally allowlisted).
- **New tables or endpoints:** None.
- **Sources / libraries:** Existing `httpx`.
- **Effort:** M
- **Acceptance criteria:** Unit tests in `tests/unit/test_download.py` (or equivalent) show that a hostname whose first resolution is public and whose second is private is not contacted on the private address. Existing connector tests stay green. Live tests (`tests/live/test_sources_live.py`) still pass when enabled.

### 0.5 Stop advertising the version on unauthenticated `/health`

- **What to build:** Split liveness from version disclosure.
- **Why:** Low-severity information disclosure (`src/insight/web/routes/pages.py:25-27`).
- **Implementation:** `GET /health` returns only `{"status": "ok"}`. After sign-in, `GET /api/session` returns the running Insight version alongside the CSRF token. Docker continues to check `/health`.
- **Sources / libraries:** None.
- **Effort:** S
- **Acceptance criteria:** Unauthenticated `/health` has no version string. Authenticated clients can still read `0.6.0` (or later). Container healthcheck stays green. `tests/api` updated.

### 0.6 Encrypt the TOTP secret at rest

Revision `0017` encrypts existing authenticator seeds with AES-256-GCM. Insight derives the encryption key
from `INSIGHT_SESSION_SECRET` using HKDF-SHA256, and the host CLI encrypts new pairings the same way.
Migrated pairings retain their last accepted time step. The host CLI supports replacing a pairing when the
session secret is deliberately changed. [Upgrade, backup and recovery](RUNBOOK.md#sign-in-second-factor-mfa)

---

## Phase 1 — Quick wins (complete the current product)

### 1.1 Complete KEV catalog fields and inbox policy

- **What to build:** Persist the KEV fields Insight currently drops, and make the inbox policy explicit so historical KEV CVEs are usable.
- **Why / which TIP capability:** Vulnerability intelligence. Recorded Future uses KEV membership in risk rules and adds exploit context; Insight already upserts the catalog into `kev_records` but ignores `knownRansomwareCampaignUse`, `vulnerabilityName`, `notes`, and `cwes` (`src/insight/connectors.py:59-66, 504-532`; `src/insight/models.py:146-154`). Inbox documents are only the latest 100 by `dateAdded` (`KEV_INBOX_LIMIT`, lines 36 and 534). The brief and IOC KEV view therefore cannot say "used in ransomware campaigns."
- **Implementation notes:** Extend `KEV_STRING_FIELDS` and `KEVRecord` with `vulnerability_name`, `known_ransomware`, `notes`, and a bounded `cwes` text or JSON column. Migration `0010_kev_fields.py`. Update `import_kev()` body text and `services/search.py` `_kev_view` (`111-121`) so the reader and exports show the new fields. Keep a cap, but either (a) raise it with a documented default, (b) also create inbox documents for entries added in the brief window, or (c) create a document the first time a CVE is newly added and leave older ones as catalog-only with a UI badge. Do not delete catalog rows when they fall out of the top 100 (already the rule at `README.md:217`).
- **New tables or endpoints:** Columns on `kev_records`. No new route required; existing document and brief APIs should expose the fields.
- **Sources / libraries:** Existing feed [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json). Catalog page: [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- **Effort:** S
- **Acceptance criteria:** After a fixture or recorded KEV payload with `knownRansomwareCampaignUse=Known` is imported, `kev_records` and `_kev_view` include that flag and the vulnerability name. Tests in `tests/unit/test_kev.py` cover field validation, length bounds, and inbox policy. A first sync still cannot explode the inbox without a documented cap.

### 1.2 Automatic NVD and EPSS enrichment for extracted CVEs

- **What to build:** After ingest or a source sync, enqueue background NVD and EPSS lookups for newly seen CVEs, instead of only the consent dialog / `POST /api/enrichment/{provider}/{cve}`.
- **Why / which TIP capability:** IOC and vulnerability enrichment. Google TI and Recorded Future attach scores automatically. Insight already has `enrich_cve()`, `PROVIDERS` for NVD and EPSS (`src/insight/connectors.py:68-72, 725-777`), the `enrichments` table, UI consent in `src/insight/ui/enrichment.py`, and a 6.5 s throttle (`src/insight/web/routes/sources.py:139-141`). The brief does not read those caches.
- **Implementation notes:** Add a job kind next to `SOURCE_SYNC` in `src/insight/jobs.py` (`HANDLERS`) and `src/insight/services/jobs.py`. Enqueue from `services.ingest` or from `_store_source` / `_ingest_items` when a new or revised document introduces a CVE entity. Respect `ENRICHMENT_INTERVAL_SECONDS`, `INSIGHT_RUN_JOBS`, and provider outages (`ProviderError`). Keep the manual dialog for force-refresh. Do not send report bodies to NVD or FIRST — only the CVE ID, as today. Cache remains `Enrichment.payload` JSON.
- **New tables or endpoints:** Reuse `jobs` and `enrichments`. Optional `GET /api/enrichment/{cve}` to read the cache without triggering a fetch. Optional operator toggle "auto-enrich CVEs" stored as a setting or schedule-like row so the operator stays in control (Insight's model is opt-in outbound).
- **Sources / libraries:** [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) (`https://services.nvd.nist.gov/rest/json/cves/2.0`, already in `PROVIDERS`). [FIRST EPSS](https://www.first.org/epss/) (`https://api.first.org/data/v1/epss`, already in `PROVIDERS`). For bulk backfill, FIRST also publishes a daily CSV on that site; prefer the existing JSON API unless a documented rate limit forces a CSV import.
- **Effort:** M
- **Acceptance criteria:** Syncing a report that mentions a new CVE eventually produces `enrichments` rows for `nvd` and `epss` without a UI click, within the throttle. Failures are `SourceRun` or job error records, not silent. Auto-enrich can be turned off. Tests do not hit the network (reuse connector transport fakes in `tests/unit/test_sync_and_enrichment.py`).

### 1.3 Upgrade the 7-day brief with KEV ransomware, NVD CVSS, and EPSS

- **What to build:** Teach `brief_data` / `compose` to use the richer vuln data from 1.1 and 1.2.
- **Why / which TIP capability:** Vulnerability prioritization. Today "Most severe" is only CSAF body regex `SCORE_LINE` (`src/insight/brief.py:26-29, 163-166, 287-290`). EPSS and NVD are invisible to the landing page.
- **Implementation notes:** Extend `BriefKev` and `BriefData` in `src/insight/services/brief.py` with ransomware flag, NVD base score, and EPSS probability when cached. Update `src/insight/brief.py` sections: keep "Exploited now"; add ransomware-used KEV lines; let "Most severe" consider NVD CVSS as well as CSAF; optionally mention high-EPSS CVEs with a plain-language caveat that EPSS is a probability estimate, not exposure. Wire `src/insight/ui/brief.py` and `GET /api/brief` (`src/insight/web/routes/workspace.py`). Leave demo reports out, same as today.
- **New tables or endpoints:** No new tables. `GET /api/brief` JSON grows fields; document in `docs/API.md`.
- **Sources / libraries:** Same as 1.1–1.2. No AI.
- **Effort:** M
- **Acceptance criteria:** Unit tests in `tests/unit/test_brief.py` cover: KEV ransomware line present/absent; NVD score 9.8 beats or joins CSAF; missing caches do not crash; wording still only states stored facts. UI smoke still passes.

### 1.4 Notifications for watch-term hits and new KEV entries

- **What to build:** Email and/or signed HTTPS webhooks when a new current report matches a watch term, or when KEV gains an entry (already `ROADMAP.md` #15).
- **Why / which TIP capability:** Alerting / watchlists. Microsoft documents email notifications for updated intel; CrowdStrike Elite uses PIR notifications. Insight watch terms are literal highlights only (`README.md:23, 215`).
- **Implementation notes:** New service `src/insight/services/notifications.py`. After a successful `sync_source` / `ingest` of a *new* current document, evaluate watch terms with the existing folded `search_text` / `like_pattern` path (`src/insight/services/brief.py:134-139`, `src/insight/services/triage.py`). For KEV, fire on new `date_added` in the import, not on every catalog upsert. Deliver in `jobs.py` (new handler), never inline on the request path. Store destinations only via CLI (`insight notify …`) or the workspace, **not** the API key (same rule as schedules, `src/insight/web/auth.py:183-185`). Sign webhooks (HMAC header) and include TLP, document id, and a link, not necessarily full bodies of AMBER+ reports. Respect `INSIGHT_MAX_TLP` and do not put RED/AMBER+STRICT evidence in email by default.
- **New tables or endpoints:** `notification_targets` (id, kind=`webhook|smtp`, url or address, secret hash, created_at, last_status). `notification_events` (id, trigger, object_id, sent_at, status) for audit. CLI in `src/insight/cli.py`. Optional `GET /api/notifications` (session only) to list deliveries. UI: a short panel on the Sources or Watch tab (`src/insight/ui/watch_terms.py` or `src/insight/ui/schedules.py`).
- **Sources / libraries:** Standard library `smtplib` / `httpx` (already used). Keep destinations on an allowlist (HTTPS only for webhooks).
- **Effort:** M
- **Acceptance criteria:** Tests against a fake SMTP/webhook sink (the approach already sketched in `docs/CI_CD.md` for M4). A new matching report produces one notification; a revision of the same item does not flood. Disabling the target stops delivery. API keys cannot register targets.

### 1.5 Add abuse.ch IOC connectors (URLhaus, ThreatFox, MalwareBazaar)

- **What to build:** Three new curated `SOURCES` entries that ingest recent malware URLs, network IOCs, and file hashes as TLP:CLEAR (or the source's stated label), using the existing allowlisted HTTPS connector pattern.
- **Why / which TIP capability:** Collection and IOC enrichment. This is the largest *open* collection gap: Insight has almost no malware IOC diet, while premium tools and MISP communities are full of them.
- **Implementation notes:** Extend `Source.kind` if JSON/API feeds do not fit `kev|rss|csaf` (`src/insight/connectors.py:87-140`). Add each host to `ALLOWED_HOSTS` only after `_assert_public` still applies. Reuse `fetch_if_changed`, `MAX_BYTES`, `MAX_FEED_ITEMS`, `ingest(..., ref=SourceRef(...))`, and TLP:CLEAR for public feeds. Auth keys (ThreatFox documents an auth-key) must come from env (for example `INSIGHT_ABUSECH_AUTH_KEY`), never committed, and must not be logged. Honour each API's terms and rate limits; store `external_id` stably (IOC id or hash). Wire `src/insight/ui/sources.py`, `src/insight/web/routes/sources.py`, and schedules automatically via `SOURCES`.
- **New tables or endpoints:** No new core tables if documents/entities suffice. Reuse `fetch_state` and `source_runs`. Env vars for API keys in `.env.example` and the runbook.
- **Sources / libraries:** [URLhaus API](https://urlhaus.abuse.ch/api/), [ThreatFox](https://threatfox.abuse.ch/), [MalwareBazaar API](https://bazaar.abuse.ch/api/). Review each page's authentication and redistribution terms before enabling a default schedule. Do not download malware payloads into the inbox; hashes and metadata only for MalwareBazaar.
- **Effort:** M
- **Acceptance criteria:** Offline tests with recorded fixtures (follow `tests/fixtures` and `tests/unit/test_feeds.py` / `test_kev.py` style). Each source can sync, is idempotent, creates entities (url/domain/ip/hash), and shows up in Sources + Sync all. Live tests stay behind `INSIGHT_LIVE_TESTS=1`. No sample binaries stored.

### 1.6 Add an AlienVault OTX pulse connector (implemented)

- **What to build:** Optional curated connector for OTX pulses the operator subscribes to (API key required).
- **Why / which TIP capability:** Community IOC sharing, closer to MISP-style pulses than to Mandiant IR reporting.
- **Implementation notes:** Same pattern as 1.5. Key in `INSIGHT_OTX_API_KEY`. Map pulse indicators to entities; keep pulse id as `external_id`; cap items; do not crawl full referenced articles (Insight policy at `README.md:50, 213`).
- **New tables or endpoints:** None beyond `SOURCES` + `fetch_state`.
- **Sources / libraries:** [AlienVault OTX](https://otx.alienvault.com/) (API documentation is linked from that site; require an operator key, never a built-in one).
- **Effort:** M
- **Acceptance criteria:** Without a key, the source is visible but sync fails with a clear, non-secret error. With a fixture pulse, indicators ingest once and revisions follow pulse updates. Tests never require a real key in CI.

### 1.7 Continue extraction-quality work (existing M1)

- **What to build:** Close known extractor gaps and grow the labelled corpus (`ROADMAP.md` #9).
- **Why / which TIP capability:** IOC quality. Premium tools invest heavily in validation; Insight's promise is precision-first extraction (`docs/EXTRACTION.md`). More feeds in 1.5–1.6 will otherwise inject noise.
- **Implementation notes:** `src/insight/extraction.py`, `tests/corpus/extraction.json`, `scripts/benchmark_extraction.py`, `docs/EXTRACTION.md`. Ratchet the baseline. Especially defanged indicators, as the roadmap already says.
- **New tables or endpoints:** None.
- **Sources / libraries:** Existing corpus only, plus newly permitted real reports (no leaked secrets).
- **Effort:** M (ongoing)
- **Acceptance criteria:** Benchmark does not regress. Documented gaps shrink. CI still enforces the baseline.

---

## Phase 2 — Core TIP features (interop and context)

### 2.1 STIX 2.1 export

- **What to build:** Export reports and indicators as STIX 2.1 bundles, validated on every export (`ROADMAP.md` #12).
- **Why / which TIP capability:** Sharing. Recorded Future and Microsoft document TAXII/STIX; Google TI can return STIX bundles; MISP and OpenCTI speak STIX. Insight's own README says the current export is not STIX (`README.md:36-37`).
- **Implementation notes:** New pure module `src/insight/stix_export.py` next to `src/insight/ioc_export.py`. Map: `indicator` (with pattern for IPv4/IPv6/domain/url/file hashes), `vulnerability` (CVE), `report` or `note` for document metadata, `marking-definition` for TLP, `relationship` (`indicates`, `related-to`). Include KEV context as a custom property or a `note`, not a fake intrusion set. Reuse `services.export_iocs` selection rules (`max_tlp`, review status, evidence flag). Call `stix2-validator` in tests and optionally at export time. CLI `insight export-stix FILE`, API `GET /api/iocs/stix` or `GET /api/export/stix`, UI next to Export IOCs (`src/insight/ui/ioc_export.py`, `src/insight/web/routes/exports.py`).
- **New tables or endpoints:** No new tables required. `GET /api/iocs/stix` (auth, rate-limit like IOC export). Audit event `stix.export`.
- **Sources / libraries:** [STIX 2.1 spec](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html), [cti-python-stix2](https://github.com/oasis-open/cti-python-stix2), [stix2-validator](https://github.com/oasis-open/cti-stix-validator) (already named in `ROADMAP.md`). Pin and hash-lock via `scripts/lock.py`.
- **Effort:** M
- **Acceptance criteria:** Validator passes on fixture exports. Round-trip test: export then import (2.2) preserves indicator values, TLP, and document ids. Empty/over-limit behaviour matches IOC export. No actor objects are emitted unless the operator created them (2.5).

### 2.2 STIX 2.1 import

- **What to build:** Ingest a STIX 2.1 bundle as documents/entities (and later ATT&CK/actor objects) with TLP raising and instance `INSIGHT_MAX_TLP` enforcement.
- **Why / which TIP capability:** Same sharing story; Microsoft and MISP both ingest STIX. Required for OpenCTI/MISP interop.
- **Implementation notes:** `src/insight/stix_import.py` + `services.ingest`. Map `indicator` patterns back to entity kinds already supported by `extraction.py` / `schemas.py`. Reject or quarantine unknown pattern types. Store the bundle hash and source identity for revisions. CLI `insight import-stix FILE`, API `POST /api/import/stix` (read-write key or session + CSRF), UI in the ingest dialog (`src/insight/ui/ingest.py`, `src/insight/web/routes/documents.py` or a new `routes/imports.py`).
- **New tables or endpoints:** Optional `import_batches` (id, filename, hash, created_at, counts). `POST /api/import/stix`.
- **Sources / libraries:** Same STIX libraries as 2.1. Test with bundles produced by 2.1 and a small public ATT&CK or CISA STIX example, checking licences before committing fixtures.
- **Effort:** M
- **Acceptance criteria:** Import of Insight's own export is lossless for supported objects. A bundle labelled above `INSIGHT_MAX_TLP` is refused. Malformed bundles return 400 and write no partial documents (or a documented transaction rollback). Tests do not require network.

### 2.3 ATT&CK mapping

Current implementation: Enterprise, Mobile and ICS technique catalogs are bundled. The domain
extension (1.0.0) adds a workspace selector, offline browsing, domain-filtered API and Navigator output, and
explicit-ID tagging across all three catalogs ([ADR 0042](adr/0042-mobile-and-ics-attack-catalogs.md)).

- **What to build:** Store MITRE ATT&CK technique (and tactic) IDs on reports or as first-class entities, with manual tagging plus conservative auto-suggest from explicit technique IDs in text.
- **Why / which TIP capability:** ATT&CK mapping, present in Google TI, Microsoft Threat analytics, MISP galaxies, and OpenCTI. Do **not** auto-assign a threat actor.
- **Implementation notes:** Load the official ATT&CK STIX dataset at build or via an opt-in "sync ATT&CK catalog" source (version-pin the dataset). New tables `attack_patterns` (id `T1059`, name, tactics, stix_id, domain) and `document_attack_patterns` (document_id, technique_id, method=`manual|extracted`, evidence offsets). Service module `src/insight/services/attack.py`. Extractor: only `T####` / `T####.###` tokens already in the report body (precision-first). UI: tag picker in the reader (`src/insight/ui/reader.py`), filters in the inbox, brief section "Techniques seen." Export in STIX as `attack-pattern` + `uses`/`indicates` relationships. CLI `insight attack-sync` to refresh the catalog.
- **New tables or endpoints:** `attack_patterns`, `document_attack_patterns`. `GET/POST /api/documents/{id}/attack-patterns`, `GET /api/attack-patterns`.
- **Sources / libraries:** [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data), [mitreattack-python](https://github.com/mitre-attack/mitreattack-python), ATT&CK site [https://attack.mitre.org/](https://attack.mitre.org/).
- **Effort:** M
- **Acceptance criteria:** Catalog sync is offline-testable from a fixture subset. Manual tags persist and survive document revisions (decide whether tags are per-revision). Auto-suggest never creates a tag from a CVE or product name alone. STIX export includes only tagged techniques.

### 2.4 MISP export and import

- **What to build:** Export a TLP-filtered, reviewed event to a MISP instance or a MISP JSON file; optionally ingest a trusted MISP feed or event.
- **Why / which TIP capability:** The practical CERT/ISAC sharing network (`https://www.misp.software/features/`). Recorded Future lists MISP as an integration. Better first sharing target than running a TAXII server.
- **Implementation notes:** After 2.1, prefer `misp-stix` or PyMISP event objects. New `src/insight/misp_export.py` / `misp_import.py`. Config: `INSIGHT_MISP_URL`, `INSIGHT_MISP_KEY` on the host only. Default export: accepted (or unreviewed-but-operator-approved) indicators, `distribution` aligned to TLP, no evidence excerpts unless asked. CLI `insight misp-export` / `insight misp-import`. Keep API keys from changing MISP destinations if you add HTTP routes (session/CLI only).
- **New tables or endpoints:** Optional `misp_push_log` (event uuid, sent_at, status). CLI-first is enough for v1.
- **Sources / libraries:** [MISP features / STIX interop](https://www.misp.software/features/), [PyMISP](https://github.com/MISP/PyMISP), [misp-stix](https://github.com/MISP/misp-stix). Pin and hash-lock.
- **Effort:** M to L
- **Acceptance criteria:** A fixture export opens as a valid MISP event (or documented MISP JSON). TLP:RED is omitted unless `INSIGHT_MAX_TLP=RED` and the operator passes an explicit flag. Import is idempotent on event UUID. CI uses fixtures, not a live MISP.

### 2.5 Actor and campaign entities (manual first)

- **What to build:** First-class `actor` and `campaign` entities the operator can create and link to reports, indicators, and ATT&CK techniques. Optional import of MITRE ATT&CK *group* catalog as **suggestions**, never as automatic attribution.
- **Why / which TIP capability:** Adversary and campaign tracking, the most visible premium gap. MISP galaxies and OpenCTI STIX objects are the honest models to copy. Insight's README forbids inferring attribution from co-occurrence (`README.md:187, 214`); keep that rule.
- **Implementation notes:** New tables `threat_actors` / `campaigns` (id, name, aliases, description, tlp, stix_id, source, created_at) and link tables to documents and entities. Services `src/insight/services/actors.py`. UI tab or reader sidebar (`src/insight/ui/entities.py`, `src/insight/ui/reader.py`). API `GET/POST /api/actors`, `/api/campaigns`, and link endpoints. STIX export emits `threat-actor` / `campaign` only for these rows. Seed ATT&CK groups from the same dataset as 2.3, clearly labelled "catalog, not a claim that they are in your reports."
- **New tables or endpoints:** As above. Audit events `actor.create`, `actor.link`, etc.
- **Sources / libraries:** ATT&CK groups in [attack-stix-data](https://github.com/mitre-attack/attack-stix-data). Later, optional pull from a local MISP galaxy or OpenCTI instance.
- **Effort:** L
- **Acceptance criteria:** An operator can create "Example Actor," link two reports, see the join in the UI, and export STIX containing that actor and relationships. No automatic actor is created when two reports share an IP. Tests cover TLP limits on actor records.

### 2.6 Optional GreyNoise community enrichment for IPs

- **What to build:** Opt-in enrichment provider `greynoise` for IP entities (benign scanner vs. suspicious vs. unknown).
- **Why / which TIP capability:** IOC enrichment / noise reduction, adjacent to what reputation services give premium tools. Helps verdicts stay honest.
- **Implementation notes:** Extend `PROVIDERS` / `enrich_cve`-style `enrich_observable()` in `connectors.py`. Add `GreyNoise` only if the operator sets `INSIGHT_GREYNOISE_KEY` (community API). Same throttle, cache table (generalize `Enrichments` beyond CVE or add `observable_enrichments`). UI next to the existing enrichment dialog (`src/insight/ui/enrichment.py`, `src/insight/ui/verdicts.py`). Never treat a GreyNoise classification as an Insight verdict automatically.
- **New tables or endpoints:** Generalize `enrichments` (provider, subject_kind, subject_value) or a new table. `POST /api/enrichment/greynoise/{ip}`.
- **Sources / libraries:** [GreyNoise docs](https://docs.greynoise.io/). Community vs paid tiers are defined there; implement only what the operator's key allows, and document it.
- **Effort:** M
- **Acceptance criteria:** No key means the action is hidden or fails closed with a clear error. Fixtures cover classify / not-found. Cached results have `fetched_at`. No auto-block from this data.

### 2.7 Link YARA and Sigma as artifacts

- **Status:** Built, including individual rule downloads with a handling manifest. [Using rule files](THREAT_GUIDES.md#rules)

- **What to build:** Attach rule text (YARA or Sigma) to a report, CVE, actor, or malware-family label. Do **not** build a detection engine.
- **Why / which TIP capability:** Detection content. CrowdStrike documents YARA rule download; MISP exports Suricata/Snort/Zeek; Google TI describes YARA hunting. Insight should *carry* rules, not execute them.
- **Implementation notes:** Table `detection_rules` (id, kind=`yara|sigma`, name, body, source_url, content_hash, tlp, created_at) and `detection_rule_links`. Service + UI in the reader. Optional import from a local file. Hash and display; syntax-check if a library is already acceptable to pin. Include rules in STIX as `file` + `note` or a documented custom object, or export sidecar files. CLI `insight rule-add`.
- **New tables or endpoints:** As above. `GET/POST /api/rules`, `POST /api/rules/{id}/link`.
- **Sources / libraries:** [SigmaHQ](https://github.com/SigmaHQ/sigma) as a *reference* the operator may point at, not something to vendor into the image by default. Public YARA collections only when licences allow. Optional later: `plyara` or `sigma-cli` for validation, hash-pinned if added.
- **Effort:** M
- **Acceptance criteria:** A rule can be attached, listed, exported, and deleted (audited). Bodies are shown as text, never executed in the browser. TLP of the rule is at least as restrictive as requested.

### 2.8 PDF report ingestion (existing M2/M5-adjacent item)

- **What to build:** Extract text from an uploaded PDF advisory, store the original file hash as evidence (`ROADMAP.md` #13).
- **Why / which TIP capability:** Collection / ingest. Many advisories still ship as PDF; premium workbenches and OpenCTI handle this. Insight currently has no PDF/binary parsing (`README.md:213`).
- **Implementation notes:** Bounded upload (existing 2 MB body limit in `src/insight/web/boundary.py` may need a documented higher cap for PDFs, still hard-capped). Extract with a pinned library; store raw bytes outside the SQLite row if large (or hash + text only, with the file in `/data/attachments`). Ingest the text through `services.ingest` as today. No JS rendering of PDF. Virus/malware PDFs: treat as untrusted; do not follow embedded links.
- **New tables or endpoints:** `attachments` (id, document_id, sha256, media_type, size, path). `POST /api/documents` multipart or `POST /api/documents/pdf`.
- **Sources / libraries:** Prefer a well-known, pinable extractor such as `pypdf` (evaluate and lock; do not invent a choice if you later reject it for security). Keep extraction deterministic.
- **Effort:** M
- **Acceptance criteria:** A fixture PDF becomes a document with correct SHA-256, extracted text, and observations. A non-PDF or oversize file is refused. Tests do not require network.

### 2.9 Network-indicator export for Suricata or Snort

- **What to build:** Generate a simple rule or IP/domain list for accepted, unexpired, non-warning malicious network indicators (the same population as `/api/iocs/blocklist`).
- **Why / which TIP capability:** Detection content, matching MISP's Suricata/Snort/Zeek export at a smaller scale (`https://www.misp.software/features/`).
- **Implementation notes:** Extend `src/insight/ioc_export.py` and `src/insight/web/routes/exports.py` / `src/insight/cli.py`. Start with a documented `alert ip` / DNS list format and a clear header that this is not a substitute for review (`docs/IOC_EXPORT.md` already warns about blocklists). Reuse verdict + warning logic in `src/insight/flags.py` and `src/insight/services/exports.py`.
- **New tables or endpoints:** `GET /api/iocs/suricata` or `?format=suricata` on the blocklist route.
- **Sources / libraries:** Suricata/Snort rule syntax docs as the output contract; no need to bundle the engines.
- **Effort:** S to M
- **Acceptance criteria:** Only accepted, unexpired, non-warning malicious IPs/domains appear. Defanging is off in rule output (and documented as dangerous). Empty exports are refused. Tests cover warning-list exclusions.

---

## Phase 3 — Advanced

### 3.1 TAXII 2.1 server (read-only collections)

- **What to build:** A small TAXII 2.1 API root that serves the STIX bundles from 2.1 (recent KEV, accepted IOCs, optional ATT&CK-tagged reports).
- **Why / which TIP capability:** Sharing. Recorded Future documents TAXII 2.1 at `https://docs.recordedfuture.com/reference/stix-taxii-overview`; Microsoft Sentinel imports TAXII 2.0/2.1 and can export 2.1. This lets a SIEM pull from Insight without a custom client.
- **Implementation notes:** Implement only what you need (discovery, collections, objects, pagination), authenticated with the existing API key or a dedicated TAXII user. Session-cookie browsers should not be the TAXII client. Reuse TLP filters. Put routes under `/taxii2/` in `src/insight/web/`. Do not allow API-key writes to mint collections.
- **New tables or endpoints:** TAXII 2.1 discovery, `collections`, `objects`. Maybe `taxii_collections` config rows.
- **Sources / libraries:** [TAXII 2.1 spec](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html). Evaluate OASIS [medallion](https://github.com/oasis-open/cti-taxii-server) versus a thin FastAPI implementation; only add a dependency if it can be hash-pinned and trimmed to read-only. Test with a public TAXII client library such as [taxii2-client](https://github.com/oasis-open/cti-taxii-client).
- **Effort:** L
- **Acceptance criteria:** A TAXII 2.1 client with a valid key can list collections and pull objects that match a STIX export of the same filter. An unauthenticated client is denied. Pagination works. CI uses the client against the test app.

### 3.2 Ranked search and a graph view

- **What to build:** Full-text relevance ranking and a graph of reports, indicators, CVEs, techniques, and (if present) actors (`ROADMAP.md` #17).
- **Why / which TIP capability:** Search and graphing. OpenCTI's knowledge graph and Google's workbench graphs are the UX to aim at, at pilot scale.
- **Implementation notes:** Search: improve `src/insight/services/search.py` (SQLite FTS5 and PostgreSQL `tsvector` behind the same service API; keep folded matching). Graph: API `GET /api/graph?seed=…` returning nodes/edges from existing links (observations, KEV, ATT&CK, actor links). UI: a new panel, lazy-loaded, capped (Insight is still a pilot; `README.md:216`).
- **New tables or endpoints:** Possible FTS shadow tables. `GET /api/graph`.
- **Sources / libraries:** SQLAlchemy + native FTS. For UI, a small graph component that can be vendored or pinned; keep accessibility in mind (ADR 0017).
- **Effort:** L
- **Acceptance criteria:** Ranked search has tests on both SQLite and PostgreSQL. Graph of a fixture report set is deterministic and capped. Keyboard and contrast rules still pass.

### 3.3 Exploit-availability context

- **What to build:** Optional flags on a CVE: public PoC mentioned, Metasploit module mentioned, or membership in an *additional* KEV-like catalog, without storing exploit payloads.
- **Why / which TIP capability:** Vulnerability prioritization beyond CVSS and EPSS. Recorded Future's vuln cards include exploitation evidence and EPSS; Insight should stay metadata-only.
- **Implementation notes:** New columns or an `exploit_signals` table (cve, source, signal, url, fetched_at). Connectors must be allowlisted and terms-reviewed. Prefer metadata APIs over scraping GitHub. Never ingest exploit code into `documents.body` by default.
- **New tables or endpoints:** `exploit_signals`. Fields on `GET /api/entities` for CVE kind. Brief line when a *new* KEV also has a public-PoC signal.
- **Sources / libraries:** [VulnCheck KEV](https://www.vulncheck.com/kev) only if the published terms allow your use and any required key is operator-supplied. FIRST EPSS and CISA KEV remain the default, already-wired sources. Exploit-DB or GitHub code search only after a written ToS/redistribution review; skip them if unclear.
- **Effort:** M to L
- **Acceptance criteria:** Signals are cached with source and time. No payload bytes in the database. Missing sources degrade cleanly. Legal/ToS notes live in `docs/SECURITY.md` or the runbook.

### 3.4 OIDC sign-in and RBAC

- **What to build:** Identity-provider login, roles, and an authorisation matrix (`ROADMAP.md` #14).
- **Why / which TIP capability:** Multi-user, RBAC, and audit. MISP already has this; OpenCTI advanced RBAC/SSO is Enterprise Edition. Required before Insight is a shared SOC tool. Keep the current single-operator mode as the default.
- **Implementation notes:** New identity tables (`users`, `roles`, `user_roles`) and map sessions to a user id. OIDC against the operator's IdP. Roles such as `viewer`, `analyst`, `admin`. `services.set_actor` already records a string actor (`docs/SECURITY.md:17`); switch it to `user:<id>` / `role`. TLP recipient groups can come later; do not claim them in v1. Authenticated ZAP active scan, as the official roadmap says. CLI remains a host-admin break-glass.
- **New tables or endpoints:** `users`, `roles`, OIDC callback routes. `/login` grows an "Sign in with SSO" path without removing the existing password path until SSO is required.
- **Sources / libraries:** A pinable OIDC client compatible with FastAPI (evaluate before adding; hash-pin). Follow `docs/adr/0012` and `0015` so API keys stay CLI-minted.
- **Effort:** L
- **Acceptance criteria:** A second user can be a viewer and cannot ingest, sync, or change schedules. Analyst can triage but not mint keys or notification destinations (admin only). Architecture tests prevent routes from dropping `require_auth`. Existing single-operator deployments upgrade with a single admin user and keep working.
- **Design:** [ADR 0046](adr/0046-sso-sign-in-and-roles.md) (accepted 2026-11-25): OIDC with PKCE and no new dependency, three fixed roles, a deny-by-default permission table for the API and the workspace, the operator as the built-in admin, and an optional read-only public view.
- **Progress:** 3.4a done: users, the three roles, the permission matrix enforced in the API and the workspace, the operator as admin, `insight users` and the architecture tests. 3.4c done before 3.4b (Andrew's choice): the read-only public view (`INSIGHT_PUBLIC_VIEW=on`) and controls hidden by role. 3.4b done: OIDC sign-in (discovery, PKCE, ID token checks, group mapping, people waiting for approval, `INSIGHT_SSO_ONLY`, set-up notes), then Settings → People with recent activity naming people, and Settings controls offered by role. 3.4d done: the milestone gate signs in through a containerised Keycloak as each role, runs the matrix in Chromium and ZAP's active scan as an analyst; staging steps in the runbook; `INSIGHT_OIDC_CA_FILE` for a provider behind an internal CA. TIP 3.4 is complete.

### 3.7 Optional Shodan or Censys enrichment (operator-supplied keys)

Current implementation: Shodan and the Censys Platform host endpoint are supported. The Censys
addition (1.0.0) uses a host token, explicit per-lookup approval, private access and a bounded metadata cache.
Account terms apply; data is not redistributed through intelligence exports
([ADR 0043](adr/0043-censys-platform-enrichment.md)).

- **What to build:** Optional exposure context for IPs/domains, clearly labelled as a paid/optional API.
- **Why / which TIP capability:** Attack-surface context. Recorded Future sells this as a separate capability; Insight should only offer it if the operator already has a key.
- **Implementation notes:** Same enrichment framework as 2.6. Keys in env. Allowlist hosts. No default schedule that would exhaust credits. Document that pricing is set by those vendors (quote or their published plans — do not copy prices here).
- **New tables or endpoints:** Reuse observable enrichments. `POST /api/enrichment/shodan/{ip}` (or censys), disabled without a key.
- **Sources / libraries:** Official Shodan and Censys API docs, added only after a terms review. Not required for MVP parity with MISP.
- **Effort:** M
- **Acceptance criteria:** No key, no calls. Fixtures for the parser. Credits/quota errors are visible in the UI.

### 3.8 Lightweight case management

- **What to build:** A case object that groups reports, indicators, notes, and (later) actors into one investigation the operator can close.
- **Why / which TIP capability:** OpenCTI advertises centralized case management; premium SOCs live in cases, not inboxes. Insight lists "no … case management" at `README.md:212`.
- **Implementation notes:** Tables `cases` and `case_items`. Services + a Cases tab. Link from the inbox and reader. Optional webhook when a case is opened (reuses 1.4). Do not build a SOAR.
- **New tables or endpoints:** `cases`, `case_items`. `/api/cases` CRUD.
- **Sources / libraries:** None required.
- **Effort:** L
- **Acceptance criteria:** A case can collect two reports and one entity, show a timeline of audit events, and close with a note. TLP of the case is the max of its items. Tests cover delete/unlink.

### 2.10 Industry threat profiles and actor threat guides (requested 2026-11-21)

- **What to build:** The analyst picks an industry (for example healthcare, energy or finance). Insight lists the
  **top ten threat groups known to target it**, each with the evidence for listing it. The analyst opens one group
  and **exports a threat guide**: its names and aliases, the industries and regions it targets, how it operates
  (ATT&CK techniques by tactic, with a Navigator layer), its tools and malware, its activity in the analyst's own
  reports, what to check and defend first (ATT&CK mitigations and detections), and the sources for every claim.
- **Threat hunt section (requested 2026-11-21):** the guide must be usable to **start a hunt**, not only to read:
  - **Hunt hypotheses** per technique the group uses, worded as "If GROUP is active here, expect TECHNIQUE: look
    in DATA SOURCE for BEHAVIOUR", built from ATT&CK's data sources, detection notes and data components, highest
    priority first (techniques also trending in the analyst's reports, then the group's most-used ones).
  - **Where to look:** the log and telemetry sources each hypothesis needs (process creation, authentication,
    DNS, proxy, e-mail, cloud audit), so the hunter can check coverage before starting.
  - **Indicator sweep list:** the group's indicators from the analyst's own reports (accepted, not expired, not on
    a warning list, within the export's TLP limit), downloadable in the IOC export formats (CSV, JSON) for a
    retro-hunt in the SIEM or EDR, each with its first and last seen dates and source report.
  - **Detection content:** Sigma and YARA rules the analyst linked to the group or its techniques (TIP 2.7), and
    references to public rule sets, carried as text and never run by Insight.
  - **A hunt record:** a checklist per hypothesis (data checked, time range, result: nothing found, suspicious,
    confirmed) that the analyst can fill in and keep with the guide, so hunts are repeatable and their outcome
    feeds back as notes or verdicts.
  - Hunt text follows the same rules: facts from cited catalogs and the analyst's data, no AI-written queries;
    ready-made SIEM queries only from sources whose licences allow it.
- **Why / which TIP capability:** Threat profiling for priority intelligence requirements. Premium platforms lead
  with "who targets my sector"; analysts use it to brief leadership and to choose which defences to test first.
- **It needs a threat library:** a bundled, regenerable catalog of threat groups, like the ATT&CK catalog
  (TIP 2.3), with a source for every claim:
  - **MITRE ATT&CK groups** (intrusion sets) from the bundle Insight already reads: names, aliases, descriptions,
    techniques and software used, references. ATT&CK has no structured industry field; sectors appear only in
    its prose.
  - **Structured targeting data** for industries and regions, such as the MISP galaxy threat-actor cluster
    (target categories, suspected victims). Check each source's licence before bundling it, keep provenance per
    field, and avoid non-commercial licences (Insight is redistributable).
  - **Insight's own reports:** literal matches of a group's names and aliases (like watch terms) give "named in N
    of your reports, last on DATE"; analyst-created actors and links come from TIP 2.5.
- **Ranking, never a hidden score:** a group is listed only if a cited catalog entry names the industry; the order
  is by mentions in the analyst's reports in the last 90 days, then the most recent publicly reported activity,
  then ATT&CK coverage. Each line shows why it is there. A listed group is not a claim that it targeted the
  analyst's organisation, and Insight still never infers attribution from shared indicators.
- **Implementation notes:** `scripts/update_actors.py` (like `update_attack.py`) builds
  `src/insight/data/actors.json`: groups, aliases, industries and regions with their source, techniques, software,
  references. A small fixed industry list maps the catalogs' labels. The guide export follows the landscape
  briefing (ADR 0020): Markdown and print, TLP-marked from the reports it cites (CLEAR when it uses only public
  catalogs), plain language (ADR 0017), catalog text quoted with attribution under its terms, no AI-written text.
- **New tables or endpoints:** none for the bundled catalog; TIP 2.5's `threat_actors` holds the analyst's own
  groups and corrections. `GET /api/industries`, `GET /api/industries/{key}/actors`, `GET /api/actors/{id}/guide`
  (Markdown, audited). UI: an **Industry threats** view (industry picker, top-ten list with evidence) and a group
  page with **Export threat guide**.
- **Sources / libraries:** [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (already used;
  terms in `NOTICE`); [MISP galaxy](https://github.com/MISP/misp-galaxy) (licence to confirm before bundling).
- **Effort:** L (catalog and industry mapping M; ranking and views M; guide export S to M).
- **Status:** built. See [ADR 0025](adr/0025-threat-guides.md) and [THREAT_GUIDES.md](THREAT_GUIDES.md).
  Differences from this plan: TIP 2.5 and 2.7 were built at their minimum (`threat_actors`, `actor_documents`,
  `industry_claims`, `detection_rules`, `rule_links`, `hunts`, `hunt_checks`; migration `0014`), the guide is also
  exported as JSON, a Navigator layer and a sweep list, and `insight threat-library-sync` fetches a fuller copy of
  the same pinned releases. No print layout yet; the Markdown export prints.
- **Acceptance criteria:** Choosing an industry lists at most ten groups, each with the catalog source naming the
  industry and its count in the analyst's reports; a group not named for that industry is never listed; a guide
  exports with aliases, industries, techniques by tactic and a Navigator layer, tools, mitigations, the analyst's
  reports that name the group, sources, and a TLP marking; TLP limits apply to the report counts and titles in it;
  wording passes the plain-language checks; the hunt section lists hypotheses with their data sources for every
  technique in the guide, an indicator sweep list that honours TLP and warning lists, linked rules, and a hunt
  record the analyst can save.

---

## Phase 4 — An intelligence program (planned 22 November 2026)

By 0.9.0 Insight covers the basics a premium TIP offers. What it still lacks against the 2026 market leaders
is the intelligence craft around them: requirements, confidence, analytic products and infrastructure pivots.
Proprietary collection (dark web, telemetry, human sources) stays out of scope.

**Boundary with hunting and response.** Insight owns the intelligence cycle: requirements, collection,
analysis, finished products and dissemination. Hunting against an organisation's own telemetry, detections,
incidents and response belong to a separate tool (the maintainer's is Shift). Insight feeds such tools over
open standards (TAXII 2.1 and STIX 2.1), so it stays a standalone TIP that any SIEM or hunt tool can use.
What comes back is intelligence, not response: **sightings** ("seen in our environment, at this time") and
**requests for information**. Insight never records what was done about an indicator. Its hunt records
(TIP 2.10) and cases (TIP 3.8) get no new response features: 4.3 replaces hunt tracking with hunt packages,
and 4.4 turns cases into intelligence products.

### 4.1 Intelligence requirements and requests for information

Priority intelligence requirements (PIRs), the narrower intelligence requirements (IRs) under them, and
requests for information (RFIs), each a question with a stakeholder, a priority and a TLP. A requirement
lists what makes a report relevant (terms, CVEs, ATT&CK techniques, actors, campaigns); Insight shows which
requirements each report addresses, which have gone quiet, and the evidence behind each answer. RFIs can be
posted by an API key with the new `rfi` scope, so a hunt tool can ask a question without reading anything.
Peers: ThreatConnect, Flashpoint Ignite, Anomali ThreatStream, Silobreaker, OpenCTI Enterprise Edition.

### 4.2 Confidence, source reliability and sightings

Admiralty grades per source (reliability A–F) and per assessment (credibility 1–6), an indicator confidence
built from which sources agree and how recently, ageing per source and indicator type, source statistics
(what a feed added that nothing else did, how often its indicators were rejected), and a sightings API
(STIX `sighting`) whose sightings are the strongest confidence signal. Peers: ThreatQ, ThreatConnect, Cyware,
Google Threat Intelligence, MISP decaying models.

### 4.3 Hunt packages over TAXII

A hunt package is a hypothesis, its ATT&CK techniques, indicators, the linked Sigma, YARA, Suricata or Snort
rules (STIX indicators with those `pattern_type`s) and the intelligence context, served in a *Hunt packages*
TAXII collection. Running hunts and recording their results belongs to the hunt tool; Insight's hunt record
stops growing.

### 4.4 Finished intelligence products

Cases become analytic products: bottom line up front, key judgements with standard estimative language and
confidence, intelligence gaps, linked evidence, a TLP never below the strictest source cited, and export to
PDF, Markdown and STIX `report`. Peers: EclecticIQ, OpenCTI.

### 4.5 Operator-defined sources

Operators can add RSS or Atom feeds and TAXII 2.1 collections in Settings. Each starts switched off with
a TLP floor and a metadata-only reuse rule. TAXII polls resume from the last complete import and can use
a credential supplied through the host environment (review J3).
[ADR 0040](adr/0040-operator-defined-sources.md)

### 4.6 Infrastructure pivots

RDAP, RIPEstat, certificate transparency, and credentialed CIRCL passive DNS share per-lookup consent,
cache, settings and graph support. [Operator guide](INFRASTRUCTURE_PIVOTS.md) · [ADR 0037](adr/0037-infrastructure-pivots.md).

Manual, approved-per-lookup, metadata-only pivots that land in the link map: RDAP, certificate transparency
(crt.sh), IP-to-ASN, and passive DNS where the operator has access (for example CIRCL for vetted users).

### 4.7 Adversary library imports

**Done.** Both pinned library editions cover current ATT&CK malware and tools, their techniques,
and the groups that use them. Aliases retain their MISP or ATT&CK provenance. Format 1 editions still load.
Analysts can link reports, actors and campaigns to software and share those decisions through STIX and TAXII.
Actor guides include a dated, TLP-filtered timeline. Software Navigator layers show catalog techniques;
software-only techniques in actor layers have score zero. [ADR 0038](adr/0038-adversary-library.md) and
[threat guides](THREAT_GUIDES.md).

### 4.8 Read-only MCP endpoint

Model Context Protocol access for AI agents, using API keys and their TLP ceilings. Insight itself still
writes nothing with a model ([LLM_EXTENSION.md](LLM_EXTENSION.md); LLM proposals, once 3.6, are off the roadmap).
Eight read tools share a stateless `POST /mcp` endpoint for protocols 2026-07-28 and 2025-11-25.
The per-key sharing ceiling applies to each result. [MCP guide](MCP.md), [ADR 0039](adr/0039-read-only-mcp.md).

## Phase 5 — Blue-team improvement program (planned 8 December 2026)

R37's guide coverage panel is implemented in the hunt-guide roadmap: all nine kinds expose their full
technique scope, exact shown-playbook counts, separate cap reasons and a paged current-access list.
`Runnable here` remains unassessed. R30 records declarations. R31 and R36 will assess them against
individual hunts. RM-21 tracks defensive coverage separately. [Contract and limits](HUNT_GUIDE_COVERAGE.md).

Proposed, not scheduled, and not part of the milestone checklist total below. Phases 0 to 4 make Insight a
strong single-team workbench. Insight is single-user for now (8 December 2026). Phase 5 is the plan to make it the
TIP its analyst works from every day, and that a whole blue team can work from once Insight goes multi-user:
triage, the indicator lifecycle, hunting, detection engineering, vulnerability prioritisation, incident support,
adversary tracking, finished intelligence, sharing, integrations with any SIEM, SOAR, EDR or ticketing stack, a
read-only interface for outside agents, and analyst training. It is vendor- and SIEM-agnostic: Sigma is the
portable detection format (translated to Splunk SPL, Microsoft Sentinel and Defender KQL, Elastic EQL and ES|QL,
Google SecOps YARA-L, QRadar AQL and others) and STIX 2.1, TAXII 2.1 and MISP are the exchange formats. It is based
on `main` at `3ec562a` (4 December 2026) and the 1.1.0 release.

**How to read it.** Every item has an ID `RM-nn`, a theme, effort, impact, dependencies and acceptance criteria.
`TIP n.n` items are the sections above; `Rnn` items are the hunt-guide plan in [ROADMAP.md](../ROADMAP.md)
(tracking issue [#154](https://github.com/andrewjscott88/insight/issues/154), issues #138 to #182). Effort sizes and
every target number are estimates, not measurements, unless marked *(measured)*. Effort scale (one maintainer working
with coding agents): **S** up to 2 days, **M** up to 1 week, **L** 1 to 4 weeks, **XL** more than a month. In the
hunt-guide plan L means more than one week.

### Guiding principles

These principles retain the existing security boundary and the maintainer's decisions of 26 November 2026,
reaffirmed on 8 December 2026. RM-05 records them in [ROADMAP.md](../ROADMAP.md) and
[ADR 0058](adr/0058-integration-posture.md). No item in this phase may contradict them.

1. **Evidence first.** Stored evidence, explicit analyst decisions and deterministic code drive intelligence.
   Sharing labels, publisher reuse terms, permissions and attributed audit apply throughout.
2. **Intelligence feeds operational tools.** Insight does not search an organisation's telemetry or execute
   detection rules. The separate hunt and incident-support ADR below remains pending; this plan does not
   turn products into a full incident-response or case platform.
3. **Single user for now** (8 December 2026). One analyst's workflow is the priority, alongside the read-only
   public view. RM-26, RM-57, RM-58 and RM-59 are deferred, not retired; dependent items deliver their
   single-user parts first. Existing OIDC, roles, MFA, sessions and permissions remain in force.
4. **Read-only MCP for outside agents.** Agents such as Shift read through
   [MCP](MCP.md) under [ADR 0039](adr/0039-read-only-mcp.md). Returned text is untrusted data; MCP gains no
   write tools. The separate 8 December approval for R33/R42 allows future scoped REST hunt-result intake,
   never an MCP write or a general agent-editing permission. That endpoint is not implemented by RM-05.
5. **Destinations are explicit and opt-in.** The approved [integration posture](adr/0058-integration-posture.md)
   permits future delivery of labelled, expiring indicators and detection content to operator-named SIEM/EDR
   destinations, initially off. Delivery keeps the permission, TLP, publisher, egress and audit boundaries;
   dry runs and revocation are required. The ADR implements no connector and authorizes no telemetry search.
6. **No AI inside Insight.** TIP 3.6 (opt-in LLM proposals) was removed on 26 November 2026 and remains off
   the roadmap after the 8 December reaffirmation. Insight calls, embeds and runs no model and writes nothing
   with one ([LLM_EXTENSION.md](LLM_EXTENSION.md), ADR 0049). Extraction, digests, briefs and hunt guides stay
   deterministic; plugins cannot add model calls.
7. **Single worker.** TIP 3.5 and #16 remain off the roadmap under the same 26 November and 8 December
   decisions. Rate limits stay in memory and the job runner stays in-process. Reliability work stays on one
   node: PostgreSQL, backup and recovery, observability and restart safety. Sandboxed subprocesses that parse
   or validate one input, such as `_pdf_worker.py`, are not deployment workers.

**Reconciliation with the hunt-guide plan.** The improvement roadmap has 71 items: RM-01 to RM-78 with seven retired
IDs (RM-35, RM-37, RM-38, RM-39, RM-40, RM-47, RM-60; see below). Three are folded into existing hunt-guide items and
keep the existing ID. The other 68 are listed in this phase.

| Improvement item | Folded into | What it adds there |
|---|---|---|
| RM-06 Land the hunt-guide foundations (P0 and P1) | R01 to R16 (PR #155) | Delivery order only: land the measurement gate and the quick wins first, and publish the Guide Quality Score baseline in `docs/METRICS.md` (RM-09) |
| RM-20 Sigma translation and real rule validation | R20 ([#147](https://github.com/andrewjscott88/insight/issues/147)) | The same conversion covers every stored Sigma rule, adds more pySigma backends (YARA-L, QRadar AQL, OpenSearch, LogScale and others, where maintained) with Sysmon, ECS and Windows pipelines, and validates with the real tools (`sigma check`, `yara`, `suricata -T`, `snort -T`) in a network-less sandboxed subprocess with a time limit. Output is labelled "machine-converted, review before deploying"; an invalid rule cannot enter a hunt package |
| RM-70 Telemetry readiness check | R36 ([#178](https://github.com/andrewjscott88/insight/issues/178)) with R30 and R31 | A readiness panel per guide: ready, partial or missing with the reason, an overall score, a "what to enable" list and a "show only hunts I can run" filter. Metadata only; recomputed when the inventory changes |

Items that extend an existing hunt-guide item but add a separate deliverable stay as RM items, with the existing
item in their dependencies: RM-64 (R17, R38), RM-65 and RM-66 (R18), RM-67 (R38), RM-68 (R20, R30), RM-69 (R37),
RM-71 (R21 fixtures), RM-72 (R38), RM-73 (R33), RM-74 (R15, R40), RM-75 (R17, R41), RM-77 (R03, R21).

**Retired IDs (not reused).** RM-35 AI evaluation harness, RM-37 AI-assisted extraction, RM-38 AI drafting, RM-39 AI
triage assistant, RM-40 AI-assisted hunt and detection drafting (all model features inside Insight, contrary to TIP
3.6 and ADR 0049); RM-47 separate workers, a durable queue and high availability (contrary to single-worker); RM-60
agentic SOC loop with outside agents (a two-way agent loop). The approved Shift result write-back is narrower: a
scoped REST write path only, never MCP. New IDs continue from RM-79.

**Hunt and incident support scope.** Phase 4 says response and incident tracking belong to a separate tool, and ADR
0036 replaced incident-style cases with intelligence products. RM-15 (false-positive workflow), RM-23
(incident-support workspace), RM-67 (progress tracker) and RM-72 (hunt notebook) all stay. They need an ADR that
amends or supersedes ADR 0036's "doesn't track response" scope. The scope of that ADR is **hunt and incident
support**: analysts record hunt runs, evidence and the intelligence support they give to an incident. It is not a
full IR or case platform. This ADR is needed and approved in principle; the ADR file is not written yet.

### Themes at a glance


| Code | Theme | Items |
|---|---|---|
| HG | Flagship: guided hunts | RM-64, RM-65, RM-66, RM-67, RM-68, RM-69, RM-71, RM-72, RM-73, RM-74, RM-75, RM-76, RM-77, RM-78 |
| PLT | Platform, security by default and single-node reliability | RM-01, RM-02, RM-03, RM-04, RM-08, RM-12, RM-30, RM-31, RM-32, RM-48, RM-57, RM-58 |
| GOV | Decisions and maintainership | RM-05, RM-11 |
| QA | Quality and published trust | RM-07, RM-09, RM-33, RM-51 |
| TRI | SOC triage and enrichment | RM-18 |
| IOC | Indicator lifecycle | RM-10, RM-14, RM-15, RM-16, RM-17 |
| DET | Detection engineering | RM-21, RM-41, RM-52 |
| VULN | Vulnerability intelligence | RM-22 |
| IR | Incident support | RM-23, RM-27 |
| ADV | Adversaries and requirements | RM-24, RM-25 |
| RPT | Finished intelligence and leadership reporting | RM-29, RM-53 |
| MAL | Malware and phishing hand-offs | RM-28, RM-54 |
| EASM | Attack surface, brand and typosquats | RM-42 |
| CLD | Cloud, identity and SaaS | RM-43 |
| SHR | Sharing | RM-26, RM-44, RM-61 |
| INT | Integrations and SDK | RM-13, RM-19, RM-45, RM-63 |
| GRA | Graph and analytics | RM-46 |
| RO | Read-only agent interface (MCP) | RM-34 |
| TRN | Blue-team training | RM-36, RM-49, RM-50 |
| COM | Commercialisation | RM-55, RM-56, RM-59, RM-62 |

Phases: **Now (0–30 days)** 10 items; **Next (1–3 months)** 32 items; **Later (3–6 months)** 20 items; **Future (6–12+ months)** 6 items. Total 68 items in this phase (71 in the source plan, less the three folded into hunt-guide items).

### 5.1 Flagship: guided hunts (HG)

#### RM-64. Guided-hunt flow: hypothesis to write-up

- **Phase:** Next (1–3 months) · **Theme:** HG (flagship) · **Effort:** L · **Impact:** High
- **Depends on:** R01–R16, R17 (#145), R38 (#180)
- **Links:** ADR 0049, `docs/THREAT_HUNT.md`
- **What:** Turn every guide into a six-stage guided hunt with a progress stepper across the top:
  1. **Hypothesis.** A testable statement, its evidence (catalog method or linked report, with citation), and
     what would confirm or refute it.
  2. **Data sources and telemetry prerequisites.** The ATT&CK data components and log sources needed, with
     retention and field requirements, plus the readiness result (R36, #178).
  3. **Step-by-step pivots.** Numbered steps; each has a purpose, a query per supported platform, the expected
     output shape and the next pivot.
  4. **Decision tree.** Branching checks that separate benign causes from malicious activity (RM-65).
  5. **Findings and evidence.** Captured queries, screenshots, result hashes and analyst notes (RM-72).
  6. **Write-up.** A finished report generated from a template (RM-72).
  Stages are fixed by the template; content comes from reviewed templates and cited evidence only.
- **Why:** Analysts, especially newer ones, need a method, not a list of queries. A clear flow is what makes a
  guide feel like an expert sitting beside you.
- **Current state:** Actor playbooks already carry a hypothesis, required logs, numbered steps, benign matches
  and follow-up checks (ADR 0049). R38 proposes a hunt run workspace.
- **Acceptance criteria:**
  - All six stages render for every guide kind, or show an explicit "not available for this guide" state.
  - Every hypothesis cites at least one source.
  - The stepper state is saved per analyst and per hunt run.
  - Keyboard navigation works between stages, and axe passes.

#### RM-65. Decision trees for benign versus malicious

- **Phase:** Next (1–3 months) · **Theme:** HG · **Effort:** M · **Impact:** High
- **Depends on:** R18 (#146)
- **Links:** ADR 0049 (benign causes in playbooks)
- **What:** Add reviewed, deterministic decision trees as data files in the template catalog. Each node is a
  yes/no or multi-choice check ("Is the requesting host a domain controller?", "Is the SPN tied to a known
  service account?"), with a pivot to run and an outcome label: `benign`, `suspicious`, `malicious` or
  `inconclusive`. Outcomes feed the hunt result and sighting disposition (RM-16). Trees are rendered as a
  mermaid flowchart and as an accessible nested list.
- **Why:** The hardest part of hunting is deciding whether a hit matters. Explicit trees capture senior
  analysts' judgement and speed up triage.
- **Acceptance criteria:** Every tree is validated by a schema (no unreachable nodes, no cycles); each leaf
  has a documented rationale and source where one exists; the list view is screen-reader friendly; trees print
  in PDF exports.

#### RM-66. Difficulty levels and estimated time

**Delivered (unreleased):** all eight shipped templates now supply authored difficulty, minute bounds,
skills and suggested roles. Typed JSON and file exports retain these fields; current-access hunt cards
filter by exact level or available time and sort stably by level/time. Generic query-free outlines and
older documents remain explicitly unrated. [Contract and limits](HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66).

- **Phase:** Next (1–3 months) · **Theme:** HG · **Effort:** S · **Impact:** Medium
- **Depends on:** R18 (#146)
- **Links:** —
- **What:** Give each hunt a difficulty (`foundation`, `intermediate`, `advanced`) and an estimated time band
  (for example 30 min, 1–2 h, half a day), set by reviewers in the template data, plus the skills and roles it
  suits. Show them as badges on guide cards and in the builder, and let analysts filter and sort by them.
- **Why:** Teams can match hunts to analyst level and shift length, and training paths (RM-50) can sequence
  them.
- **Acceptance criteria:** Every published hunt has both values; filters work; values come from template data,
  never from runtime computation on report text.

#### RM-67. Progress tracker and checklists

- **Phase:** Next (1–3 months) · **Theme:** HG · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-64, R38 (#180)
- **Links:** roles (ADR 0046)
- **What:** Add per-analyst hunt runs with a checklist per step and decision node: done, skipped (with reason)
  or blocked (for example missing telemetry). Show a progress bar, time spent (optional, started and stopped by
  the analyst) and a "resume where you left off" link. Team leads can see runs by analyst within their recipient
  group.
- **Why:** Hunts span shifts. A tracker keeps them moving and gives leads visibility.
- **Acceptance criteria:** Runs persist across sessions; skipped and blocked steps need a reason; checklist state
  appears in the write-up; role and TLP rules apply to viewing others' runs.

#### RM-68. Query formats, one-click copy and export, and field-mapping profiles

- **Phase:** Next (1–3 months) · **Theme:** HG/DET · **Effort:** L · **Impact:** High
- **Depends on:** R20 (#147)
- **Links:** ADR 0049 (four query languages today)
- **What:**
  - **Formats.** Extend R20 from SPL, KQL, EQL and ES|QL to **Wazuh** (rule XML for the Wazuh ruleset, or a
    query where the console supports it) and **Security Onion** (OQL for Hunt and Elastic queries for its Elastic
    stack). Show the Sigma source alongside every conversion.
  - **One-click actions.** Copy, download as a file, and download all formats as a ZIP with a manifest
    (language, backend version, field profile, TLP).
  - **Field-mapping profiles.** Operator-defined profiles map Sigma fields to their environment's schema:
    ECS, Sysmon, Windows Security, Splunk CIM, Microsoft Defender tables, Google SecOps UDM, or custom names.
    Profiles also set index, sourcetype and time-window defaults. The profile is chosen per user or per instance
    and shown on every query ("Rendered with profile: Splunk CIM Endpoint").
  - **Safety.** Query text comes only from reviewed Sigma templates and profiles, never from report text
    (ADR 0049).
- **Why:** An analyst should never have to rewrite a query for their SIEM or schema. One click, right format,
  right fields.
- **Acceptance criteria:**
  - Each supported format has golden-output tests.
  - Profiles are validated against a schema, and unmapped fields produce a visible warning, never a silently
    wrong query.
  - Copy rechecks current access, as today.
  - Unsupported conversions are shown as "not available for this backend", never as broken text.

#### RM-69. ATT&CK technique context and visuals

- **Phase:** Next (1–3 months) · **Theme:** HG · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-21, R37 (#179)
- **Links:** ADR 0019, ADR 0042, `attack.py`
- **What:**
  - **Technique cards** in each hunt: name, tactic, data components, detection guidance and mitigations from
    the bundled ATT&CK catalogs, plus the cited evidence that links the technique to the guide's subject.
  - **A mini ATT&CK matrix** highlighting the hunt's techniques, with the Navigator layer download.
  - **A "related hunts" strip** for neighbouring techniques in the same tactic.
- **Why:** Visual context helps analysts explain a hunt to others and spot coverage gaps.
- **Acceptance criteria:** Cards use bundled catalog text with version shown; the mini-matrix has a table
  equivalent for accessibility; the Navigator export matches the highlighted cells.

#### RM-71. Sample logs and expected hits for rehearsal

- **Phase:** Later (3–6 months) · **Theme:** HG/TRN · **Effort:** L · **Impact:** High
- **Depends on:** RM-41, RM-36
- **Links:** R21 (#148)
- **What:** Attach synthetic or permissively licensed **sample log sets** to hunts. Each set has benign and
  malicious examples and an **expected-hits manifest** per step: which rows the query should return, and why. In
  **lab mode** (RM-36), an analyst can:
  - Step through the hunt against the sample data in the browser, using the detection test evaluator from
    RM-41 for Sigma-expressible steps.
  - Compare their own answers with the expected hits.
  - Export the sample data (JSON, CSV, NDJSON) to replay it in their own SIEM or lab.
- **Why:** Rehearsal builds confidence and makes training realistic, without touching production data.
- **Acceptance criteria:** Sample data uses reserved address space and `.example` domains; licences are recorded
  per set; expected hits are verified by the evaluator in CI; lab rehearsal never mixes with production hunt
  runs.

#### RM-72. Hunt notebook, evidence capture and template-generated write-up

- **Phase:** Later (3–6 months) · **Theme:** HG/RPT · **Effort:** L · **Impact:** High
- **Depends on:** RM-64, RM-29, R38 (#180)
- **Links:** ADR 0036 (finished products)
- **What:**
  - **Notebook.** A per-run notebook with timestamped entries: notes, query text and profile used, result
    counts, attached files (screenshots, CSV exports) stored with a SHA-256, and links to indicators,
    reports, actors and CVEs.
  - **Evidence capture.** Every entry records who, when and what, and is audited.
  - **Write-up.** One click generates a finished intelligence product (ADR 0036) from a **hunt report
    template**: hypothesis, scope, telemetry used, steps run, findings by decision outcome, evidence list, gaps,
    recommendations, and proposed detections and sightings. The analyst edits it before publishing.
  - **Deterministic assembly.** The write-up is assembled from stored fields and templates only; nothing is
    written by a model.
- **Why:** The write-up is where hunts create lasting value, and it is usually the most tedious part.
- **Acceptance criteria:** Attachments are size-limited and type-checked; the write-up carries the most
  restrictive TLP of its entries; generated text is reproducible from stored data (snapshot tests); every write
  is audited.

#### RM-73. From hunt to detection and sightings

- **Phase:** Later (3–6 months) · **Theme:** HG/DET/IOC · **Effort:** M · **Impact:** High
- **Depends on:** RM-16, RM-52, RM-41
- **Links:** R33 (#150)
- **What:** At the end of a hunt, offer three feedback actions:
  1. **Promote to detection.** Turn a successful hunt step's Sigma query, with its tests and ATT&CK metadata,
     into a detection candidate. It goes through review (RM-77) and the detection-as-code export (RM-52).
  2. **Record sightings.** Record indicators found, with disposition (`true_positive`, `benign_true_positive`,
     `false_positive`) (RM-16), linked to the hunt run.
  3. **Close the loop on requirements.** Update the linked PIR or RFI with the outcome (RM-24).
- **Why:** Hunts that become detections and feed intelligence back are how a program compounds.
- **Acceptance criteria:** Promoted detections keep their provenance (hunt run, guide version, template); no
  detection is published without review and passing tests; sightings carry the hunt run reference.

#### RM-74. Links to actors, campaigns, CVEs and threat guides, plus a freshness signal

- **Phase:** Next (1–3 months) · **Theme:** HG/ADV · **Effort:** M · **Impact:** Medium
- **Depends on:** R15 (#143), R40 (#182)
- **Links:** ADR 0025, ADR 0038, ADR 0049
- **What:**
  - **Link panel.** Every guide shows a "Connected intelligence" panel: linked actors and campaigns (explicit
    analyst links only), CVEs with KEV, EPSS and exploit signals, threat guides, hunt packages and products.
  - **Freshness signal.** A badge shows how current the intel behind the guide is:
    - The date of the newest cited report.
    - The pinned catalog version and date.
    - The template review date.
    - A status: `current`, `aging` or `stale`, using configurable thresholds.
    Guides also show "what changed since" (R40).
- **Why:** Analysts trust guides that say where their evidence comes from and how old it is.
- **Acceptance criteria:** Freshness is computed only from stored dates; thresholds are configurable; stale
  guides show a banner and a link to refresh sources; links respect TLP per reader.

#### RM-75. Shareable hunt-guide format and community packs

- **Phase:** Later (3–6 months) · **Theme:** HG/SHR · **Effort:** L · **Impact:** High
- **Depends on:** R17 (#145), R41 (#152), RM-68
- **Links:** ADR 0034, `docs/TAXII.md`
- **What:**
  - **Portable format.** Publish `insight-hunt-guide` as a documented YAML and JSON format built on R17's
    schema. It holds the stages, decision trees, Sigma sources, field profiles, sample-log references, difficulty,
    time, ATT&CK links, evidence citations, TLP and licence.
  - **Import and export** in the UI, CLI and API, with validation on import; imported guides land in review.
  - **STIX 2.1 and TAXII distribution** through R41, as a hunt-guide object or extension in a TAXII collection.
  - **Community packs.** Signed bundles of guides (for example "Identity hunts pack") with a manifest, publisher,
    licence and provenance. Packs install pinned by digest, like RM-63.
- **Why:** A shareable format lets the community and partners contribute, which multiplies content beyond what
  one team can write.
- **Acceptance criteria:** Round-trip export and import preserves content byte-for-byte for canonical YAML; the
  schema is versioned; signature verification rejects tampered packs; TLP and reuse rules apply on export.

#### RM-76. Hunt-guide UX polish: layout, flow view, shortcuts, dark mode, print

- **Phase:** Next (1–3 months) · **Theme:** HG · **Effort:** M · **Impact:** High
- **Depends on:** RM-64
- **Links:** ADR 0016 (themes), ADR 0017 (readability), ADR 0050
- **What:**
  - **Layout.** A clean three-pane layout on wide screens (steps, content, context and queries), collapsing to
    one column on phones.
  - **Flow view.** A mermaid-rendered hunt-flow diagram, with an accessible list equivalent.
  - **Keyboard shortcuts.** For example `c` to copy the query, `n`/`p` for next and previous step, `e` to add
    evidence, `?` for the shortcut list. Shortcuts are disabled while typing.
  - **Dark mode.** Check the dark theme on every hunt screen.
  - **Print and PDF.** A print stylesheet and a polished PDF with a cover block (title, difficulty, time,
    freshness, TLP), a table of contents and syntax-highlighted, monospaced queries.
  - **Accessibility.** All of it meets the ADR 0017 readability standard.
- **Why:** Polish is what makes users say "wow". Keyboard speed is what makes power users stay.
- **Acceptance criteria:** Axe passes on all hunt screens in light and dark themes; shortcuts are documented
  and don't conflict with browser or screen-reader keys; PDF snapshots are tested; mobile layout is tested.

#### RM-77. Hunt-guide quality gates: linting, backend validation, review and approval

- **Phase:** Next (1–3 months) · **Theme:** HG/QA · **Effort:** M · **Impact:** High
- **Depends on:** RM-68, R20 (#147), R21 (#148), R03 (#158)
- **Links:** ADR 0006
- **What:**
  - **Lint.** A linter for guide templates and queries checks required sections, citation presence, ATT&CK ID
    validity, Sigma syntax, bounded query size (ADR 0049 limits), defang hygiene (R14) and no report text in
    query code.
  - **Backend validation.** Each conversion is checked by its backend's tooling where available (for example
    `sigma check` and backend conversion, offline), in an isolated subprocess.
  - **Review workflow.** A lifecycle of `draft` → `in review` → `approved` → `published` → `retired`, with
    reviewer sign-off, version history and a changelog. Only approved guides are published to TAXII or the
    public view. Tiers from R21 (silver and gold) are shown as quality badges, and the Guide Quality Score gate
    (R03) runs in CI.
- **Why:** "Dazzling" only lasts if every guide is right. Gates keep quality high as content grows, including
  community packs.
- **Acceptance criteria:** CI fails on lint errors in shipped templates; the lifecycle is enforced by
  permissions (roles, ADR 0046); the review history is audited; golden fixtures (R04) pass.

#### RM-78. The "wow" demo path

- **Phase:** Later (3–6 months) · **Theme:** HG · **Effort:** M · **Impact:** High
- **Depends on:** RM-64, RM-68, R36 (#178), RM-71, RM-72, RM-76, RM-36
- **Links:** `demo.py`
- **What:** A scripted, 10-minute demo in lab mode with synthetic data, runnable offline:
  1. Open Threat Hunt and pick "Kerberoasting".
  2. See the cited hypothesis, freshness badge, difficulty and time.
  3. Check telemetry readiness: "Sysmon and Windows Security present; 90-day retention".
  4. Copy the Sigma-derived query in the analyst's SIEM format with their field profile.
  5. Rehearse against sample logs and see expected hits.
  6. Walk the decision tree to a `suspicious` outcome.
  7. Capture evidence in the notebook and generate the write-up.
  8. Promote the step to a detection and export it as detection-as-code.
  The demo comes with a presenter script, screenshots and a short recorded walkthrough.
- **Why:** Investors, design partners and trainees should see the full value in one sitting.
- **Acceptance criteria:** The demo runs from a fresh lab instance in one command; it uses only synthetic data;
  the presenter script is in `docs/`; the demo is re-tested at each milestone gate.

### 5.2 Platform, security by default and single-node reliability (PLT)

#### RM-01. Green nightly, patched image, close #91

- **Phase:** Now (0–30 days) · **Theme:** PLT/QA · **Effort:** S · **Impact:** High
- **Depends on:** none
- **Links:** #91, ADR 0005, ADR 0006, `docs/CI_CD.md`
- **What:** Rebuild the image on a patched `python:3.15-slim` digest, since the open Dependabot branch
  `dependabot/docker/python-3.15-slim` exists. Ship it as a 1.1.x patch so the released-image re-scan passes.
  Then get one complete run of the sharded weekly mutation workflow and close #91.
- **Why:** The nightly failed on 5, 6, 7 and 8 Dec 2026 *(measured)*. On 8 Dec the released v1.1.0 image
  failed Trivy with 6 HIGH OpenSSL findings that already have Debian fixes. A red nightly undermines the
  "proven, not claimed" story, and a stale open issue is the first thing a diligence reviewer notices.
- **Current state:** `.github/workflows/nightly.yml` re-scans the latest released image. `docs/VALIDATION.md`
  (1.1.0) records the mutation job hitting its 120-minute limit and the rework into eight shards.
- **Acceptance criteria:**
  - Seven consecutive green nightlies, including one full weekly mutation run at a score of at least 86%.
  - The released image re-scan reports zero CRITICAL or HIGH findings with an available fix.
  - #91 is closed with links to the passing runs, and `docs/VALIDATION.md` is updated.
  - A runbook note says how to cut a patch release for an image-only CVE in under a day (estimate).

#### RM-02. Release 1.2.0 and remove documentation drift

- **Phase:** Now (0–30 days) · **Theme:** PLT · **Effort:** S · **Impact:** Medium
- **Depends on:** RM-01
- **Links:** `CHANGELOG.md` (Unreleased), ADR 0047, 0049–0052, `docs/RELEASING.md`
- **What:** Tag the unreleased digests, the Investigate workspace and actor playbooks as 1.2.0 through the
  normal release gate. Fix README lines that contradict shipped features. For example, *Scope and known
  limits* still says "No full-text relevance ranking engine or drawn graph visualization yet", but TIP 3.2 /
  ADR 0027 shipped. Prune or archive the roughly 80 remote branches that are 0 commits ahead of `main`.
- **Why:** Users and evaluators read the README and the releases page, not `main`. Drift makes strong work look
  unfinished.
- **Acceptance criteria:** A v1.2.0 release with signed image, fixture and validation notes; a docs-consistency
  test that fails on known stale phrases; fewer than 15 remote branches, each with a purpose.

#### RM-03. Content-Security-Policy and the remaining browser headers

- **Phase:** Now (0–30 days) · **Theme:** PLT · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** [ADR 0054](adr/0054-content-security-policy.md), `docs/SECURITY.md`, `web/boundary.py`
- **What:** Send a strict CSP, using nonces or hashes because NiceGUI injects inline scripts and styles. Start
  with `default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'` and
  `form-action 'self'`, plus a `report-to` endpoint that writes audit events. Add `Permissions-Policy`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`. Roll out in `Content-Security-Policy-Report-Only`
  for one release, then enforce.
- **Why:** ZAP's signed-in active scan flagged the missing CSP as its only medium alert, with Permissions-Policy
  and cross-origin isolation as low alerts. Insight renders untrusted report text all day, so CSP is the last
  line of defence against an XSS slip.
- **Current state:** Strict nonce-based CSP ships in report mode with `INSIGHT_CSP=enforce` available. The
  remaining headers, bounded public diagnostic audit intake, reviewed static NiceGUI assets and enforced
  browser/ZAP gates are implemented. Enforced Chromium checks and axe passed on desktop and phone in both
  themes. Signed-in baseline and active ZAP scans passed with no CSP, Permissions-Policy, COOP or CORP alerts
  at any severity.
- **Acceptance criteria:** ZAP reports no CSP, Permissions-Policy or COOP alerts; Playwright with axe passes on
  every screen with CSP enforced; a test asserts the header on HTML, API and static responses; violations show
  in the audit log.

#### RM-04. Secure by default for any non-loopback deployment

Implementation: [ADR 0055](adr/0055-secure-defaults.md), with a session-only admin self-check and secure
container fixtures. The current defaults supersede the historical 0.6.0 findings in §2.3 and Phase 0.3.

- **Phase:** Now (0–30 days) · **Theme:** PLT · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** TIP 0.3, ADR 0015, `config.py`, `web/app.py`, `docs/RUNBOOK.md`
- **What:**
  1. When the bind address is not loopback, behave as if `INSIGHT_REQUIRE_HARDENED=on` unless the operator
     explicitly sets `off`, which is logged at every start and shown in Settings.
  2. Make `INSIGHT_MFA=on` the default for the built-in operator password. People who sign in through OIDC keep
     the provider's second factor.
  3. Limit `INSIGHT_DEV_NO_AUTH=on` to loopback binds, and make the release image refuse it outright (a build
     argument compiled out of release images). The read-only public view (ADR 0046) is the supported way to
     share TLP:CLEAR without signing in.
  4. Add a start-up self-check page listing every gap from `Settings.hardening_gaps()` (`config.py:184-195`) with a
     fix-it link.
- **Why:** Most real breaches of self-hosted tools come from convenience switches left on. The safe path should
  need no knowledge.
- **Acceptance criteria:** Upgrade notes and a migration path for existing operators; tests for every bind and
  flag combination; the release image refuses open access in a container test; the milestone gate runs with
  defaults only.

#### RM-08. Named, scoped, multiple API keys

**Implemented for review:** ADR 0053, migration 0036. Host-managed independent keys, scoped REST/TAXII/MCP,
source-IP limits, bounded overlap and admin-only Settings inventory. Original legacy access survives migration
only; rotation requires explicit scopes. MCP keys never carry write scopes. No new account or HTTP route.
Create and rotate deliver credentials only to a new mode-0600 `--token-file`, with no stdout token and
recoverable delivery across database acknowledgement failures. POSIX hosts and the Linux container are supported.

- **Phase:** Now (0–30 days) · **Theme:** PLT/INT · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** ADR 0012, ADR 0014, [ADR 0053](adr/0053-scoped-api-keys.md), `models.py` (`ApiKey`),
  `apikeys.py`, `key_scopes.py`, `docs/ARCHITECTURE.md`
- **What:** Allow many active keys, each with a name, owner (person or service), scopes (for example
  `read-intel`, `read-blocklist`, `taxii`, `mcp`, `write-sightings`, `read-feedback`, `admin`), a TLP ceiling, an
  expiry, optional source-IP restrictions and last-used telemetry. Rotate keys without downtime, with an overlap
  window. Show per-key audit and usage in Settings, and add `insight api-key` subcommands.
- **Why:** Every integration (SIEM, SOAR, EDR, outside agents such as Shift, MCP clients) needs its own revocable credential.
  With one key, revoking a leaked SIEM token breaks everything else.
- **Acceptance criteria:** A migration from the single key that keeps it working; the permission matrix extended
  and tested per scope; key creation, rotation and revocation audited; the TAXII, MCP and REST tests pass per
  scope.

#### RM-12. Versioned, documented API (`/api/v1`)

- **Phase:** Next (1–3 months) · **Theme:** PLT/INT · **Effort:** L · **Impact:** High
- **Depends on:** RM-08
- **Links:** `docs/ARCHITECTURE.md` ("API work designed but deferred"), `docs/API.md`, `web/routes/`
- **What:** Deliver the already-designed API work: `/api/v1` with deprecation and sunset headers, a published
  OpenAPI 3.1 contract with typed response models, RFC 9457 problem details, cursor pagination everywhere,
  `202 Accepted` jobs for syncs and large exports, and `Idempotency-Key` on writes. Keep `/api` as an alias for
  one major version. Generate thin Python and TypeScript clients from the contract.
- **Why:** Integrations, the connector SDK, SOAR playbooks and agents all need a contract that will not break
  silently. Today, breaking changes are only listed in CHANGELOG upgrade notes.
- **Acceptance criteria:** A contract test fails on any undeclared change; the OpenAPI spec is published with each
  release; the pagination ends the 200-row inbox ceiling for API callers; a documented deprecation policy
  (at least two minor releases).

#### RM-30. PostgreSQL-first production profile and single-node capacity proof

- **Phase:** Next (1–3 months) · **Theme:** PLT · **Effort:** M · **Impact:** High
- **Depends on:** RM-12
- **Links:** ADR 0030, `benchmarks/performance-budget-postgres.json`, README *Scope and known limits*
- **What:** Make PostgreSQL the documented production default, with SQLite for labs and single-analyst use.
  Publish a reference dataset generator (for example 1M indicators, 100k reports and 10M sightings, as target
  sizes) and published budgets for search, enrichment (RM-18), TAXII paging and exports, all measured on one
  worker. Remove the 200-row UI inbox ceiling through paging. Make the in-process job runner keep analyst
  requests responsive during large syncs: run jobs in bounded chunks, give the job runner a per-tick time budget
  and show job progress.
- **Why:** "How big can it get?" is a standard evaluation question, and the honest answer today is "pilot-scale".
  Insight stays single-worker by decision, so capacity has to come from one node: PostgreSQL, indexing and
  cooperative job scheduling.
- **Acceptance criteria:** Capacity tests on a single worker in the milestone gate, with published p50 and p95
  numbers; index review; documented hardware sizing for one node; analyst-request latency during a large sync
  stays within the performance budget.

#### RM-31. Observability

- **Phase:** Next (1–3 months) · **Theme:** PLT · **Effort:** M · **Impact:** Medium
- **Depends on:** none
- **Links:** TIP 0.5 (`/health`), `jobs.py`
- **What:** Add an authenticated Prometheus `/metrics` endpoint (requests, latency, job queue depth, source sync
  results, enrichment quota use, export counts), structured JSON logs with request IDs, optional OpenTelemetry
  traces, a `/ready` readiness probe, and a sample Grafana dashboard.
- **Why:** Operators need to know when a feed silently stops or a job backs up, especially once integrations
  depend on Insight. On a single worker, job queue depth and job duration are the key health signals.
- **Acceptance criteria:** No secrets or indicator values in metrics labels (tested); the dashboard JSON lives in
  `docs/examples/`; metrics stay off unless configured.

#### RM-32. Tamper-evident audit and audit export

- **Phase:** Next (1–3 months) · **Theme:** PLT · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** README ("Audit events are application records, not tamper-proof logs"), `services/audit.py`
- **What:** Hash-chain audit events, so each event stores the hash of the previous one. Add periodic signed
  checkpoints, a `insight audit verify` command and streaming export to a SIEM (syslog over TLS, HTTPS JSON) or
  to append-only object storage with an object lock.
- **Why:** Regulated buyers, CMMC and FedRAMP assessments, and any serious IR process need audit integrity that
  local database administrators cannot quietly rewrite.
- **Acceptance criteria:** Verification detects an edited, deleted or reordered event in tests; the export is
  resumable; the performance cost is measured and documented.

#### RM-48. Backup and disaster recovery, version 2

- **Phase:** Later (3–6 months) · **Theme:** PLT · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-30
- **Links:** README *Backup and restore*, `insight backup`, milestone-gate restore drill
- **What:** Encrypted backups with key separation, a PostgreSQL point-in-time recovery recipe, documented RPO
  and RTO targets per deployment tier, and verified restore of attachments (PDF and e-mail evidence) and
  configuration. Add single-node restart safety: confirm that jobs left running by a stopped process are
  re-queued on start (`jobs.py`, `_recover`) and that each job type either resumes or restarts cleanly. Add a
  restore-drill report to `docs/METRICS.md`.
- **Why:** A TIP becomes system-of-record quickly, and losing it loses years of analyst judgement. With one
  worker, fast and proven restore is the availability strategy.
- **Acceptance criteria:** The automated drill restores to a fresh instance and verifies the audit chain (RM-32);
  documented recovery for each backend.

#### RM-57. SAML 2.0 and SCIM provisioning

- **Phase:** Deferred until multi-user (was planned for later) · **Theme:** PLT · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-26 (deferred)
- **Links:** ADR 0046 (OIDC only), `oidc.py`
- **What:** SAML 2.0 sign-in for identity providers without OIDC, and SCIM 2.0 for automated joiner, mover and
  leaver handling, with group mapping to roles and recipient groups. Test against Entra ID, Okta and Keycloak in
  the gate, closing the untested providers noted in `docs/VALIDATION.md`.
- **Why:** Enterprise procurement checklists require SCIM, and some organisations still require SAML.
- **Acceptance criteria:** Same security bar as ADR 0046 (signature, audience and replay checks); deprovisioning
  ends sessions within one sync.

#### RM-58. Multi-tenancy for MSSPs and federations

- **Phase:** Deferred until multi-user (was planned for later) · **Theme:** PLT/COM · **Effort:** XL · **Impact:** High
- **Depends on:** RM-26, RM-30
- **Links:** ADR 0003 (single query layer)
- **What:** Tenant isolation on PostgreSQL using row-level security, with a tenant ID on every table and the
  services layer setting the tenant context. Add per-tenant sources, keys, TLP policy, branding and retention, a
  provider console with cross-tenant intel sharing through explicit publish rules, and per-tenant backups and
  exports.
- **Why:** MSSPs and MDR providers are the natural scaling channel for a TIP. Isolation must be designed in, not
  bolted on.
- **Acceptance criteria:** An automated cross-tenant leak test suite (every route, export, TAXII, MCP and job);
  an external pen test (RM-33) re-run on multi-tenant; a migration from single-tenant.

### 5.3 Decisions and maintainership (GOV)

#### RM-05. Record the standing constraints and the integration posture

Completed 9 December 2026: [ADR 0058](adr/0058-integration-posture.md) records the decision approved on
8 December. This item completes documentation only; destination connectors and REST hunt-result intake
retain their own roadmap items and acceptance gates.

- **Phase:** Now (0–30 days) · **Theme:** GOV · **Effort:** S · **Impact:** High
- **Depends on:** none
- **Links:** `ROADMAP.md` ("Taken off the roadmap (26 November 2026)"), `docs/LLM_EXTENSION.md`, ADR 0049, ADR 0039, #16 (closed)
- **What:**
  1. **Reaffirm the two standing constraints of 26 Nov 2026,** which the maintainer reaffirmed on 8 December 2026. Record them
     in `ROADMAP.md` and in this roadmap's [guiding principles](#guiding-principles) (principles 6 and 7):
     - **No AI in Insight.** TIP 3.6 (opt-in LLM proposals) stays off the roadmap. "Insight writes nothing with
       a model" (`docs/LLM_EXTENSION.md`). Hunt guides carry no runtime model content (ADR 0049).
     - **Single worker.** TIP 3.5 (multi-worker deployments) stays off the roadmap, and #16 stays closed.
       Rate limits stay in memory, and the job runner stays in-process.
  2. **External agents are read-only consumers.** Record in the MCP guide (`docs/MCP.md`) and ADR 0039 that
     outside agents, such as Shift, may query Insight through the read-only MCP endpoint, and that Insight never
     calls or embeds a model.
  3. **Integration posture:** [ADR 0058](adr/0058-integration-posture.md), accepted from the 8 December 2026
     decision. Future connectors may push labelled, expiring indicators and detection content to
     operator-named EDR and SIEM destinations under its handling, permission, egress, audit and recovery
     requirements. It authorizes no telemetry search or push without an explicit per-destination switch,
     and does not reverse the constraints above.
- **Why:** Clear standing constraints keep the decision history trustworthy. They also shape the design:
  deterministic, evidence-first content, and reliability work on one node.
- **Acceptance criteria:** The standing-constraints note is on `ROADMAP.md` and cites the 26 Nov decisions and
  the maintainer's 8 December 2026 reaffirmation. The MCP guide states the read-only boundary for outside agents. The integration
  posture ADR is written and accepted (the decision is already approved). No roadmap item adds model features or multiple workers.

#### RM-11. Second-maintainer readiness

- **Phase:** Now (0–30 days) · **Theme:** GOV · **Effort:** S · **Impact:** Medium
- **Depends on:** none
- **Links:** `CONTRIBUTING.md`, `AGENTS.md`, `docs/REVIEW_GUIDE.md`
- **What:** Add a `CODEOWNERS` file, a "first week as a maintainer" guide (architecture tour, how to cut a
  release, how to triage the nightly) and a labelled `good-first-issue` set from this roadmap. Write down the
  agent-assisted development workflow and its human review gates. Record the bus-factor plan (who holds release
  approval, signing identity and repository admin).
- **Why:** The commit history shows one human author working with coding agents. That is efficient, but
  evaluators will ask whether anyone else could carry the project.
- **Acceptance criteria:** A new contributor can set up, run the test tiers and open a passing PR using only the
  docs (to be tested with one outside volunteer); release approval has a documented backup.

### 5.4 Quality and published trust (QA)

#### RM-07. Extraction corpus, phase 1, and two known defects

- **Delivered:** 279 attributed entries, both hash regressions fixed, per-kind 95% Wilson intervals in CI,
  and exact per-entry labels alongside the unchanged one-point gate. Published excerpts and constructed
  cases are counted separately. See [the corpus notes](../tests/corpus/README.md) and
  [ADR 0056](adr/0056-extraction-corpus-and-hash-boundaries.md).
- **Phase:** Now (0–30 days) · **Theme:** QA/IOC · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** TIP 1.7 (#9), ADR 0007, `docs/EXTRACTION.md`, `scripts/benchmark_extraction.py`, `tests/corpus/`
- **What:**
  - Fix MD5 false positives taken from inside longer hex strings, and the missed SHA-256 in
    `notional-salt-meridian` (MD5 precision 66.7%, SHA-256 recall 80%, *measured*).
  - Grow the labelled corpus from 39 entries to at least 250 (target, estimate). Use permitted public
    advisories (CISA, NCSC, CERT-EU and vendor research with reuse rights), each with its source, licence and
    labelling notes. Cover every indicator kind, defanging styles, tables, PDFs, non-English text and adversarial
    cases such as hashes split across lines and IPs inside version strings.
  - Report per-kind results with confidence intervals, not just overall numbers.
- **Why:** "98% precision" on 39 snippets will not survive diligence. A large, published, permissively licensed
  corpus is a moat, and it measures every extraction change against a stable, published baseline.
- **Acceptance criteria:** Both defects fixed with regression entries; at least 250 entries with
  `source`/`licence` fields; per-kind precision and recall with 95% intervals in CI output; the CI regression
  gate unchanged.

#### RM-09. Public metrics and trust page

- **Phase:** Now (0–30 days) · **Theme:** QA · **Effort:** S · **Impact:** Medium
- **Depends on:** RM-01, RM-07
- **Links:** `docs/VALIDATION.md`, `docs/CI_CD.md`
- **What:** Add a generated `docs/METRICS.md`, refreshed by CI, covering test counts, branch coverage, the
  mutation score, per-kind extraction metrics with sample size, the hunt Guide Quality Score (R02), ZAP results,
  image CVE status, SBOM and provenance links, and the date of the last independent review (RM-33).
- **Why:** It turns engineering quality into evidence that users and investors can check without reading CI
  logs.
- **Acceptance criteria:** Generated from CI artifacts, never typed by hand; linked from the README; stale data
  (older than 8 days) is flagged.

#### RM-33. Independent penetration test and code review

- **Phase:** Next (1–3 months) · **Theme:** QA · **Effort:** M (internal effort; vendor calendar time extra) · **Impact:** High
- **Depends on:** RM-03, RM-04, RM-08
- **Links:** `SECURITY.md`, `docs/REVIEW_GUIDE.md`
- **What:** Commission an external web application pen test and a focused code review (authentication, OIDC,
  TLP enforcement, egress, parsers). Publish a summary letter and fix all high and medium findings before
  publishing. Optionally, run a time-boxed public bug bounty or a responsible-disclosure hall of fame.
- **Why:** Almost all security review so far was done by the same agent-assisted process that wrote the code, as
  `docs/VALIDATION.md` itself notes for earlier releases. Independent evidence changes the conversation.
- **Acceptance criteria:** A report on file; findings tracked as issues; a public summary in `docs/METRICS.md`
  (RM-09).

#### RM-51. Extraction corpus, phase 2, and a published benchmark

- **Phase:** Later (3–6 months) · **Theme:** QA · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-07, RM-17
- **Links:** `docs/EXTRACTION.md`
- **What:** Grow to at least 1,000 labelled entries (target) across all indicator kinds and languages. Measure
  inter-annotator agreement on a sample, publish the corpus under a permissive licence where source terms allow,
  and publish a comparison against other open extractors (for example iocextract or ioc-finder) using the same
  method.
- **Why:** A public, reproducible benchmark turns "precision-first" into a credible, citable claim, and gives the
  community a reason to contribute.
- **Acceptance criteria:** Corpus licence and provenance per entry; the comparison script in `scripts/`; results
  in `docs/METRICS.md` with sample sizes.

### 5.5 SOC triage and enrichment (TRI)

#### RM-18. Triage enrichment API and bulk lookup

- **Phase:** Next (1–3 months) · **Theme:** TRI · **Effort:** M · **Impact:** High
- **Depends on:** RM-12, RM-14
- **Links:** `services/entities.py`, `services/confidence.py`, `services/sightings.py`, `services/cves.py`, `mcp.py` (`get_indicator`)
- **What:** Add `POST /api/v1/enrich`, which takes up to 1,000 mixed observables (IPs, domains, URLs, hashes,
  CVEs, e-mail addresses) and returns, per value:
  - The verdict, the confidence with its explanation, and the lifecycle state.
  - Allowlist hits, sightings, and linked reports, actors, campaigns and ATT&CK techniques.
  - KEV and EPSS data for CVEs, and the TLP of everything returned.
  It reads only from Insight's own data, and cached enrichment is marked as such. Add a matching **Quick lookup**
  bulk-paste screen with CSV export, and a webhook-friendly compact format for SOAR.
- **Why:** The most common SOC question is "have we seen this, and do we care?" Today it takes several calls or
  screens. One fast call makes Insight the first stop for every alert and SOAR playbook.
- **Acceptance criteria:** p95 under 500 ms for 100 observables on the PostgreSQL reference dataset (target,
  RM-30); TLP ceilings per key enforced and tested; no outbound lookups unless explicitly requested and approved;
  defanged input accepted.

### 5.6 Indicator lifecycle (IOC)

#### RM-10. Operator allowlists for known-good values

- **Phase:** Now (0–30 days) · **Theme:** IOC · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** `flags.py`, ADR 0033, `GET /api/iocs/blocklist`
- **What:** Add operator-managed allowlists for domains (with subdomain matching), CIDRs, hashes, URLs and
  e-mail domains. Support imports from the organisation's own asset lists and optional curated lists (for
  example the Tranco or Cisco Umbrella top lists, cloud provider IP ranges and Microsoft 365 endpoints), each with
  its source, licence and refresh date. Allowlisted values carry a warning in the reader, are kept out of
  blocklists, sensor rules and TAXII by default, and show why.
- **Why:** False positives that block business traffic are the fastest way for a SOC to stop trusting a TIP.
  Today's warnings cover a fixed set of reserved and big-vendor values only.
- **Acceptance criteria:** CRUD in the UI, CLI and API; exports exclude allowlisted values, and a test plants one
  in every export path; allowlist changes are audited; per-list hit counts are shown.

#### RM-14. Indicator expiry and lifecycle states

- **Phase:** Next (1–3 months) · **Theme:** IOC · **Effort:** M · **Impact:** High
- **Depends on:** RM-10
- **Links:** ADR 0033, `services/confidence.py` (`HALF_LIFE_DAYS`, per-source `half_life_days`), verdict end dates, TAXII revocation (ADR 0034)
- **What:** Build on the existing half-life decay. Add explicit lifecycle states (`active`, `aging`, `expired`,
  `revoked`, `false_positive`) and per-kind, per-source expiry policies, such as "IPs expire from blocklists at
  confidence below 40 or 90 days without a sighting" (example values). Expired or revoked indicators leave
  blocklists, sensor rules and TAXII reviewed collections, and TAXII serves them as `revoked`/`valid_until` so
  downstream SIEMs and EDRs stop alerting. A "recertify" queue lets analysts review what is about to expire.
- **Why:** Stale IOCs cause alert fatigue and business-impacting blocks. Decay already lowers scores, but nothing
  ever removes an indicator from the feeds that act on it.
- **Acceptance criteria:** The policy is configurable in the UI and CLI and audited; STIX exports carry
  `valid_until` and `revoked`; a test proves an expired IP leaves every export path; a dashboard counts indicators
  by state and kind.

#### RM-15. False-positive workflow

- **Phase:** Next (1–3 months) · **Theme:** IOC/TRI · **Effort:** M · **Impact:** High
- **Depends on:** RM-10, RM-14, RM-16
- **Links:** ADR 0033 (source statistics already show rejection rates), `ui/verdicts.py`
- **What:** Add a one-click "false positive" action from the reader, the indicator explorer, the API and inbound
  sightings, with a reason taxonomy (shared hosting, CDN, sinkhole, security vendor, research scanner, internal
  asset, parser error). An FP can promote the value to an allowlist, lowers the reporting source's statistics and
  is shared downstream as revoked or negative sightings where policy allows.
- **Why:** Analysts need a single place to kill a bad indicator everywhere, and sources that keep producing FPs
  should lose weight visibly.
- **Acceptance criteria:** FP decisions are audited and reversible; source reliability statistics show FP rates;
  an FP-marked value is removed from all exports within one job cycle.

#### RM-16. Sightings feedback, version 2

- **Phase:** Next (1–3 months) · **Theme:** IOC/TRI · **Effort:** M · **Impact:** High
- **Depends on:** RM-08
- **Links:** ADR 0035, `models.py` (`Sighting`), `services/sightings.py`, R33 (#150)
- **What:** Add a disposition to sightings (`true_positive`, `benign_true_positive`, `false_positive`,
  `blocked`, `unknown`), plus the detection or rule that fired, an asset criticality band and optional STIX 2.1
  Sighting import. Batch ingest via `POST /api/v1/sightings:batch` for SIEMs and EDRs. Confidence uses the
  disposition with an explanation ("seen 14 times as TP in your SOC in 7 days"). Align the shape with the hunt
  results contract (R33).
- **Why:** The `Sighting` model today records when, where and by whom, and explicitly not what was done.
  Disposition is what turns sightings into a learning loop for IOC quality and detection tuning.
- **Acceptance criteria:** Backward-compatible API; each disposition has a documented effect on confidence and
  tests; per-source and per-feed TP and FP rates appear in source statistics.

#### RM-17. More indicator kinds, precision-first

- **Phase:** Next (1–3 months) · **Theme:** IOC · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-07
- **Links:** ADR 0007, review D2, `extraction.py`, `docs/EXTRACTION.md`
- **What:** Add, one kind at a time with corpus entries first:
  - Network fingerprints: JA3, JA3S, JA4 and JA4+ variants, and X.509 certificate SHA-1 and SHA-256.
  - File and host artifacts: file names and paths (only when explicitly marked), Windows registry keys, mutex
    names, named pipes, scheduled task names.
  - Fuzzy hashes: ssdeep, TLSH, imphash, authentihash.
  - Infrastructure and finance: ASNs, cryptocurrency wallet addresses (BTC, ETH, XMR), user agents (only when
    explicitly marked).
  - Cloud and identity identifiers, covered in RM-43.
  Each kind gets canonicalisation, warnings and STIX and MISP mappings.
- **Why:** Modern reports and hunts lean on TLS fingerprints, host artifacts and fuzzy hashes. Precision-first
  extraction of these is hard, which is exactly why doing it well is valuable.
- **Acceptance criteria:** Each kind has at least 20 labelled positive and negative corpus entries (target),
  precision of at least 97% on them before enabling, STIX pattern and MISP attribute round-trip tests, and appears
  in exports only after review.

### 5.7 Detection engineering (DET)

#### RM-21. ATT&CK coverage map: threat versus defence

- **Phase:** Next (1–3 months) · **Theme:** DET/HUNT · **Effort:** M · **Impact:** High
- **Depends on:** R20 (#147), R30 (#173), R37 (#179)
- **Links:** `attack.py`, ADR 0019, ADR 0042, `services/threat_profiles.py`
- **What:** Combine three layers into one heatmap, plus a Navigator export:
  - Techniques that matter: from PIRs, industry profiles and tracked actors.
  - Techniques with detection content: Sigma and other rules mapped to techniques.
  - Techniques with telemetry: the R30 inventory.
  The output is a ranked gap list ("used by 6 tracked actors, no detection, telemetry present: build a
  detection") that links to hunt guides and RFIs. Covers Enterprise, Mobile and ICS domains.
- **Why:** This is the threat-informed defence view leadership and detection engineers both ask for. It is
  common in commercial TIPs and rare in open-source ones.
- **Acceptance criteria:** Reproducible scores with an explanation per cell; multi-layer Navigator JSON export;
  sensible empty states when there is no telemetry inventory; tests on a synthetic profile.

#### RM-41. Detection test harness with sample logs

- **Phase:** Later (3–6 months) · **Theme:** DET · **Effort:** L · **Impact:** High
- **Depends on:** R20 (#147)
- **Links:** R21 (#148, verification harness and tiers), `services/rules.py`
- **What:** Attach true-positive and true-negative sample events to Sigma rules, stored as data and drawn from
  synthetic or permissively licensed datasets. Run them through a local evaluator (pySigma-based or an
  embedded rule engine) in an isolated worker, and record pass or fail per rule and backend. Results feed R21's
  silver and gold tiers.
- **Why:** "Detection as code" needs tests. This is what makes Insight's detection content trustworthy enough to
  push into SIEMs (RM-19, RM-52).
- **Acceptance criteria:** Every published Sigma rule has at least one positive and one negative test (target);
  a CI gate on the shipped content; test data licences recorded.

#### RM-52. Detection-as-code export

- **Phase:** Later (3–6 months) · **Theme:** DET/INT · **Effort:** L · **Impact:** High
- **Depends on:** R20 (#147), RM-41
- **Links:** ADR 0034, hunt packages over TAXII
- **What:** Export detection content as a Git repository layout with Sigma sources, converted queries per backend,
  tests, ATT&CK metadata and a changelog. Sync to the operator's own GitHub or GitLab repository through pull
  requests (operator token, off by default). Ship CI templates that run conversion and tests, and import detection
  status back (deployed, tuned, retired) as feedback.
- **Why:** Mature detection teams run detection-as-code pipelines. Insight should feed them, not replace them.
- **Acceptance criteria:** Round-trip import of the exported repository; PRs are never merged automatically; TLP
  and reuse filters are applied before export.

### 5.8 Vulnerability intelligence (VULN)

#### RM-22. Vulnerability prioritisation, version 2

- **Phase:** Next (1–3 months) · **Theme:** VULN · **Effort:** L · **Impact:** High
- **Depends on:** RM-14
- **Links:** ADR 0023, 0024, 0028, `cve_priority.py`, `exploit_signals.py`, `services/cves.py`
- **What:**
  - **Technology-stack watchlist:** vendors, products and versions as CPEs or purl, imported from a CSV or an
    SBOM in CycloneDX or SPDX.
  - **Relevance ranking:** CVEs scored by whether they affect your stack.
  - **CISA SSVC decision support**, with each decision explained.
  - **EPSS trend** over time, **KEV due dates**, and exploitation evidence from reports and sightings.
  - **Broader advisory intake:** vendor CSAF 2.0 feeds and other public advisory feeds via operator sources (TIP
    4.5).
  - **A weekly "patch these first" product.**
  Exposure data such as scanner results comes in only as imported metadata. Insight does not scan.
- **Why:** Vulnerability management teams drown in CVSS. Relevance plus exploitation plus SSVC is how mature
  teams prioritise, and Insight already has the KEV, EPSS and exploit-signal pieces.
- **Acceptance criteria:** A ranked list states its rules and reasons, as the existing *Prioritised CVEs* tab
  does; SBOM import tests; SSVC outputs match CISA's published decision tree on test cases.

### 5.9 Incident support (IR)

#### RM-23. Incident-support workspace

- **Phase:** Next (1–3 months) · **Theme:** IR · **Effort:** L · **Impact:** High
- **Depends on:** RM-18 (parts for several people wait for RM-26, deferred)
- **Links:** ADR 0029 (cases), ADR 0036 (products replaced cases), `services/cases.py`
- **What:** Add an incident-scoped intelligence workspace, not a case-management or SOAR tool. An incident record
  (an external ticket ID plus a title) collects:
  - Observables pasted or pushed by the IR tool, bulk-enriched via RM-18.
  - Matching reports, actors and techniques.
  - RFIs raised during the incident, and a dated intelligence timeline.
  It ends in a finished product such as a post-incident intelligence report (RM-29), with sightings written back.
  Restricted labels (AMBER+STRICT and RED) follow recipient groups.
- **Why:** IR teams need intel context fast and in one place. ADR 0036 rightly moved cases toward products, but
  there is no longer a place to hold live incident observables.
- **Acceptance criteria:** Respects ADR 0036 (no SOAR features: no playbooks, no response actions); links to
  Jira or ServiceNow tickets (RM-27); an incident's TLP is the most restrictive of its contents, as for cases;
  closing an incident can generate a product draft.

#### RM-27. Ticketing and chat integrations

- **Phase:** Next (1–3 months) · **Theme:** IR/INT · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-13
- **Links:** ADR 0022, `alerts.py`
- **What:** Add destination plugins for Jira and ServiceNow (create or update an issue from an RFI, product, hunt
  package, KEV alert or incident, with a backlink) and for Microsoft Teams (alerts, alongside Slack, Mattermost and
  Google Chat). Only titles, labels and links within each destination's TLP limit, as alerts do today.
- **Why:** Work happens in tickets. Intel that cannot create or link a ticket gets lost.
- **Acceptance criteria:** Recorded-API contract tests; per-destination TLP limits enforced; every outbound call
  audited; no report text sent unless the destination's policy allows it.

### 5.10 Adversaries and requirements (ADV)

#### RM-24. Intelligence requirements program, version 2

- **Phase:** Next (1–3 months) · **Theme:** ADV/RPT · **Effort:** M · **Impact:** Medium
- **Depends on:** none for the single-user parts (parts for several people wait for RM-26, deferred)
- **Links:** ADR 0032, `services/requirements.py`, `services/requirement_matches.py`
- **What:** Add a stakeholder register (team, role, decisions supported), PIR owners and review dates, a
  collection plan that maps each PIR to the sources and enrichments that answer it, coverage gaps ("PIR-3 has no
  source producing matches in 60 days"), stakeholder satisfaction ratings on answers, and an annual PIR review
  export.
- **Why:** Mature CTI programs are judged on whether they answer stakeholders' requirements. Insight already
  has PIRs and RFIs, the rare part, and this completes the cycle.
- **Acceptance criteria:** Every PIR shows its owner, sources, last answer and satisfaction; a collection-gap
  report; RFIs can be routed to recipient groups.

#### RM-25. Adversary, campaign and malware tracking, version 2

- **Phase:** Next (1–3 months) · **Theme:** ADV · **Effort:** M · **Impact:** Medium
- **Depends on:** R16 (#144)
- **Links:** ADR 0025, 0038, `services/actors.py`, `services/campaigns.py`, `services/software.py`, `services/actor_timeline.py`
- **What:**
  - **Analyst-defined activity clusters** (unattributed groupings, UNC-style) with explicit evidence links and
    merge or split history.
  - **Malware family records** with versions, capabilities, configuration fields (metadata only) and YARA links.
  - **Diamond Model fields** on campaigns.
  - **"What changed since"** per actor: new reports, techniques, infrastructure and CVEs, with dates.
  - **Watch actors**, which feeds alerts (ADR 0022).
  No automated attribution: every link stays an analyst decision with evidence.
- **Why:** Actor tracking is core to CTI teams and threat briefings, and clusters are how real teams handle
  activity before attribution.
- **Acceptance criteria:** Clusters export as STIX `intrusion-set` with confidence and analyst notes; change feeds
  are tested with fixtures; the no-inference rule is covered by tests, as ADR 0025 and 0038 require today.

### 5.11 Finished intelligence and leadership reporting (RPT)

#### RM-29. Finished-intelligence templates, dissemination and feedback

- **Phase:** Next (1–3 months) · **Theme:** RPT · **Effort:** M · **Impact:** Medium
- **Depends on:** none for the single-user parts (parts for several people wait for RM-26, deferred)
- **Links:** ADR 0036, `services/products.py`, `product_pdf.py`, `product_markdown.py`
- **What:** Add product templates: flash alert, spot report, INTSUM (daily or weekly), threat assessment, actor
  profile, vulnerability advisory, post-incident intelligence report and executive brief. Each has required
  sections, ICD 203 language checks and a reading-level check (ADR 0017). Add dissemination to recipient groups
  with read receipts in the workspace, and a one-click consumer feedback form (useful, timely, actionable,
  comments) that feeds PIR satisfaction (RM-24).
- **Why:** Products that are consistent, routed to the right audience and measured are what a CTI program's
  leadership value is judged on.
- **Acceptance criteria:** Templates are data files with tests; feedback is stored per version; TLP is enforced
  on every dissemination path.

#### RM-53. Leadership reporting and program metrics

- **Phase:** Later (3–6 months) · **Theme:** RPT · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-16, RM-21, RM-24, RM-29
- **Links:** ADR 0020 (landscape), ADR 0047 (digests)
- **What:** A leadership dashboard and a monthly or quarterly program report covering:
  - PIR satisfaction and coverage, and time from collection to dissemination.
  - Indicators that produced true-positive sightings.
  - Detection coverage change against tracked threats.
  - KEV exposure (RM-22) and top risks in plain language.
  It is exportable as PDF with TLP labels.
- **Why:** CTI programs are funded on demonstrated outcomes. Insight can measure them because it owns the cycle.
- **Acceptance criteria:** Each metric's definition is documented and tested; the dashboard degrades gracefully
  when data is missing; the reading-level standard is met.

### 5.12 Malware and phishing hand-offs (MAL)

#### RM-28. Phishing and e-mail import

- **Phase:** Next (1–3 months) · **Theme:** MAL · **Effort:** L · **Impact:** High
- **Depends on:** RM-17
- **Links:** `pdf_import.py`, `_pdf_worker.py` (isolation pattern), e-mail indicator kind (review D2)
- **What:** Import `.eml` and `.msg` files through an isolated parser worker. Extract the following, all
  defanged and kept as evidence with the original file's SHA-256:
  - Headers (Received chain, SPF, DKIM and DMARC results, reply-to mismatch, sender infrastructure).
  - Body URLs, including those behind HTML anchors, QR codes in images and URL shorteners (no fetching).
  - Attachment names, types and hashes, never executed or opened.
  Produces a report in review like any other. Optional hand-off of URLs and hashes to the operator's sandbox
  (RM-54) or URL scanners (urlscan.io and others) with per-lookup approval.
- **Why:** Phishing triage is the highest-volume blue-team task. Turning reported phish into reviewed IOCs,
  linked campaigns and blocklist entries is a daily workflow.
- **Acceptance criteria:** The parser worker has no network and a time and size limit; a labelled phishing corpus
  of at least 30 samples (synthetic or permitted, target); personal-data warnings carried as for e-mail
  indicators.

#### RM-54. Sandbox and malware-analysis report import

- **Phase:** Later (3–6 months) · **Theme:** MAL · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-13
- **Links:** `ROADMAP.md` (a malware sandbox is out of scope), ADR 0043 (per-lookup approval pattern), `abusech.py`
- **What:** Enrichment plugins that **pull existing analysis reports by hash or URL** from the operator's own
  sandbox accounts or instances: CAPE (self-hosted), Joe Sandbox, ANY.RUN, Hybrid Analysis, VMRay, Recorded
  Future Triage and VirusTotal. They keep metadata, network and host IOCs, ATT&CK tags and links, as candidate
  observables in review. Optional **submission** of a URL or file is a separate, per-item, approved action. Files
  are never stored or executed by Insight.
- **Why:** Analysts already use sandboxes. Bringing their output into the evidence chain saves copy and paste
  and keeps provenance, without making Insight a sandbox.
- **Acceptance criteria:** Each provider is off until configured; per-lookup approval; licence and reuse terms in
  the plugin manifest; no sample bytes stored (tested).

### 5.13 Attack surface, brand and typosquats (EASM)

#### RM-42. External attack surface, brand and typosquat monitoring

- **Phase:** Later (3–6 months) · **Theme:** EASM · **Effort:** L · **Impact:** High
- **Depends on:** RM-13, RM-14
- **Links:** ADR 0037 (certificate transparency, RDAP and passive DNS on request), ADR 0031, ADR 0043 (Shodan and Censys with approval)
- **What:** Add an operator-owned **Assets and brands** register: domains, brand names, executives' names
  (optional and sensitive), IP ranges and apps. On opt-in schedules:
  - Generate typosquat and lookalike permutations (homoglyphs, bitsquats, TLD swaps, keyword combinations).
  - Watch certificate transparency for matches and check new registrations via RDAP.
  - Score lookalikes (MX records present, web content hash, parked or not).
  - Watch owned IP ranges through the operator's Shodan or Censys keys for new exposed services.
  Matches become reports in review and alerts, never automatic blocks or takedowns. A takedown-request product
  template helps.
- **Why:** Brand and lookalike-domain phishing, and newly exposed services, are top initial-access vectors that
  every blue team must watch. Insight already has the CT, RDAP and Censys plumbing.
- **Acceptance criteria:** Each provider is off until switched on, with egress and quota limits; a permutation
  engine with unit tests and an IDN homoglyph corpus; personal data handling documented.

### 5.14 Cloud, identity and SaaS (CLD)

#### RM-43. Cloud, identity and SaaS threat intelligence

- **Phase:** Later (3–6 months) · **Theme:** CLD · **Effort:** L · **Impact:** High
- **Depends on:** RM-17, R24 (#167)
- **Links:** ADR 0019, ADR 0042, ADR 0040
- **What:**
  - **Indicator kinds:** cloud provider account and tenant IDs, IAM role and app registration IDs, OAuth client
    IDs, and AWS access key ID prefixes (marked as a secret-exposure signal, never stored in full beyond what
    the report shows).
  - **Source templates** for cloud and SaaS provider security bulletins (AWS, Azure, Google Cloud, Okta, GitHub
    and others) via operator feeds.
  - **A SaaS incident tracker** linking vendor breaches to the operator's SaaS inventory (RM-22 watchlist).
  - **ATT&CK cloud and identity filters** (IaaS, SaaS, Office Suite and Identity Provider platforms).
  - **Hunt families** delivered by R24.
- **Why:** Identity and cloud control-plane attacks (token theft, OAuth consent abuse, federation tampering) now
  dominate intrusions. A modern TIP must treat them as first-class.
- **Acceptance criteria:** Precision-first corpus entries for each new kind; SaaS inventory import; ATT&CK
  platform filtering in Investigate and coverage (RM-21).

### 5.15 Sharing (SHR)

#### RM-26. Recipient groups and per-user TLP ceilings

- **Phase:** Deferred until multi-user (was planned for later) · **Theme:** SHR/PLT · **Effort:** L · **Impact:** High
- **Depends on:** none
- **Links:** ADR 0046 ("Per-user TLP ceilings and recipient groups" deferred), ADR 0009, 0013, 0014, README *Handling sensitive intelligence*
- **What:** Add recipient groups (teams and external partners), per-person and per-group TLP ceilings, and
  AMBER+STRICT and RED handling bound to named recipients. Distribution lists for products and alerts use these
  groups. OIDC group claims map to recipient groups.
- **Why:** README today says "roles decide what people may do, not which labels they may read". TLP 2.0 is about
  recipients, so multi-team use and real sharing both need this.
- **Acceptance criteria:** A TLP sweep test plants restricted content and checks every read path (UI, API, TAXII,
  MCP, exports, alerts, digests) per group; group changes are audited; the existing single-team behaviour is the
  default.

#### RM-44. Sharing, version 2: TAXII write, MISP sync and ISAC onboarding

- **Phase:** Later (3–6 months) · **Theme:** SHR · **Effort:** L · **Impact:** High
- **Depends on:** none for the single-user parts (parts for several people wait for RM-26, deferred)
- **Links:** ADR 0026, ADR 0040, `taxii.py`, `taxii_client.py`, `misp_remote.py`, `docs/MISP.md`, `docs/TAXII.md`
- **What:**
  - **TAXII 2.1 write:** optional inbox collections where trusted partners or tools can `POST` STIX objects into
    a review queue, never straight into reviewed intel.
  - **Scheduled two-way MISP sync** with MISP sharing groups mapped to recipient groups, and distribution levels
    mapped to TLP.
  - **Onboarding profiles** for common sharing communities: ISACs and ISAOs, national CERTs and CISA AIS, as
    configuration templates covering endpoints, TLP floors, reuse terms and sharing agreements. Profiles do not
    bundle credentials or claim membership.
  - **Live interoperability tests** against OpenCTI, MISP and a third-party TAXII server.
- **Why:** Sharing communities are how mid-size blue teams punch above their weight. VALIDATION.md notes live
  third-party TAXII interoperability is unverified.
- **Acceptance criteria:** Interoperability tests in the milestone gate using containers; inbound objects always
  land in review; per-community TLP and reuse enforcement tested.

#### RM-61. Federated sharing between Insight instances

- **Phase:** Future (6–12+ months) · **Theme:** SHR · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-44 (per-partner groups wait for RM-26, deferred)
- **Links:** ADR 0026
- **What:** Instance-to-instance trust groups using TAXII 2.1 with mutual TLS or signed objects. Add per-partner
  TLP and reuse policy, sightings exchange (anonymised counts where agreed) and a partner directory. Peer
  community feeds can become a network effect.
- **Why:** MISP's community network is its moat. A lighter, evidence-first sharing mesh could be Insight's.
- **Acceptance criteria:** Signed-object verification; partner revocation; sharing audit per partner.

### 5.16 Integrations and SDK (INT)

#### RM-13. Connector and plugin SDK

- **Phase:** Next (1–3 months) · **Theme:** INT · **Effort:** L · **Impact:** High
- **Depends on:** RM-12
- **Links:** `connectors.py`, `source_registry.py`, ADR 0021, ADR 0040, `egress.py`
- **What:** Split `connectors.py` by source. Define three plugin types, each registered through Python entry
  points:
  - **Source**, which pulls intelligence in.
  - **Enrichment**, a per-indicator lookup that needs approval.
  - **Destination**, which pushes indicators, detections or products out.
  Each plugin ships a manifest declaring its egress hosts, credentials (by environment variable name only),
  reuse and licence terms, TLP floor and ceiling, rate limits and data retained. All network access goes through
  `egress.py`; plugins cannot open sockets themselves. Provide a test kit with recorded-response fixtures and a
  contract-test harness.
- **Why:** Breadth of connectors is where OpenCTI and commercial TIPs win. A safe SDK lets the community (and
  coding agents) add connectors without weakening the egress and licensing guarantees.
- **Acceptance criteria:** Every existing source and enrichment ported with no behaviour change (the existing
  tests pass); an example third-party plugin in a separate repository; plugins start off and are listed in
  Settings with their manifest; an architecture test blocks direct `httpx` use in plugins.

#### RM-19. SIEM integrations, wave 1

- **Phase:** Next (1–3 months) · **Theme:** INT · **Effort:** L · **Impact:** High
- **Depends on:** RM-05 (integration posture ADR), RM-08, RM-13, RM-14
- **Links:** `docs/TAXII.md`, `docs/IOC_EXPORT.md`, `docs/VALIDATION.md` ("a real SIEM remains unverified")
- **What:** Ship destination plugins and tested recipes, standards-first:
  - **Microsoft Sentinel:** TAXII data connector recipe, then a native push through the Sentinel threat
    intelligence upload API, with expiry mapped to `valid_until`.
  - **Splunk Enterprise Security:** threat intelligence management via TAXII or REST, plus a lightweight
    technology add-on (TA) that pulls the blocklist and pushes sightings back.
  - **Elastic Security and OpenSearch:** the Threat Intel TAXII integration recipe, plus a native index writer
    that uses ECS `threat.indicator.*` fields.
  - **Google SecOps (Chronicle):** IOC ingestion via its ingestion API or a TAXII recipe.
  - **IBM QRadar:** reference sets and the Threat Intelligence app via TAXII.
  - **Wazuh and Security Onion:** CDB lists and intel files, building on the existing Security Onion hunt
    examples (ADR 0049).
  Each destination carries TLP and reuse checks, expiry propagation and a sightings return path (RM-16).
- **Why:** The README promises "feeds your hunting and response tools". Proving it against real SIEMs is the
  biggest credibility gap for SOC buyers, and VALIDATION.md says so.
- **Acceptance criteria:** Each destination has an integration test against a real container where licensing
  allows (Elastic, OpenSearch, Wazuh, Splunk's trial container), with recorded-API contract tests for SaaS
  products. A recipe page per destination; validation results recorded in `docs/VALIDATION.md`; each destination
  is off until configured.

#### RM-45. SOAR, EDR and XDR integrations, wave 2

- **Phase:** Later (3–6 months) · **Theme:** INT · **Effort:** L · **Impact:** High
- **Depends on:** RM-05 (integration posture ADR), RM-13, RM-14, RM-16, RM-18
- **Links:** `GET /api/iocs/blocklist`
- **What:**
  - **EDR and XDR destinations:** CrowdStrike Falcon (IOC Management), Microsoft Defender for Endpoint (Indicators
    API), SentinelOne (Threat Intelligence IOCs) and Palo Alto Cortex XDR. Push only reviewed, unexpired,
    non-allowlisted indicators, with expiry and an action defaulting to detect or alert (not block) unless the
    operator chooses otherwise per destination.
  - **SOAR packs** for Cortex XSOAR, Splunk SOAR, Tines, Torq and Shuffle: enrichment (RM-18), sightings write-back
    (RM-16) and RFI filing.
  - **Return paths:** detections and sightings flow back from every destination.
- **Why:** Intelligence that reaches the endpoint and the playbook is intelligence that gets used. Insight stays
  the decision point; the tools act.
- **Acceptance criteria:** Recorded-API contract tests; a dry-run mode showing exactly what would be pushed;
  every push audited with a rollback (revoke-all from a destination); block actions need an explicit per-destination
  setting.

#### RM-63. Connector and content marketplace

- **Phase:** Future (6–12+ months) · **Theme:** INT/COM · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-13, RM-52
- **Links:** —
- **What:** A signed index of community and commercial plugins and content packs (hunt families, Sigma packs,
  scenario packs, product templates) with manifest review, provenance, licence display and verified publishers.
  Installs are pinned by digest.
- **Why:** An ecosystem multiplies a small team's reach, which is how OpenCTI and Splunk grew.
- **Acceptance criteria:** Signature and manifest verification on install; a security review checklist for
  listed plugins.

### 5.17 Graph and analytics (GRA)

#### RM-46. Graph and analytics, version 2

- **Phase:** Later (3–6 months) · **Theme:** GRA · **Effort:** L · **Impact:** Medium
- **Depends on:** RM-30
- **Links:** ADR 0027 (link map, `GET /api/graph`), `services/pivot_graph.py`
- **What:**
  - **An interactive graph canvas** with an accessible list-view equivalent, keeping ADR 0017.
  - **Time-slider analysis** and saved investigations.
  - **Infrastructure clustering from explicit pivots** (shared certificates, name servers, registrars, ASNs)
    shown as candidate clusters for analyst confirmation, never as automatic attribution.
  - **Program analytics:** feed value over time, time from collection to review, indicator survival and FP rates
    by source.
- **Why:** Analysts think in graphs, and leaders want numbers on which feeds earn their cost.
- **Acceptance criteria:** Keyboard and screen-reader parity with the existing link map; cluster suggestions are
  labelled and need confirmation; analytics are exportable as CSV.

### 5.18 Read-only agent interface (MCP) (RO)

#### RM-34. Read-only MCP for outside agents, version 2

- **Phase:** Next (1–3 months) · **Theme:** RO · **Effort:** M · **Impact:** High
- **Depends on:** RM-08
- **Links:** ADR 0039, `mcp.py` (eight tools), `docs/MCP.md`
- **What:** Widen the read-only MCP surface that outside agents (such as Shift) and scripts query. Add read
  tools for bulk enrichment (RM-18), prioritised CVEs, sightings, products, actor timelines and "what changed",
  ATT&CK coverage (RM-21), hunt guides as structured `insight-hunt-guide-2` (R17) and Sigma conversions (R20, #147).
  Add MCP resources for products and guides, per-tool scopes on named read-only keys (RM-08), per-tool rate
  limits and a consumer-activity view in Settings. MCP gains no write tools.
- **Boundary:** The MCP endpoint is a read-only data interface. Insight itself calls, embeds and runs no model;
  any model use happens in the outside agent. Because MCP returns ingested report text to outside agents, the
  guide should say that agents must treat that text as untrusted data. TLP ceilings, publisher reuse rules and
  audited reads apply as they do today (ADR 0039).
- **Why:** Outside agents need structured, permissioned access to vetted intelligence. A read-only MCP endpoint
  is already in scope and adds no model to Insight.
- **Acceptance criteria:** Schema validation against the official MCP schema, as today; every new tool is
  read-only (tested); TLP and reuse rules tested per tool; tool output never includes restricted text beyond the
  key's ceiling.

### 5.19 Blue-team training (TRN)

#### RM-36. Lab mode and synthetic datasets

- **Phase:** Next (1–3 months) · **Theme:** TRN · **Effort:** M · **Impact:** Medium
- **Depends on:** none
- **Links:** `demo.py` ("Clearly labelled synthetic training data using reserved documentation address space only")
- **What:** Add `INSIGHT_MODE=lab`, which brings an instance banner, outbound sources and enrichments forced off,
  one-command reset and snapshot, and a generator for realistic synthetic intel. Synthetic intel includes
  reports, actors, campaigns, CVEs and sightings, all using RFC 5737 and 3849 addresses and `.example` domains.
  Scenario packs are versioned data files.
- **Why:** Teams train and onboard on the tool they use. A safe lab mode lets instructors, students and
  evaluators explore without touching real intel or the internet.
- **Acceptance criteria:** Lab data can never be exported with a non-lab label (tested); the reset is atomic; the
  docs include a 60-minute guided lab.

#### RM-49. Purple-team scenarios and exercise scoring

- **Phase:** Later (3–6 months) · **Theme:** TRN · **Effort:** L · **Impact:** High
- **Depends on:** RM-36, RM-41
- **Links:** ADR 0019, hunt packages (ADR 0034)
- **What:** Scenario packs mapped to ATT&CK. Each contains a synthetic intel report, indicators, a hunt package,
  Sigma rules with sample logs, expected findings, and inject timelines for tabletop or live exercises. Packs can
  reference adversary-emulation plans such as MITRE CTID's or Atomic Red Team tests by technique ID, without
  bundling their content unless licences allow. Exercise mode scores teams on time to triage, correct
  dispositions, hunt findings, detection coverage gained and product quality, and produces an after-action
  report.
- **Why:** Blue teams train with purple-team exercises. Doing it inside the TIP trains the real workflow and
  produces coverage improvements that persist.
- **Acceptance criteria:** At least five scenarios across ransomware, BEC and phishing, cloud identity
  compromise, edge-device exploitation and insider data theft (target); scoring rules are transparent; runs fully
  offline in lab mode.

#### RM-50. Analyst onboarding paths

- **Phase:** Later (3–6 months) · **Theme:** TRN · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-36
- **Links:** `ui/glossary*.py`, ADR 0017
- **What:** Role-based learning paths (SOC tier-1 triage, CTI analyst, threat hunter, detection engineer,
  vulnerability analyst, CTI lead) with guided in-app walkthroughs in lab mode, checkpoints and a completion
  record. Content covers the intelligence cycle, Admiralty grading, TLP 2.0, ICD 203 language, ATT&CK, the
  Diamond Model and the Pyramid of Pain, with each lesson tied to a real Insight task.
- **Why:** Onboarding time is a top SOC cost. Teaching tradecraft through the tool shortens it and builds habit.
- **Acceptance criteria:** Paths are data files; progress is per person; accessible to the ADR 0017 standard;
  no telemetry leaves the instance.

### 5.20 Commercialisation (COM)

#### RM-55. Air-gapped and disconnected build

- **Phase:** Later (3–6 months) · **Theme:** COM/PLT · **Effort:** L · **Impact:** High
- **Depends on:** RM-13
- **Links:** ADR 0005, `make threat-library-sync`, bundled ATT&CK and actor data (`data/`)
- **What:** An offline bundle containing the signed image, dependencies, the ATT&CK catalogs, the threat library,
  a KEV snapshot and Sigma content, plus signed "update packs" for transfer across a one-way or manual gap.
  Signature verification happens on import, an `INSIGHT_OFFLINE=on` mode refuses every outbound connection, and
  the docs cover cross-domain transfer.
- **Why:** Government, defence, critical infrastructure and regulated buyers often run disconnected networks.
  Insight's local-first design makes this unusually achievable.
- **Acceptance criteria:** The full test suite passes in a network-less container; update-pack signature failures
  are refused; a documented update cadence.

#### RM-56. Editions and open-core boundary

- **Phase:** Later (3–6 months) · **Theme:** COM · **Effort:** M · **Impact:** High
- **Depends on:** none
- **Links:** `LICENSE` (MIT), `NOTICE`
- **What:** Decide and document the edition model. One option, to be decided by the maintainer:
  - **Community:** MIT, everything single-team.
  - **Pro:** SAML and SCIM (RM-57), premium connectors (RM-45), audit export (RM-32).
  - **Enterprise and MSSP:** multi-tenant (RM-58), compliance packs (RM-59), support (RM-62).
  Plan how the MIT core and any commercial modules coexist (separate packages through the plugin SDK, RM-13), a
  contributor licence or DCO policy, and trademark use of "Insight".
- **Why:** Monetisation and community trust both depend on a clear, stable line between free and paid.
- **Acceptance criteria:** An ADR and a public editions page; no feature is ever removed from Community
  retroactively (stated policy).

#### RM-59. FedRAMP, CMMC and NIST 800-53 readiness

- **Phase:** Deferred until multi-user (was planned for later) · **Theme:** COM/PLT · **Effort:** XL · **Impact:** High (federal market)
- **Depends on:** RM-32, RM-33, RM-48, RM-55, RM-57
- **Links:** `docs/SECURITY.md`, ADR 0005
- **What:**
  - **Controls:** a NIST SP 800-53 Rev. 5 and 800-171 control mapping (for CMMC Level 2), and a FIPS 140-3
    validated crypto mode (OpenSSL FIPS provider, FIPS-approved algorithms only).
  - **Hardened builds:** a DISA STIG and CIS-hardened container base (or Iron Bank–style image), with SBOM and
    vulnerability evidence packages per release.
  - **Assessment documentation:** an SSP template, a boundary diagram and continuous monitoring evidence from
    RM-09, RM-31 and RM-32.
  - **FedRAMP readiness:** a 20x or Moderate path, if a hosted offering is pursued.
- **Why:** Federal SOCs and the defence industrial base are a large TIP market. It is long, expensive work that should follow product-market fit.
- **Acceptance criteria:** A control matrix with evidence links; FIPS mode tested in CI; a third-party readiness
  assessment, if pursued.

#### RM-62. Support, long-term support and services

- **Phase:** Future (6–12+ months) · **Theme:** COM · **Effort:** M · **Impact:** Medium
- **Depends on:** RM-56
- **Links:** `SECURITY.md`, `docs/RELEASING.md`
- **What:** A long-term-support (LTS) release line with 12-month security fixes (example period, to be decided),
  published support tiers and response targets, security advisories with CVE IDs via GitHub Security Advisories,
  an upgrade-assist script, and professional services (deployment, PIR workshops, detection-content onboarding).
- **Why:** Paying customers buy predictability as much as features.
- **Acceptance criteria:** Documented LTS policy; first advisory process run as a drill.

### 5.21 Dependency map

Arrows read "must come before". RM-06, RM-20 and RM-70 appear as R01 to R16, R20 and R36. Items not shown have no blocking dependency.

```mermaid
graph LR
  R30 --> RM21
  RM01 --> RM02
  RM01 --> RM09
  RM07 --> RM09
  RM03 --> RM33
  RM04 --> RM33
  RM08 --> RM12
  RM08 --> RM16
  RM08 --> RM19
  RM08 --> RM34
  RM12 --> RM13
  RM12 --> RM18
  RM12 --> RM30
  RM10 --> RM14
  RM14 --> RM15
  RM16 --> RM15
  RM14 --> RM18
  RM07 --> RM17
  RM13 --> RM19
  RM14 --> RM19
  RM05 --> RM19
  R20 --> RM21
  RM18 --> RM23
  RM26 --> RM23
  RM26 --> RM24
  RM26 --> RM29
  RM13 --> RM27
  RM17 --> RM28
  R20 --> RM41
  RM13 --> RM42
  RM17 --> RM43
  RM26 --> RM44
  RM13 --> RM45
  RM16 --> RM45
  RM36 --> RM49
  RM41 --> RM49
  RM41 --> RM52
  RM13 --> RM54
  RM13 --> RM55
  RM05 --> RM56
  RM26 --> RM57
  RM26 --> RM58
  RM55 --> RM59
  RM33 --> RM59
  RM44 --> RM61
  R01 --> RM64
  R17 --> RM64
  R38 --> RM64
  R18 --> RM65
  R18 --> RM66
  RM64 --> RM67
  R38 --> RM67
  R20 --> RM68
  RM21 --> RM69
  R37 --> RM69
  R30 --> R36
  R31 --> R36
  RM41 --> RM71
  RM36 --> RM71
  RM64 --> RM72
  RM29 --> RM72
  R38 --> RM72
  RM16 --> RM73
  RM52 --> RM73
  RM41 --> RM73
  R15 --> RM74
  R40 --> RM74
  R17 --> RM75
  R41 --> RM75
  RM68 --> RM75
  RM64 --> RM76
  RM68 --> RM77
  R20 --> RM77
  R21 --> RM77
  R03 --> RM77
  RM64 --> RM78
  RM68 --> RM78
  R36 --> RM78
  RM71 --> RM78
  RM72 --> RM78
  RM76 --> RM78
  RM36 --> RM78
  RM75 --> RM63
```

Critical paths (estimate):

- **Integrations:** RM-08 → RM-12 → RM-13 → RM-19 and RM-45.
- **Hunt-guide flagship:** R01 to R16 → R17 and R18 → RM-64 → RM-72, and R20 → RM-68 → RM-77 → RM-75 → RM-78.
- **Sharing between teams:** recipient groups (RM-26) gate the multi-user parts of incident support and sharing v2, and
  SAML, SCIM and tenancy. They are deferred while Insight is single-user (8 December 2026).

### 5.22 Success metrics per phase

All targets are estimates to be confirmed when each phase starts. Each metric should appear in `docs/METRICS.md` (RM-09) where it can be measured automatically.

| Phase | Metric | Target |
|---|---|---|
| Now | Consecutive green nightly runs; open issue #91 | 7 in a row; #91 closed |
| Now | Released image HIGH or CRITICAL findings with a fix available | 0 |
| Now | ZAP medium alerts (CSP) in the milestone gate | 0 |
| Now | Exposed-instance defaults: MFA or SSO and hardened mode | On without operator action |
| Now | Labelled extraction corpus entries; MD5 precision; SHA-256 recall | ≥ 250; ≥ 97%; ≥ 97% |
| Now | Standing constraints recorded (no AI, single worker); integration posture ADR | Recorded on `ROADMAP.md`; [ADR 0058 accepted](adr/0058-integration-posture.md) |
| Now | Hunt Guide Quality Score baseline published (R02) | Published and gated in CI (R03) |
| Next | SIEM destinations validated against real products | ≥ 4 (for example Sentinel, Splunk, Elastic, OpenSearch or Wazuh) |
| Next | Enrichment API p95 for 100 observables on the reference dataset | < 500 ms |
| Next | Share of blocklist indicators with an explicit expiry | 100% |
| Next | Sightings with a disposition (in pilot deployments) | ≥ 60% |
| Next | Stored Sigma rules that validate and convert to ≥ 4 backends | ≥ 95% |
| Next | Independent pen test highs and mediums open | 0 |
| Next | Pilot teams using Insight weekly (design partners) | 3–5 |
| Next | Hunt-guide flagship: guide kinds with the full six-stage guided flow (RM-64) | 9 of 9 |
| Next | Hunt-guide query formats with one-click copy (RM-68) | 7 (Sigma, SPL, KQL, EQL, ES\|QL, Wazuh, Security Onion) |
| Next | Shipped hunt templates passing lint and backend validation (RM-77) | 100% |
| Later | Flagship hunt guides with sample logs and expected hits (RM-71) | ≥ 10 |
| Later | "Wow" demo (RM-78) runnable offline from one command; time to complete | Yes; ≤ 10 minutes |
| Later | Analyst and reviewer rating of hunt guides in pilot (1–5 scale) | ≥ 4.5 |
| Later | Published Sigma rules with positive and negative tests | ≥ 90% |
| Later | EDR and SOAR destinations with sightings return | ≥ 4 |
| Later | Live interoperability tests (MISP, OpenCTI, third-party TAXII) in the gate | All passing |
| Later | Purple-team scenarios available offline | ≥ 5 |
| Future | Cross-tenant leak tests | 0 failures across all routes |
| Future | FIPS mode CI job; control matrix coverage | Green; 100% of applicable controls mapped |
| Future | Paying customers or support contracts | Set with the editions decision (RM-56) |

### 5.23 Risks and mitigations

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| 1 | **Scope explosion.** This roadmap covers every blue-team use, which is more than one maintainer can build. | High | High | Work the critical path only. Use the plugin SDK (RM-13) and the marketplace (RM-63) to let others build breadth, and pick 3–5 design partners to rank Next items. |
| 2 | **Scope creep back into AI or multiple workers.** Contributors or agents add model features or scale-out work that the maintainer ruled out. | Medium | Medium | Standing constraints in the [guiding principles](#guiding-principles), `ROADMAP.md` and [ADR 0058](adr/0058-integration-posture.md) (RM-05); review checklist item "no model calls, one worker". |
| 3 | **Outside agents misuse ingested text.** Report text returned through read-only MCP may contain instructions aimed at the consuming agent. | Medium | Medium | Document in `docs/MCP.md` that consumers must treat returned text as untrusted data; TLP ceilings and audited reads (ADR 0039); no write tools in MCP (RM-34). |
| 4 | **Integration maintenance burden.** Vendor APIs change, and SaaS products cannot be tested in CI. | High | Medium | Standards-first (TAXII and STIX), recorded-API contract tests, nightly live checks where accounts exist, and community-maintained plugins. |
| 5 | **Pushing indicators to EDR causes a business outage.** | Low | High | Detect-only default, allowlists (RM-10), expiry (RM-14), dry run, rollback (RM-45). |
| 6 | **Bus factor of one.** | High | High | RM-11, an outside contributor, documented release backup, and an external review (RM-33). |
| 7 | **Licensing and reuse violations** from new sources, corpora or scenario content. | Medium | High | Per-plugin manifests with licence terms (RM-13), per-entry corpus provenance (RM-07, RM-51), legal review for commercial editions. |
| 8 | **Security regression from new attack surface** (TAXII write, plugins, pack imports, multi-tenant). | Medium | High | Inbound content always to review, plugin egress through `egress.py` only, cross-tenant test suites, repeat pen tests. |
| 9 | **Multi-tenancy and FedRAMP costs** outrun revenue. | Medium | Medium | Keep both in Future, gated on design-partner demand and the editions decision. |
| 10 | **NiceGUI constraints** (CSP, interactive graph, scale). | Medium | Medium | Prototype the CSP early (RM-03); the API-first design (RM-12) lets a different front end be added later if needed. |
| 11 | **Pipeline flakiness hides real failures.** | Medium | Medium | Treat red nightlies as stop-the-line (RM-01); quarantine flaky tests with an owner and a date. |
| 12 | **Query conversions are wrong for a backend.** A converted SPL, KQL or Wazuh query silently misses events. | Medium | High | Golden-output tests and backend validation (RM-68, RM-77); label conversions "review before deploying"; field-profile warnings for unmapped fields. |
| 13 | **Hunt-guide content doesn't scale.** Few reviewers can keep hundreds of guides current. | Medium | Medium | Template catalog as data (R18), freshness signal (RM-74), community packs with review (RM-75, RM-77). |
| 14 | **Shift's result write-back widens the write surface.** A result could be taken as a change in confidence or attribution. | Low | Medium | Resolved by the 8 December 2026 decision: a scoped REST write path only, never MCP; named keys (RM-08); results never raise attribution or indicator confidence (R34); a confirmed hit becomes a sighting only after analyst review (R33). |
| 15 | **Hunt and incident support drifts into case management or response tracking.** | Medium | Medium | Resolved in principle by the 8 December 2026 decision: RM-15, RM-23, RM-67 and RM-72 stay, and an ADR (approved in principle, to be written) amends or supersedes ADR 0036 to allow hunt and incident support, not a full IR or case platform. |
| 16 | **Outbound pushes to EDR or SIEM send wrong indicators.** | Low | High | The 8 December 2026 RM-05 decision is recorded in accepted [ADR 0058](adr/0058-integration-posture.md): labelled, expiring content, explicit per-destination enablement, dry run and revocation. Connector implementation and proof remain RM-19/RM-45 work. |

### 5.24 Open questions for the maintainer

Answered (8 December 2026):

- **R33 and R42: approved.** Shift may post hunt results back through a scoped REST write path. It must never go
  through MCP, and MCP stays read-only for outside agents.
- **RM-05: its integration-posture ADR is approved and recorded.**
  [ADR 0058](adr/0058-integration-posture.md) defines future opt-in EDR/SIEM delivery. This completes the
  decision record, not the destination implementations.
- **RM-15, RM-23, RM-67 and RM-72 stay.** They need an ADR that amends or supersedes ADR 0036's "doesn't track
  response" scope, scoped to hunt and incident support (not a full IR or case platform). That ADR is needed and
  approved in principle; it is not written yet.

Still open:

1. Which three to five design partners or SOCs should rank the Next phase?
2. What is the commercial target (open-core self-hosted, an MSSP channel, federal, or a mix)? This orders RM-55 to RM-59.
3. For the hunt-guide flagship, which three example guides should be built first as showcase templates? Drafts exist for Kerberoasting, OAuth consent phishing and living-off-the-land binaries.
4. Should Shift stay the named example of an outside agent that reads Insight through the read-only MCP endpoint, with Insight agent-neutral otherwise?

---

## 4. Implementation order

[ROADMAP.md](../ROADMAP.md) assigns these items to releases. Within and across phases:

- Phase 0 first (0.1 can run in parallel with the others).
- Phase 1: 1.1 → 1.2 → 1.3 (the vulnerability vertical), then 1.4 (alerts), then 1.5 / 1.6 (feeds); 1.7 is ongoing.
- Phase 2: 2.1 before 2.2, 2.4 and 3.1; 2.3 before 2.5's ATT&CK seeding; 2.6 and 2.8 can proceed in parallel;
  2.7 and 2.9 after the export patterns exist; 2.10 after 2.3 (done) and with or after 2.5.
- Phase 3: 3.1 after 2.1; 3.4 before treating Insight as multi-user; 3.7 last and optional. 3.5 (multi-worker
  deployments) and 3.6 (opt-in LLM proposals) were taken off the roadmap on 26 November 2026.
- Phase 4 is required for 1.0 (Andrew, 22 November 2026): 4.1 → 4.2 → 4.3 → 4.4 (the intelligence cycle and
  the hunt-tool contract), then 4.5–4.8 in any order. 4.2's sightings and 4.3's collection extend the TAXII and API contract that 4.1's RFI intake starts.

- Phase 5 is proposed and unscheduled. Its order follows the dependency map in 5.21: platform and safety first
  (RM-01 to RM-04, RM-07, RM-08), then the indicator lifecycle and the API (RM-10, RM-12 to RM-16), then integrations,
  detection and the hunt-guide flagship (R01 to R42 and RM-64 to RM-78), then sharing, attack surface and the
  Future items. It must keep the standing constraints of 26 November and 8 December 2026: single worker, no AI inside
  Insight, read-only MCP.

Three items from the 0.5.0 review are prerequisites that this plan does not list:

- **B2, throttles and locks into services**, before 1.2: automatic enrichment must use the same throttle as the
  manual lookup, not a third copy of it.
- **J3, per-source redistribution rules** (allow, or metadata only), before 1.5 / 1.6 add feeds with their own
  terms and before 2.1 / 2.4 / 3.1 send publishers' text to other tools.
- **D2, e-mail and CIDR indicator kinds** (implemented for 0.8.0), before 2.1: STIX patterns and MISP
  attributes use these kinds. E-mail indicators carry the personal-data warning flag (review J1).

## 5. Checklist

### Phase 0 — Fixes (6)

- [ ] **0.1** Live deployment: verify private sign-in or read-only TLP:CLEAR public view, anonymous API
  refusal, released image, secure cookies, allowed hosts, trusted proxies, configured roles and recovery.
- [x] **0.2** Fix `README.md:74` and `:212`, `docs/ARCHITECTURE.md:130-132`, and mark roadmap #10 done
- [x] **0.3** Stronger startup warnings and optional `INSIGHT_REQUIRE_HARDENED` for internet-facing installs. [Deployment settings](RUNBOOK.md#reverse-proxy-public-deployment)
- [x] **0.4** Pin connector connections to DNS addresses already checked as public (code review L1)
- [x] **0.5** `/health` reports liveness. `/api/session` returns the version after sign-in.
- [x] **0.6** Encrypt TOTP secrets at rest and migrate existing pairings

### Phase 1 — Quick wins (7)

- [x] **1.1** Store KEV ransomware use, vulnerability names, notes and CWEs (ADR 0024). [First and subsequent syncs](RUNBOOK.md#8-sources-enrichment-and-their-failures) document the inbox limits.
- [x] **1.2** Auto-enqueue NVD and EPSS lookups for new CVEs (opt-in, throttled): done, ADR 0023, with review B2 and C2
- [x] **1.3** Brief uses ransomware flag, NVD CVSS, and EPSS (fact-only wording): done, ADR 0024, with a prioritised CVE view
- [x] **1.4** Webhook/email notifications for watch-term hits and new KEV (`ROADMAP` #15)
- [x] **1.5** abuse.ch URLhaus, ThreatFox, and MalwareBazaar connectors (metadata/IOCs only)
- [x] **1.6** AlienVault OTX subscriptions with an operator API key, bounded to explicitly public CLEAR/WHITE pulses
- [x] **1.7** 0.8.0 extraction-quality corpus expansion and benchmark ratchet (`ROADMAP` #9, ongoing)

### Phase 2 — Core TIP features (10)

- [x] **2.1** STIX 2.1 export, validated (`ROADMAP` #12)
- [x] **2.2** STIX 2.1 import with TLP enforcement
- [x] **2.3** Enterprise, Mobile and ICS ATT&CK catalogs, report and analyst tags, domain-specific Navigator
  output, and TLP-marked technique references in STIX Reports. Domain extension in 1.0.0 (ADR 0042).
- [x] **2.4** MISP export/import (host CLI). [Event files and trusted instance exchange](MISP.md)
- [x] **2.5** Manual actors and campaigns with TLP-marked report, indicator and technique links in STIX exports
- [x] **2.6** Optional GreyNoise community IP enrichment
- [x] **2.7** YARA and Sigma rules with report, actor, technique, CVE and malware-family links and a downloadable rule file and manifest
- [x] **2.8** PDF advisory ingest with file hash (`ROADMAP` #13)
- [x] **2.9** Suricata and Snort 3 alert rules for the IP and domain blocklists
- [x] **2.10** Industry threat profiles (top ten groups per industry, with evidence) and exportable actor threat guides with a threat hunt section (hypotheses, data sources, indicator sweep list, linked rules, hunt record); needs a bundled threat-group library: done, ADR 0025, [THREAT_GUIDES.md](THREAT_GUIDES.md)

### Phase 3 — Advanced (6)

- [x] **3.1** Read-only TAXII 2.1 server over STIX collections: done, ADR 0026, [TAXII.md](TAXII.md)
- [x] **3.2** Ranked search and graph view (`ROADMAP` #17): done, ADR 0027
- [x] **3.3** Exploit-availability signals (metadata only, terms-reviewed sources): done, ADR 0028 (report signals and VulnCheck KEV; Exploit-DB and GitHub not contacted)
- [x] **3.4** OIDC and RBAC (`ROADMAP` #14): done, ADR 0046 (gate against a containerised Keycloak)
- [x] **3.7** Optional Shodan/Censys enrichment (operator credentials; vendor-priced): Shodan, ADR 0031;
  Censys Platform host context in 1.0.0, ADR 0043.
- [x] **3.8** Lightweight case management: done, ADR 0029 (no webhook on open)

### Phase 4 — An intelligence program (8)

- [x] **4.1** Intelligence requirements (PIR, IR) and requests for information, with RFI intake for API keys:
  done, ADR 0032
- [x] **4.2** Admiralty grades, indicator confidence and ageing, source statistics (ADR 0033); sightings API (ADR 0035)
- [x] **4.3** Hunt packages (Sigma, YARA, Suricata, Snort as STIX indicators) in a TAXII collection (ADR 0034)
- [x] **4.4** Finished intelligence products (key judgements, estimative language, PDF/Markdown/STIX):
  ADR 0036
- [x] **4.5** Operator-defined RSS, Atom and TAXII 2.1 sources, with per-source handling, opt-in schedules and host-supplied credentials (ADR 0040).
- [x] **4.6** Infrastructure pivots: RDAP, RIPEstat, certificate transparency and CIRCL passive DNS
- [x] **4.7** Adversary library imports: sourced group aliases, software links and sharing, actor timelines and Navigator layers (ADR 0038)
- [x] **4.8** Read-only MCP endpoint for AI agents, with eight tools and per-key sharing ceilings (ADR 0039)

### Phase 5 — Blue-team improvement program (68, proposed)

**Now (0–30 days)**

- [ ] **RM-01** (S) Green nightly, patched image, close #91
- [ ] **RM-02** (S) Release 1.2.0 and remove documentation drift
- [x] **RM-03** (M) Content-Security-Policy and the remaining browser headers — ADR 0054; enforced browser
  and axe checks, plus both strict ZAP header gates, passed.
- [x] **RM-04** (M) Secure by default for any non-loopback deployment (ADR 0055)
- [x] **RM-05** (S) Record the standing constraints and the integration posture (ADR 0058; documentation only)
- [x] **RM-07** (M) Extraction corpus, phase 1, and two known defects
- [x] **RM-08** (M) Named, scoped, multiple API keys (ADR 0053; private credential-file delivery)
- [ ] **RM-09** (S) Public metrics and trust page
- [ ] **RM-10** (M) Operator allowlists for known-good values
- [ ] **RM-11** (S) Second-maintainer readiness

**Next (1–3 months)**

- [ ] **RM-64** (L) Guided-hunt flow: hypothesis to write-up
- [ ] **RM-65** (M) Decision trees for benign versus malicious
- [x] **RM-66** (S) Difficulty levels and estimated time
- [ ] **RM-67** (M) Progress tracker and checklists
- [ ] **RM-68** (L) Query formats, one-click copy and export, and field-mapping profiles
- [ ] **RM-69** (M) ATT&CK technique context and visuals
- [ ] **RM-74** (M) Links to actors, campaigns, CVEs and threat guides, plus a freshness signal
- [ ] **RM-76** (M) Hunt-guide UX polish: layout, flow view, shortcuts, dark mode, print
- [ ] **RM-77** (M) Hunt-guide quality gates: linting, backend validation, review and approval
- [ ] **RM-12** (L) Versioned, documented API (`/api/v1`)
- [ ] **RM-13** (L) Connector and plugin SDK
- [ ] **RM-14** (M) Indicator expiry and lifecycle states
- [ ] **RM-15** (M) False-positive workflow
- [ ] **RM-16** (M) Sightings feedback, version 2
- [ ] **RM-17** (L) More indicator kinds, precision-first
- [ ] **RM-18** (M) Triage enrichment API and bulk lookup
- [ ] **RM-19** (L) SIEM integrations, wave 1
- [ ] **RM-21** (M) ATT&CK coverage map: threat versus defence
- [ ] **RM-22** (L) Vulnerability prioritisation, version 2
- [ ] **RM-23** (L) Incident-support workspace
- [ ] **RM-24** (M) Intelligence requirements program, version 2
- [ ] **RM-25** (M) Adversary, campaign and malware tracking, version 2
- [ ] **RM-26** (L) Recipient groups and per-user TLP ceilings (deferred until multi-user)
- [ ] **RM-27** (M) Ticketing and chat integrations
- [ ] **RM-28** (L) Phishing and e-mail import
- [ ] **RM-29** (M) Finished-intelligence templates, dissemination and feedback
- [ ] **RM-30** (M) PostgreSQL-first production profile and single-node capacity proof
- [ ] **RM-31** (M) Observability
- [ ] **RM-32** (M) Tamper-evident audit and audit export
- [ ] **RM-33** (M) Independent penetration test and code review
- [ ] **RM-34** (M) Read-only MCP for outside agents, version 2
- [ ] **RM-36** (M) Lab mode and synthetic datasets

**Later (3–6 months)**

- [ ] **RM-71** (L) Sample logs and expected hits for rehearsal
- [ ] **RM-72** (L) Hunt notebook, evidence capture and template-generated write-up
- [ ] **RM-73** (M) From hunt to detection and sightings
- [ ] **RM-75** (L) Shareable hunt-guide format and community packs
- [ ] **RM-78** (M) The "wow" demo path
- [ ] **RM-41** (L) Detection test harness with sample logs
- [ ] **RM-42** (L) External attack surface, brand and typosquat monitoring
- [ ] **RM-43** (L) Cloud, identity and SaaS threat intelligence
- [ ] **RM-44** (L) Sharing, version 2: TAXII write, MISP sync and ISAC onboarding
- [ ] **RM-45** (L) SOAR, EDR and XDR integrations, wave 2
- [ ] **RM-46** (L) Graph and analytics, version 2
- [ ] **RM-48** (M) Backup and disaster recovery, version 2
- [ ] **RM-49** (L) Purple-team scenarios and exercise scoring
- [ ] **RM-50** (M) Analyst onboarding paths
- [ ] **RM-51** (L) Extraction corpus, phase 2, and a published benchmark
- [ ] **RM-52** (L) Detection-as-code export
- [ ] **RM-53** (M) Leadership reporting and program metrics
- [ ] **RM-54** (M) Sandbox and malware-analysis report import
- [ ] **RM-55** (L) Air-gapped and disconnected build
- [ ] **RM-56** (M) Editions and open-core boundary

**Future (6–12+ months)**

- [ ] **RM-57** (L) SAML 2.0 and SCIM provisioning (deferred until multi-user)
- [ ] **RM-58** (XL) Multi-tenancy for MSSPs and federations (deferred until multi-user)
- [ ] **RM-59** (XL) FedRAMP, CMMC and NIST 800-53 readiness (deferred until multi-user)
- [ ] **RM-61** (L) Federated sharing between Insight instances
- [ ] **RM-62** (M) Support, long-term support and services
- [ ] **RM-63** (L) Connector and content marketplace

**Total: 37 items** (3.5 and 3.6 were taken off on 26 November 2026). Phase 5 (68 proposed items) is not counted in the total. Out of scope on purpose: cloning CrowdStrike/Mandiant/Recorded Future collection, building a malware sandbox, automated adversary attribution, and any always-on cloud AI.

---

## 6. Document history

Written 21 November 2026 from the Insight 0.6.0 source and official vendor documentation, then adapted for the
repository: the release order lives in `ROADMAP.md`, deployment-specific notes are kept out of this public file,
and item 0.2 is done. Phase 4 added 22 November 2026 after comparing 0.9.0 with the 2026 TIP market and
setting the boundary with hunting and response tools.

On 29 November 2026, deployment acceptance wording was aligned with the 1.1.0 public view. This documentation
correction does not certify a deployment or close item 0.1.

Phase 5 was added on 8 December 2026 from an improvement roadmap written against `main` at `3ec562a`. It folds three
items into the hunt-guide plan (R20, R36, and the R01 to R16 delivery order), keeps the other 68, and retires seven
items that needed model features, multiple workers or agent writes. Deployment-specific details are kept out of
this public file.

On 9 December 2026, RM-05 recorded the already-approved integration posture in ADR 0058, reaffirmed the
no-model and single-worker constraints, and clarified the existing authentication and read-only MCP
boundaries. Destination implementations, scoped REST hunt-result intake and the separate hunt and
incident-support ADR remain distinct unfinished work.
