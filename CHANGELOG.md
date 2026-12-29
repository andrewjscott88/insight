# Changelog

## 1.3.0 - 2026-12-24

Insight now groups digest editions by day or week, restores ESET collection, and keeps the original
hunt plan so you can compare it with later reviews. This release also updates two dependencies with
security fixes.

### Upgrade notes

- **Back up before the first start.** Migration `0039` adds three empty telemetry inventory tables.
  Older builds cannot read new version 2 guide snapshots. Downgrading the schema drops the inventory
  tables. To roll back, restore the pre-upgrade backup with the previous image. Changes since that
  backup will be lost. See the [operator runbook](docs/RUNBOOK.md#6-upgrades).
- **ESET schedules stay as configured.** If collection was paused, check a manual sync before resuming
  the schedule. Some past stories may appear again when their article links change.
- **Clients that validate hunt guides** should refresh the [version 2 schema](docs/HUNT_GUIDE_SCHEMA.md)
  for the new fields and higher hunt limit. The actor sweep CSV adds columns at the end.

### Security

- The runtime, development and browser locks now use Docutils 0.23.1 and pypdf 7.2.0. These address
  CVE-2026-144963 and CVE-2026-150312 reported by the
  [1.2.0 image scan](https://github.com/andrewjscott88/insight/actions/runs/51564085216/job/159366195351).

### Changed

- **Saved hunt packages** now keep each hunt's hypotheses, data requirements and exact example queries
  with the original guide hash. **Check guide changes** shows saved and current values for changed fields.
  Lists and exports recheck source access before sharing a copied report title and apply the current
  sharing label. Existing packages keep their original text. New saves and reviews use a version 2
  snapshot in the existing table.
  [Saved guide items and comparisons](docs/GUIDE_CHANGES.md).

- **Edition archive** now shows the latest visible update per day or Monday-start week. Choose
  **Show all updates** to browse individual refreshes. Existing edition links, publication schedules and
  saved snapshots are unchanged. No migration is required.

### Added

- **R04 (partial):** golden archetype fixtures now classify each expected hunt family as represented, partial
  or missing. Exact and inferred technique matches are kept apart, and each gap names either a verified
  template that was not selected or the roadmap items that must add one. A lost template, lost exact
  technique or downgraded family fails first, with the case, family, template and techniques named. Tier
  promotions and full coverage no longer break unrelated tests. `python scripts/golden_coverage.py` prints a
  per-archetype coverage table. Today 2 of 32 expectations are represented, 1 partial and 29 missing; R04
  stays open until R23–R29 add the families. Test and developer tooling only; guides are unchanged.
  [Golden baselines](docs/TESTING.md#golden-archetype-baselines-r04);
  [ADR 0092](docs/adr/0092-golden-coverage-classification.md).

- **R03:** a CI regression gate on hunt-guide quality. The new job **Guide quality regression gate
  (baseline)** measures once per CI run, and in the milestone gate. It compares the census and the 13 golden
  fixtures with the reviewed `tests/quality/baseline.json` on both databases. It fails when any of these
  drops: the share of groups with a silver or gold hunt, the gold share, any guide kind's exact mean score
  (by more than 0.5), or a golden fixture's printed templates (even when one is replaced by another).
  Raising a metric is a one-line change. Lowering one needs an ADR entry, checked against the base branch.
  CI never regenerates the baseline. [Gate](docs/TESTING.md#guide-quality-gate-r03);
  [ADR 0090](docs/adr/0090-guide-quality-regression-gate.md).

- **R02 complete:** the Guide Quality Score now uses all six weights from evidence (policy
  `guide-quality-evidence-2`, census format 5). Verification uses R21 tiers as of the measurement date and
  counts only when the evidence covers the exact printed queries: gold earns full credit, silver half.
  Relevance comes from typed template matches and subject evidence: an exact, directly evidenced match
  earns full credit and one inference step half. Freshness ages the recorded verification date: full
  through 90 days, then a linear decline to zero at 365. Duplicates, repeated examples and extra languages
  add nothing, and unavailable points are never redistributed. The census clock moves to 22 December 2026,
  after the R21 events; other measurements are unchanged. Salt Typhoon scores 82.5 (empty) and 90 (seeded),
  FIN7 90, and the telecom guide 15. No guide scores above 90 until a template is reviewed to gold. Guide
  exports, tiers and approvals are unchanged. [Formulas](docs/THREAT_HUNT.md#guide-quality-score-r02);
  [ADR 0088](docs/adr/0088-evidence-guide-quality-score.md).

- **Telemetry inventory (R30)** adds an [API and YAML import](docs/API_GUIDE.md#telemetry-inventory)
  for the backends and data sources available in each environment. It stores metadata only and uses
  hunt package permissions and sharing labels.

- **R01 complete:** the guide census (format `insight-guide-census-5`) counts the hunts each guide actually
  prints by their current R21 tier, for all nine guide kinds on the empty and seeded databases. It lists
  every template's tier state and why any template is hidden (bronze, stale evidence or unsupported
  evidence). It also stops if a printed hunt lacks a current silver or gold tier. Today all eight templates
  are silver and none is gold. Only actor guides print template hunts: 212 silver hunts with 848 examples on
  the empty database, and 392 with 1,568 on the seeded one. [Census](docs/TESTING.md#hunt-guide-census-r01).

- **R21:** hunt templates now have evidence-bound tiers, and only silver and gold hunts print. Silver means
  every printed query passes Insight's closed-subset syntax check and every field exists in a pinned schema
  profile (Defender tables, Splunk CIM 6.3, Sysmon event 7, ECS 9.1.0). Gold also needs every synthetic
  fixture to pass in a Sigma-subset emulator and a named reviewer. Promotions and demotions are typed events
  in an append-only, hash-chained log (`hunt_templates/hunt_events.jsonl`) with actor, reason and evidence
  hash. A tier stops counting when its evidence changes. All eight templates were promoted to silver
  automatically, so guides print the same hunts. All are eligible for gold once reviewed.
  `scripts/verify_hunt_templates.py` reports, checks, syncs and records reviews, and a new CI job enforces
  the log. **Contract note:** template metadata `tier` is now `bronze`, `silver` or `gold`, and `unverified`
  is retired. Guide exports keep `verification: "unverified"`. R02 uses the evidence behind the tiers.
  No migration or dependency. [Tiers](docs/HUNT_TEMPLATES.md#verification-tiers-r21);
  [ADR 0087](docs/adr/0087-hunt-verification-tiers.md).

- **R20:** the eight hunt template Sigma drafts are converted at build time into Defender KQL, Splunk SPL
  (CIM), Elastic EQL and Elastic ES|QL with pinned pySigma backends, and the output is packaged in
  `hunt_templates/generated/`. 31 of 32 conversions succeed; Splunk's CIM pipeline cannot convert the
  module-load rule, which is recorded as unsupported. Generated text is not reviewed, not verified and not
  printed: guides keep the 32 reviewed queries, and a test pins the diff from each one to its generated
  counterpart. pySigma is a separate hash-locked build toolchain (`requirements-sigma.lock`), never a runtime
  dependency, and a new CI job proves the committed conversions are fresh and byte-stable. No migration.
  [Conversion contract](docs/HUNT_TEMPLATES.md#build-time-sigma-conversion-r20);
  [ADR 0086](docs/adr/0086-build-time-sigma-conversion.md).

- **R22:** guide indicators now honour explicit source exclusions and reference sections, including
  unrelated-IP lists, without letting hidden reports affect a lower-TLP guide. Current accepted reports
  supply an explicitly labelled date-added window, unknown activity window, ADR 0033 age weight and
  half-life. Otherwise eligible stale values are marked **Retro-hunt only**; benign and expired verdicts
  remain excluded. Daily UTC evaluation keeps same-day previews stable while age/policy changes appear
  in current hashes and saved indicator comparisons. Required guidance survives long values and guide
  size bounds. **Client note:** `insight-sweep-v1` gains additive JSON fields and appended CSV columns;
  existing columns and meanings remain. Hunt-guide version 1 field shapes and old version 2 defaults
  are unchanged. No dependency or migration is needed.
  [Selection, dates and limits](docs/THREAT_HUNT.md#precision-first-indicators-r22);
  [ADR 0084](docs/adr/0084-precision-first-guide-indicators.md).

- **R19:** actor playbooks now require pinned ATT&CK data-component and platform witnesses. Exact and
  immediate parent/sub-technique matches retain their separate source and template IDs; inferred matches
  are labelled in previews, exports and the coverage list. Selection keeps one example per telemetry
  family, up to six, with current linked-report evidence first. Typed guides carry match provenance and
  coverage separates exact from inferred examples. All 32 fixed query texts remain unchanged and unverified.
  **Client note:** version 2 adds optional `telemetry_family` and `template_matches` hunt fields and allows
  six hunts / 24 examples. Current readers accept older exports; legacy JSON keeps its field shapes.
  Clients that pin the earlier closed version 2 JSON Schema must refresh it to accept the new effort,
  telemetry and match fields and the six-hunt bounds. The format remains `insight-hunt-guide-2`.
  The eight current templates cover three telemetry families, so some guides show fewer examples under
  this policy. No dependency or migration is needed. [Selection and limits](docs/THREAT_HUNT.md#actor-playbooks);
  [ADR 0082](docs/adr/0082-component-and-telemetry-selection.md).

- **RM-66:** all eight shipped hunt templates carry authored difficulty, minimum/maximum time estimates,
  useful skills and suggested roles. Hunt cards can be filtered by level or available time and sorted by
  level or time; controls recheck current access, content and preview age. Filters affect the displayed
  hunts, leaving the full guide used for downloads and package creation unchanged. Version 2 JSON, Markdown and
  PDF retain the same estimates, and estimate changes invalidate previews and appear in saved comparisons.
  Older version 2 documents and query-free outlines remain explicitly unrated. Version 1 JSON and query
  text are unchanged. Estimates assume available logs and do not establish verified or runnable hunts.
  No migration or dependency is needed. [Authoring and limits](docs/HUNT_TEMPLATES.md#difficulty-and-time-estimates-rm-66).

### Fixed

- **ESET WeLiveSecurity** now reads the feed directly from ESET's blog. The old address redirects,
  and Insight still refuses redirects. Saved reports remain available.

- The weekly dependency check now has 75 minutes to run the full SQLite suite in sequential batches.
  It requires 90% combined branch coverage and retains the resolved dependencies and batch results
  on failure. The release image scan fails if it cannot identify a stable release. Weekly mutation
  jobs reserve time to upload their results.

## 1.2.0 - 2026-12-11

### Added

- **R18:** eight hunt templates now load from bounded, closed YAML 1.2 JSON-subset package resources.
  Stable IDs, pinned ATT&CK techniques/data components, telemetry families, platforms, explicit backend
  overrides, eight authored Sigma source drafts and 27 synthetic fixture expectations are documented by
  published schemas. All eight legacy playbook records and 32 query texts are preserved. Sources and
  fixtures remain unverified and unevaluated; no conversion, rule execution or tier promotion occurs.
  CI checks installed-wheel resources, source hashes, schema agreement and legacy compatibility.
  [Authoring contract](docs/HUNT_TEMPLATES.md); [ADR 0078](docs/adr/0078-data-driven-hunt-templates.md).
  No migration or dependency change is needed. Public `HuntTemplate` and `GuideQuery` contracts are unchanged.

- **R17:** `insight-hunt-guide-2` is the default guide contract, with typed hypotheses, data requirements,
  exact static examples, result criteria, pivots, guardrails and local evidence references. Markdown/PDF
  derive their playbook display from the validated document; typed-only changes invalidate previews.
  The generated [JSON Schema](docs/schemas/insight-hunt-guide-2.schema.json) is also available through
  authenticated `GET /api/hunt-guides/schema`, using READ permission without a stored write.
  **Client transition:** `?format=json&version=1` retains the previous JSON fields for one transition
  release. It has its own hash; version 1 Markdown/PDF requests return `422`. Use a version 2 hash for
  file preconditions. Every hunt remains unverified planning; R02 scoring and R21 verification are
  unchanged. Internal provenance removes old playbook copies even after typed titles, order or membership
  change, while preserving independent narrative and the exact legacy fields. No dependency or migration
  is added. [Contract and migration guide](docs/HUNT_GUIDE_SCHEMA.md).

- **R11:** industry hunt guides order cited groups by catalog source, latest visible linked-report
  date, catalog update date and stable ID. Techniques use all eligible sector groups, including those
  outside the first five; repeated references to one catalog group count once. Selected report tags
  stay first, followed by sector prevalence and existing starter/tactic tie-breakers. JSON explains
  the sector counts, and private links or decisions cannot influence a lower-TLP guide.
  [Selection policy](docs/THREAT_HUNT.md#sector-evidence-order-r11). No migration or dependency is needed.
- **R16:** source-backed name candidates distinguish the same cluster from partial activity overlap.
  Seven candidates cover three groups whose bundled alias lists are empty. An analyst must approve a
  current candidate before its name enters searches or report-mention matching; rejection stops its use.
  Groups, report links and query evidence remain separate. Reviews carry sharing labels, audit attribution
  and revisions that prevent stale updates. Changed source evidence requires a new review.
  **Upgrade:** migration `0037` adds `actor_alias_decisions`; existing aliases and decisions are unchanged.
  Downgrading removes these reviews, so the candidate names cease to participate in matching.
  [Review workflow and limits](docs/ACTOR_ALIAS_REVIEW.md).

- **R40 / migration 0038:** explicit package saves and guide reviews retain bounded, immutable semantic
  snapshots. Saved packages compare added/removed techniques, typed hunt plans, sources and
  indicators with current evidence or another captured hash. Expired or changed guides require another
  review; unchanged hashes can have new review clocks. Every comparison reauthorizes the package and
  complete retained source dependencies under the current caller/instance TLP ceiling. Legacy packages
  explicitly have no recoverable baseline. Four authenticated routes and the package review flow preserve
  current scopes, roles and CSRF; no preview creates history and no query is run.
  Back up before migration. Downgrade removes captures while keeping packages/items. This migration follows
  R16's `0037` alias reviews in one reversible sequence.
  [Contract, bounds and upgrade notes](docs/GUIDE_CHANGES.md); [ADR 0080](docs/adr/0080-saved-guide-comparisons.md).

- **R37:** every guide preview shows technique scope, actual static-playbook coverage and separate
  reference/family/playbook cap reasons. The full ranked list is paged with current access checks.
  Counts and copied examples follow the authoritative typed display and its final output bounds.
  Local readiness remains explicitly unassessed. A separate authenticated coverage endpoint preserves
  existing guide/export contracts and supports current-hash pagination. No migration or dependency.
  [Coverage contract and limits](docs/HUNT_GUIDE_COVERAGE.md).
- **R15:** hunt guides carry a stable subject ID, schema version, content SHA-256, build commit, ATT&CK
  release and review deadline. Workspace downloads preserve the reviewed version when current content
  still matches. Changed or expired previews refresh with a warning and require another click.
  API readers can supply `expected_hash`; changed content returns `409`. JSON and files use `no-store`.
  Official builds embed their source revision; unstamped development installs explicitly say `unknown`.
  Upgrade note: clients using `expected_hash` must handle `409` by reviewing fresh JSON before retrying.
  [ADR 0073](docs/adr/0073-guide-identity-and-checked-downloads.md). No migration is needed.
- **R13:** actor guides begin with an explicit notice when their catalog group has no direct technique
  mappings. Directly linked catalog software supplies separately labelled planning methods, log
  guidance and source links. Additive `techniques[].software_ids` preserves the software basis in JSON.
  Software-derived methods do not add actor query examples or report associations; current linked
  report tags retain their priority and sharing limits. No migration or dependency change is needed.
- **R12:** six threat themes now have five MITRE ATT&CK-based planning starters each, with
  explicit rationale and links. Existing report-theme classification stays unchanged so broad
  examples cannot silently label unrelated reports. These are not verified queries; no migration
  or dependency is needed. [Mapping and limits](docs/THREAT_HUNT.md#starter-techniques-for-the-six-sparse-threat-themes-r12).

- **R07:** hunt guides omit query-language setup when they contain no supported queries. All nine guide
  kinds share one four-line **Gaps and limits** block near the start, retaining technical query limits,
  handling rules and source-selection details. The preview and JSON/Markdown/PDF share this wording.
  [ADR 0062](docs/adr/0062-conditional-guide-overview-and-evidence-limits.md).
- **R08:** all nine hunt-guide kinds rank exact techniques by selected report tags, available starter
  examples, inverse catalog frequency and tactic spread. Preview and downloads group the first twelve
  by tactic with reasons; additional report-tagged IDs remain visible. Additive JSON `techniques`
  includes the full ranked list, source URLs, selection inputs and current visible report IDs.
  Existing TLP, report-selection and package-item limits remain in force. No query is added or run.
- **R09:** actor and software hunt guides show the descriptions already loaded in the catalog, with a
  source ID on every context line. Actor context includes sourced sector claims, attributed campaign
  dates and direct software links. Software keeps its own fields and direct group links; missing
  sector/campaign history and activity dates remain explicit. Visible analyst sector corrections keep
  their effective TLP, including exclusions; private reasons and report bodies stay out of guides.
- **R10:** actor/software guides add separate catalog source entries and structured JSON metadata.
  Both census datasets show all 528 bundled actor citations; missing publisher/date values remain explicit.
  A HUNTING-authorized workspace action links an exact reference to a current imported report, with
  current permission/TLP checks, preserved notes/labels and attributed audit events. No migration or
  source fetch is needed. [Source workflow](docs/HUNT_GUIDE_SOURCES.md).
  Repeated previews and downloads keep one explicit size-limit notice when the text budget is exhausted.
- Named API keys with person/service owners, explicit scopes, TLP ceilings, expiry, optional source-IP
  allowlists and independent revocation. Host CLI commands list keys, inspect safe metadata and show each
  key's activity. Admins can read the same inventory in Settings. The database stores only token hashes.
- Key rotation supports an explicit overlap of up to 24 hours (default zero). Revocation ends all overlap
  credentials for that key family. MCP-scoped keys cannot carry `admin` or `write-sightings`.
- **R01:** an offline hunt-guide census measures every bundled actor, software, theme and industry,
  plus five saved-evidence samples, against empty and seeded in-memory databases. Its repeatable JSON
  records printed playbooks, techniques, logs, references and descriptions. Missing empty-database
  subjects are explicit; query verification tiers remain unavailable until R21. The complete census has
  a 120-second budget. No database migration is needed.
- **Partial R02:** the census reports a versioned documentation-coverage score, exact component fractions,
  explicit missing-evidence reasons and separate per-kind means for empty and synthetic seeded data.
  All six weights stay fixed; unavailable relevance, verification and freshness receive zero credit,
  limiting current scores to 55/100. This does not establish query efficacy or environment readiness.
  Sourced R05 labels now support overlapping actor aggregates; R02 stays incomplete for structured
  query provenance and no R03 quality threshold is added. Worked Salt Typhoon, FIN7 and telecom examples
  retain full-catalog coverage.
- **Partial R04:** 13 named offline golden fixtures cover FIN7, Scattered Spider, Akira, APT29,
  Volt Typhoon, Salt Typhoon, Sandworm, TEMP.Veles, LAPSUS$, ransomware, telecommunications, a synthetic
  CVE and a synthetic report. Snapshots preserve actual selected templates and separately show missing
  expected families. Full R04 acceptance remains open; no runtime guide content or query tier changes.
- **R05:** all 178 bundled groups have one to three reviewed operational archetype labels, with an
  evidence note and public source reference per tag. The static JSON is analyst-editable and matched by
  exact ATT&CK ID, never names or report text. Census format 3 adds pooled R01 coverage and partial R02
  macro-means by tag, with explicit overlap, unknown mappings and separate empty/seeded populations.
  Existing per-guide measurements, query-evidence unknowns and the 55/100 ceiling are unchanged.
  [Taxonomy, sources and editing](docs/ACTOR_ARCHETYPES.md); [ADR 0060](docs/adr/0060-sourced-actor-archetypes.md).
- Browser responses now include a strict Content Security Policy, Permissions-Policy and same-origin opener
  and resource policies. `INSIGHT_CSP=report` is the default for this release; `enforce` blocks violations.
  Trusted page code uses a fresh nonce. Reviewed static NiceGUI templates, commands and styles replace
  runtime string compilation. A bounded public report endpoint adds short, unverified `security.csp` audit
  entries without saving page addresses or source code. [Browser policy](docs/RUNBOOK.md#browser-policy).
- The extraction corpus now has 279 attributed entries, with source, licence and labelling notes on each.
  It preserves the original 39 and adds NCSC/CISA excerpts and marked format tests. The benchmark prints
  per-kind precision, recall, counts and 95% Wilson intervals in CI. Related fixtures are not independent
  reports; these results describe this corpus. The one-point regression gate remains unchanged, and an
  exact-label test for each entry prevents new examples from hiding a regression.
- **RM-04:** non-loopback listeners require hardened settings by default. The built-in password now
  requires an authenticator code by default. Open development access is limited to loopback source or
  development builds; release images refuse it. Admins can open **Settings → Start-up self-check** for
  every configuration gap and a fix-it link. An explicit hardening opt-out is logged on every start and
  shown in Settings. [ADR 0055](docs/adr/0055-secure-defaults.md).
- Weekly digests now synthesize the full seven-day technical reporting into up to three evidence-linked
  themes, with practical checks and clear limits on week-to-week comparisons. Daily digests keep their
  specific 24-hour lead. Weekly report details expand beneath the synthesis; old editions remain unchanged.
- Landing briefs now bring eligible technical feed findings into up to five complete, cited story cards.
  Each adds a topic, supported finding, general implications and a concrete local check. Narrow summary
  checks admit more substantive research while rejecting uncertain or negated claims. Stories precede
  expandable collection and publisher details. Journalism stays excluded; old editions stay unchanged.
- **Investigate** now brings Reports, Threat groups, Vulnerabilities, Indicators and Techniques into one
  workspace. Reports keeps the existing reader and adds **Needs review** for current reports whose status
  is `new`, with an explicit count of matches shown. Observation decisions remain separate. Evidence
  links offer **Back to results**; report links, filters, draft notes, role limits and **Start a hunt**
  remain available. Public visitors and viewers use the read-only report list. No migration is required.
- Actor hunt guides now choose up to four concrete playbooks from exact actor methods and current,
  visible linked-report tags. Each explains its evidence, steps, required logs, likely benign matches and
  follow-up checks. Copyable examples cover Defender KQL, Splunk SPL, Elastic EQL and Security Onion Hunt;
  conditional Security Onion steps cover alert, network, packet and host pivots. PDF and Markdown keep
  query syntax intact. These are read-only examples to adapt in your tools, not executed searches.
- Copy query rechecks current access and evidence, like the existing file downloads. Saved packages keep
  the planning prose and selected methods, with a notice to use the full guide exports for query code.
  No migration or new dependency is required. [Actor hunts](docs/THREAT_HUNT.md#actor-playbooks).
- **Daily digest** and **Weekly digest** open Intel Brief with the broader threat landscape in the collected
  reporting. Specific exploitation evidence, supported changes and recurring themes guide the lead.
  Short, cited stories explain what changed, why it matters and what to check. CISA's
  known exploitation and ransomware-use records and dated EPSS forecasts remain separate context.
- Analysts and admins can publish an immutable TLP:CLEAR edition or withdraw it with an audited reason.
  Archives keep stable links and recheck every contributing report's visibility on each read. Visitors in
  the public view can read; publishing, settings and API access still require the existing permissions.
- **Settings → Digest publication** adds opt-in daily and weekly calendars, both off by default: collection
  starts at 00:00 UTC, daily or on Monday, with a configurable time zone, time and weekly day. Set matching
  source schedules; publication waits for those sources and enabled EPSS checks, then includes the reports
  just collected. Failed required checks block the new edition. The existing runner keeps the collection
  state across restarts and saves one edition per scheduled slot. Reading never fetches or publishes.
  **Explore intelligence** retains the seven- and 30-day overview and focused subject briefs.
- Both digests can use **Every two hours (UTC)** in Settings. Collection starts on even UTC hours and
  publication waits for the required sources and enabled EPSS checks. Daily still covers the past 24 hours;
  Weekly still covers seven days. The calendar option and existing schedule settings remain available.

### Documentation

- **RM-05:** record the accepted integration posture in [ADR 0058](docs/adr/0058-integration-posture.md).
  Future SIEM/EDR delivery needs an explicit destination switch and the existing handling, permission,
  audit and egress controls. Reaffirm the no-model and single-worker decisions, clarify read-only MCP
  versus future scoped REST hunt results, and remove the obsolete model-proposal sketch. This changes
  no runtime behaviour, enables no integration and requires no migration.

### Upgrade notes

- **Guide wording:** generated hunt-guide section order and text change, with general evidence limits
  near the start and factual **Evidence selection** details near the end. Existing section/query fields and query bytes
  are unchanged; consumers should use section titles rather than fixed positions. Saved package text
  is not rewritten. No migration or new dependency is needed.
- **Hunt-guide JSON:** the additive `techniques` array carries the complete ranked set. Clients should
  retain its order and distinguish it from the twelve detailed techniques in `sections`. The full list
  is bounded by the known ATT&CK catalogs. No schema migration or configuration change is required.
- **R09 guide context:** the existing JSON section shape is unchanged; the **Why this hunt matters**
  text now includes sourced catalog context. All 178 actor and 842 software descriptions in the bundled
  edition are shown fully. Longer synced descriptions and relationship lists have explicit size notices.
  This uses the already loaded edition, requires no migration or dependency, and never changes queries
  from source prose. [Context and date rules](docs/THREAT_HUNT.md#sourced-actor-and-software-context).
- **API-key delivery:** `create` and `rotate` now require `--token-file FILE` (`TOKEN_FILE` in Make).
  The credential goes to a new mode-0600 file, never stdout, stderr or command logs. Existing paths and
  symlinks are refused; use a POSIX host or the Linux container, with `/data/NAME.key` for Docker.
  Transfer the file securely to the client's secret store and remove the transfer copy. Scripts that
  captured command output must read the selected private file instead. A failed delivery before commit
  rolls back creation/rotation and clears only the open output file; an empty reserved file may remain.
  A fully persisted file stays available if the database commit reports an error, since the commit may
  already have succeeded. Check `api-key list` before retrying; keep that file until the key state is known.
- **RM-08 / migration 0036:** the existing token keeps its exact old access, hash, expiry and TLP limit.
  It is labelled Legacy. New keys default to `read-intel`; select `taxii` or `mcp` for those transports.
  Use `insight api-key list` to find IDs, then `--key-id` for rotation or revocation when several keys exist.
  Rotation of a legacy key requires explicit `--scope` choices and never carries legacy access forward.
  Clients that shared a REST-write/MCP key must move to separate keys; an explicit bounded overlap allows
  that change without downtime. New `--access read-feedback` profiles write sightings only; existing
  migrated feedback keys keep RFI intake. A new RFI writer requires the explicit `admin` scope.
- Back up before migration. Downgrading from 0036 revokes scoped keys and overlapping legacy originals,
  with audit events, because old code cannot enforce their scopes, IP lists or retirement deadline.
  Re-upgrading does not revive them. An untouched migrated original retains its old state.
- **Census JSON:** version 2 replaced version 1's null GQS with a numeric partial score and added
  `quality_summary`. Current `insight-guide-census-3` adds sourced overlapping actor tags and grouped
  coverage, replacing the version-2 unclassified placeholder. Automation must check format, fixture,
  catalog and mapping versions/digests, and scoring policy; retain all unavailable reasons. Old artifacts
  are not scored or reclassified. This census update does not change application guide JSON, APIs or the database schema.
- No migration or new dependency is needed for the browser policy. Keep the locked NiceGUI version: startup
  refuses framework files that differ from the reviewed CSP manifest. Maintainers who change UI components
  or upgrade NiceGUI must rebuild and review the static assets with `python scripts/build_csp_assets.py`, then
  run the browser and ZAP gates in enforce mode. An unknown template, dynamic expression or browser command
  is refused even in report mode. `INSIGHT_CSP` accepts only `report` or `enforce`.
- Newly ingested reports and revisions use extractor `regex-v6`. Existing observations keep their recorded
  version and evidence; this change does not silently re-extract stored reports. No migration or new
  dependency is required. Explicitly wrapped, labelled hash tables now produce one complete digest.
- **RM-04 changes startup and sign-in defaults; no database migration is needed.** Before upgrading,
  pair an authenticator with `insight mfa setup` (Docker: `docker compose run --rm insight insight mfa setup`)
  and keep the existing `INSIGHT_SESSION_SECRET`. An omitted or empty `INSIGHT_MFA` now means `on`; an
  unpaired built-in password sign-in stays locked. Existing pairings and provider second factors work
  as before. If a provider is the only sign-in path, its second factor remains the requirement.
- A non-loopback `--host`, including the image's `0.0.0.0`, now refuses startup without secure cookies
  and built-in password MFA. Host-side loopback port publishing does not change the container's bind.
  Configure a TLS proxy, `INSIGHT_SECURE_COOKIES=1` and explicit trusted proxy addresses before upgrading.
  An explicit `INSIGHT_REQUIRE_HARDENED=off` still opts out, with a warning on every start and in Settings;
  it does not allow non-loopback or release-image open access. A direct ASGI factory has an unknown bind
  and requires hardening; no environment value can claim loopback. Use `insight serve` for local work.
- `insight serve --host localhost` now binds literal `127.0.0.1`, independently of hosts-file or DNS
  answers. Use `--host ::1` for IPv6 loopback. A raw hostname supplied outside that CLI alias is treated
  as non-loopback and cannot enable open development access.
- Remove `INSIGHT_DEV_NO_AUTH=on` before using a release image. The image refuses it even on loopback.
  For public reading use `INSIGHT_PUBLIC_VIEW=on` with `INSIGHT_MAX_TLP=CLEAR`; for local development use
  a source checkout, a loopback bind and an explicit `INSIGHT_MFA=off`. Review Settings → Start-up
  self-check after restarting. [Upgrade procedure](docs/RUNBOOK.md#secure-defaults-and-start-up-check).
- Migration `0035` adds the digest refresh interval. Existing schedules keep calendar mode (`0`); the new
  two-hour option (`120` minutes) requires an explicit admin choice. Back up before upgrading. Source
  schedules remain separately controlled and must match the collection slots. Downgrading `0035` disables
  two-hour digest and source schedules and clears their next slot; older code cannot represent this mode.
  Legacy calendars and source intervals stay unchanged.
- Back up before upgrading (`make backup`, or `pg_dump --format=custom` on PostgreSQL). Migration `0034`
  adds digest editions, calendars and collection-run records at start-up. Both publication schedules start
  off; source sync schedules and existing API contracts stay in place. Downgrading below `0034` removes
  saved editions, calendar settings and collection-run records.
  [Digest behavior and limits](docs/EXECUTIVE_BRIEF.md) ·
  [ADR 0047](docs/adr/0047-published-digests.md).

### Fixed

- Baseline ZAP scans retain original-response context for recorded PII findings through a bounded,
  read-only Automation Framework observer. Only sanitized labels and counts are retained; response
  bodies travel over a private in-memory socket and are never written by the observer. A pinned-image
  synthetic compatibility check and a separate availability gate detect missing diagnostics. Existing
  scanner rules, authentication, reports, exit policy and browser-header checks remain in force.
  Both observer actions declare their required script type; failed compatibility checks report safe
  stage labels and the scanner exit code without replaying scanner output.
  Exact alert/history lookup uses the pinned ZAP 2.17 interface and verifies each alert ID, rule and
  evidence before resolving its original response. The synthetic positive control satisfies rule
  10062's number pattern and checksum.
  Historical findings without their original response remain unclassified. See [CI/CD](docs/CI_CD.md).
- **Guide annotation performance:** skip scanning when no approved annotations exist and consume long
  catalog token runs once, including failed URL schemes. Complete approved references and field names
  remain copyable; partial names, URL-embedded fields and unmarked evidence stay defanged. Guide bounds,
  sharing labels and export contracts are unchanged.
- Remove the unpatched orjson runtime dependency through a narrow, source-built backport of NiceGUI's
  upstream meteorjson change. The framework is identified as `3.19.0+insight.1`; browser assets and the
  framework's public JSON interface remain unchanged. Strict package, licence, audit and CSP checks cover the
  reviewed artifact. [ADR 0081](docs/adr/0081-nicegui-json-security-backport.md).
  Upgrade note: rebuild the container or install the new locks in a fresh virtual environment so the
  obsolete orjson distribution is removed. No database migration is needed.

- SQLite CI now uses complete sequential file batches with reconciled test identities and combined
  branch coverage. Every existing test, including slow tests, remains selected; acceptance requires
  complete fresh evidence and at least 90% coverage within the existing 45-minute job budget. This
  addresses repeated monolithic-run timeouts during hunt-guide validation without changing product
  behavior or adding dependencies. [Execution contract](docs/adr/0074-complete-sqlite-test-batches.md).
- **R14:** hunt-guide Markdown and PDF keep explicitly marked MITRE, CISA and supported vendor
  reference URLs intact. Fixed schema identifiers appear as copyable Markdown code, with their original
  underscores and dots. Evidence still uses the existing defanging rules, even on a reference host.
  Additive section metadata names the exact references and identifiers; no migration is needed.
- Enforced browser tests now wait for font sizes and policy events without repeated string evaluation.
  The exact size, script/style blocking, timeout and accessibility checks remain in place.
  The injection check adds nonce-free test markup to the real response before HTML parsing, preserving its
  security headers; dynamically created scripts follow the policy's separate trusted-code path.
- Browser policy reports use the current `report-to` and `Reporting-Endpoints` mechanism without the
  deprecated `report-uri` directive. The bounded intake still accepts both report formats. Older browsers
  may omit automatic reports; delivery is best effort and needs a trustworthy origin, normally HTTPS.
  Policy restrictions and the strict browser-header scan gate stay in place.
- The reviewed browser assets now include NiceGUI's refreshable wrapper. Its template was missing from
  the finite map and was refused when the workspace loaded it. The wrapper's source is now hash-checked;
  unknown templates and dynamic expressions remain blocked.
- Hash extraction no longer takes MD5 fragments from a longer hex token interrupted by invisible or
  non-ASCII word characters. An explicitly labelled wrapped SHA-256 in the SALT MERIDIAN corpus now
  produces its complete hash, preserving the exact table evidence. Unlabelled lists of MD5 values stay
  separate; malformed declared hashes are dropped rather than guessed.
- The disposable container test helper no longer prints credentials when a local environment file is set.
  Actions registers all fixture masks before starting the helper, which refuses unprepared Actions use.
  The synthetic TLS server also sets an explicit TLS 1.2 minimum; certificate verification stays enabled.
- The ZAP baseline uses the test proxy's IPv4 loopback listener and keeps the named HTTPS URL. A bounded
  check from the pinned scanner image verifies that route with the generated CA before scanning.
- The disposable test proxy selects its existing `localhost` certificate when Java sends no server
  name during TLS setup. The generated CA, hostname verification and scanner checks remain in place.
- Secure-default container checks use the certificate's `localhost` name and verify HTTPS readiness
  before smoke tests. Test credentials are omitted from command arguments and unused config files;
  the runner's environment file is private before credentials are written. TLS checks stay enabled.
- Actor hunt guides again include **Behaviours to check** and **Logs and data to gather** in the preview,
  JSON, Markdown and PDF. They retain the actor playbooks and one opening section, with the existing
  technique, source and guide-size limits. No migration or configuration change is required (R06, #138).
- Concurrent digest publishers now resolve both the logical-slot and actual-window unique constraints.
  Requests for the same slot share the original snapshot and its single audit event. A different slot
  cannot reuse that window, and an outer transaction failure still rolls back publication and its audit.
- Every built Threat Hunt guide offers PDF and Markdown downloads, including TLP:CLEAR guides in the
  public view. Files download from the current page without a new tab. Each click rechecks access and
  rebuilds current visible evidence; saving packages and API access still require sign-in.
- A visitor's Threat Hunt clicks (build guide, copy query, download PDF or Markdown) now share a budget of
  20 a minute per address; page-load limits never counted them. Guide files are built in a worker thread,
  one at a time per page, so a large PDF no longer holds up every other open page.
- Digest publication now rolls back saved editions and their audit records together if the surrounding
  transaction fails. Concurrent publication of the same slot still returns one unchanged edition.
- Digest source health separates feeds that are not configured from failed checks. Missing credentials do
  not count as a failed source or reduce the configured-source success rate; the detail view still shows
  which feeds need configuration.
- Digests use concrete technical findings from recognized intelligence feeds.
  Article-level checks exclude journalism, opinion, commentary, newsletters, podcasts and ambiguous items
  from priorities, themes and updates. New editions use complete story cards; earlier **Threat updates**
  sections remain readable in saved editions.
  Earlier saved **News context** remains historical content. Source-role labels, publisher
  shares and conservative origin groups expose concentration and repeated coverage without claiming
  independent confirmation. Older saved editions retain their original content and show a historical notice.
- Threat Hunt searches the full catalog as you type, including actors beyond the initial 50 choices and
  their aliases. Group guides include **Start a hunt**, which carries the group into the hunt builder
  without creating a record. The existing record-creation action is labeled **Create hunt record**.
- Daily editions retain a full 24-hour view and weekly editions seven days after collection finishes.
  A manual edition no longer shortens the next scheduled briefing. Newly collected reports since the
  previous visible edition are counted separately. Known publication or catalog dates guide inclusion;
  unknown dates use collection time and late arrivals are labeled. Quiet periods retain a dated
  continuing watch from recent evidence, and concrete reports can lead without a matching theme.
- Dark mode uses charcoal and slate surfaces with a blue-violet accent. Digest priorities appear before
  detailed charts; collection coverage and EPSS availability sit in a compact supporting strip.
- Light mode uses neutral white and cool slate surfaces with deep blue-violet accents across the workspace
  and sign-in pages. Text and controls retain the existing contrast targets.
- Existing digest snapshots remain immutable and readable. Editorial refinements preserve enabled
  collection and publication calendars; the optional refresh interval is added by migration `0035`.

- EPSS probabilities just below one no longer round to a misleading 100% chance of exploitation.
- Automatic FIRST EPSS lookups refresh daily once enabled, instead of waiting seven days. Digests still
  check the returned score date and fetch time; old or missing scores remain labelled. NVD and VulnCheck
  refresh intervals stay unchanged.
- Public-view visitors can build, read and download PDF or Markdown Threat Hunt guides from TLP:CLEAR
  intelligence. Public guide reads and downloads save no packages or audit events; the API requires sign-in. The completion message
  offers only the actions available to a visitor.

## 1.1.0 - 2026-11-27

Insight 1.1 adds sign-in and roles (TIP 3.4): viewers, analysts and admins with a permission matrix enforced
by the server, sign-in through your organisation's OpenID Connect provider with roles from its groups, admin
management of people in Settings → People, and a read-only public view that replaces password-free access for
public instances. Every release now proves sign-in against a containerised Keycloak in its gate.

### Upgrade notes

- **Back up first** (`make backup`, or `pg_dump --format=custom` on PostgreSQL) and keep
  `INSIGHT_SESSION_SECRET` unchanged.
- **Leaving password-free access** (`INSIGHT_DEV_NO_AUTH=on`) for a public instance: set
  `INSIGHT_DEV_NO_AUTH=off`, `INSIGHT_MAX_TLP=CLEAR` and `INSIGHT_PUBLIC_VIEW=on`, then restart. Visitors read
  TLP:CLEAR intelligence without signing in; you sign in with the workspace password. Start-up refuses the
  public view with password-free access or any other TLP limit. See the runbook, "Public view".
- Migration `0033` adds the `users` table and records which person each stored session belongs to. It runs at
  start-up; existing sessions stay the operator's. Nothing changes for a single-operator instance: the
  password sign-in is the built-in operator, an admin. Downgrading below `0033` ends people's sessions first.
- API keys now act with a role: `read` and `read-feedback` keys as viewers, `read-write` keys as analysts. No
  route a key could use before is refused now (every admin route was already browser-only).
- Docker: `compose.yaml` passes the new `INSIGHT_PUBLIC_VIEW`, `INSIGHT_OIDC_*` and `INSIGHT_SSO_ONLY` settings
  (all off or empty by default).
- With an identity provider set, stored sessions are also bound to its issuer and client ID and to
  `INSIGHT_SSO_ONLY`: setting the provider up, changing it or turning the password sign-in off ends every
  session once. Without a provider nothing changes.

### Added: roles (TIP 3.4a)

- Three fixed roles, **viewer**, **analyst** and **admin**, and one permission matrix
  ([ADR 0046](docs/adr/0046-sso-sign-in-and-roles.md)). Viewers read and download; analysts also add, review
  and work on intelligence, sync a source now and approve outside lookups; admins also change settings:
  sources and lookup providers on or off, operator sources, schedules, alert destinations and the demo
  reports.
- Every API route has an entry in one permission table and is checked on every request; a route without one
  is refused, and an architecture test fails until it has one. Every workspace action checks the session's
  role on every callback, so a role change applies at once. A role below the action's gets `403 Your role
  does not allow this` (in the workspace, a message saying so).
- `insight users` on the host lists people who signed in through the identity provider and gives or takes
  away a role, disables, enables, signs out or removes them. Every change ends the person's sessions and is
  audited.
- `GET /api/session` also returns the caller's `role`, and the `actor` audit events name them by
  (`operator`, or `user:<id>` for a person).

### Added: the gate against a real identity provider (TIP 3.4d)

- The milestone gate, which every release runs, now signs in through a containerised Keycloak as a newcomer,
  a viewer, an analyst and an admin, with roles from Keycloak groups. It checks in Chromium what each role
  is offered and what the server allows, and runs ZAP's active scan signed in as an analyst (it fails on
  high-risk alerts). See `docs/CI_CD.md`.
- `INSIGHT_OIDC_CA_FILE`: a PEM file of the certificate authorities that sign your provider's certificate,
  for a provider behind an internal CA. They replace the public ones for requests to the provider only.
- The runbook has steps for a staging instance against your provider ("Staging against your identity
  provider").

### Added: sign-in through your identity provider (TIP 3.4b)

- People can sign in through one OpenID Connect provider, for example Keycloak, Authentik, Microsoft Entra ID,
  Google or Okta: set `INSIGHT_OIDC_ISSUER`, `INSIGHT_OIDC_CLIENT_ID`, `INSIGHT_OIDC_CLIENT_SECRET` and
  `INSIGHT_PUBLIC_URL`, and the sign-in page offers **Sign in with your organisation**
  ([set-up per provider](docs/RUNBOOK.md#identity-provider-sign-in)). The authorisation code flow with PKCE,
  checked ID tokens (`RS256`, `PS256` or `ES256`; issuer, audience, expiry and nonce) and no new dependency.
- Someone who signs in for the first time waits with no access until an admin gives them a role in
  **Settings → People** (or with `insight users role` on the host), and the sign-in page tells them so. `INSIGHT_OIDC_ADMIN_GROUPS`,
  `..._ANALYST_GROUPS` and `..._VIEWER_GROUPS` let provider groups set the role at every sign-in instead.
- `INSIGHT_SSO_ONLY=on` turns the workspace password off; `insight users` on the host stays the break-glass.
- Failed sign-ins through the provider are throttled per address before the provider is asked again.
- **Settings → People** (admins only): approve people, change their role, turn them off or on, sign them out
  everywhere, or remove them. A person whose role comes from provider groups is changed in the provider. An
  admin's own account is left to another admin or the host CLI, so nobody locks the last admin out by
  accident. Below the list, recent activity names who did what by name and e-mail address; the API's audit
  log keeps naming people by ID.
- Settings show each role only the controls it may use: analysts sync sources and grade them but see
  switches, schedules, feeds, lookup providers and alert destinations in words; viewers read. **Sync all
  sources** in the brief is no longer offered to viewers or public-view visitors (it was refused when used).

### Added: the read-only public view (TIP 3.4c)

- `INSIGHT_PUBLIC_VIEW=on` lets visitors who are not signed in read the TLP:CLEAR intelligence: the Intel
  Brief, reports, indicators, ATT&CK techniques, threat groups and the hunt guide builder. They cannot change
  anything, look anything up outside Insight, download (downloads go through the API, which still needs a
  sign-in or a key), or see Settings, Share, notes, watch terms, requirements, hunt records, hunt packages or
  products. It replaces temporary open access for public demonstrations: start-up refuses it unless
  `INSIGHT_MAX_TLP=CLEAR`, and together with `INSIGHT_DEV_NO_AUTH=on`. Page loads are rate-limited by address.
  [How to move a site from open access](docs/RUNBOOK.md#public-view).
- The workspace hides buttons and fields a role cannot use; the server still checks every action. A viewer
  reads the review state and credibility of a report instead of changing them.

### Changed

- **Sign out everywhere** ends only your own sessions; other people stay signed in.
- Each signed-in person has their own rate-limit budget, separate from the operator's.

## 1.0.0 - 2026-11-25

Insight 1.0 completes the intelligence program (TIP Phase 4): requirements and requests for information,
confidence and sightings, hunt packages over TAXII, finished intelligence products, operator-defined sources,
infrastructure pivots, the adversary library and a read-only MCP endpoint. A guided Threat Hunt workspace and
a plain-language Intel Brief now lead the workspace.

### Upgrade notes

- **Back up first** (`make backup`, or `pg_dump --format=custom` on PostgreSQL) and keep
  `INSIGHT_SESSION_SECRET` unchanged. Migrations `0024` to `0032` run at start-up. Coming from 0.8.0 or
  earlier, also follow the 0.9.0 upgrade notes (`make exploit-backfill` once).
- Every new outbound feature is off until the operator turns it on: infrastructure lookups, operator sources
  and Censys (`INSIGHT_CENSYS_PAT`, optional `INSIGHT_CENSYS_ORG_ID`). Read-only MCP at `POST /mcp` takes
  existing API keys only.
- The threat library now writes `insight-threat-library-2`. Existing format 1 synced libraries still load;
  run `insight threat-library-sync` to gain the expanded catalog. No database migration is needed for this change.
- Migration `0024` adds the `requirements`, `requirement_criteria` and `requirement_evidence` tables. It runs
  at start-up and changes no existing data.
- Migration `0025` adds the `source_ratings` table and a `credibility` column on reports (every existing report
  starts at 6, cannot be judged). It runs at start-up.
- Migration `0026` adds the `hunt_packages` and `hunt_package_items` tables. It runs at start-up and changes no
  existing data.
- Migration `0027` adds the `sightings` table, and renames API keys with the unreleased `read-rfi` access to
  `read-feedback`.
- Migration `0028` adds product fields to cases (kind, audience, bottom line up front, version) and the
  `case_judgements`, `case_judgement_items`, `case_gaps` and `case_versions` tables. Existing cases become
  unpublished assessments. It runs at start-up.
- Migration `0029` adds explicit software/report links and software targets on actor/campaign links.
  It snapshots the catalog name and type so saved decisions survive catalog removal. Existing records
  are unchanged. Downgrading removes these new software associations.
- Migration `0030` adds `actor_campaigns` and `campaigns.updated_at` (backfilled from creation time). A campaign
  label raise advances its STIX/TAXII modification time so incremental polling sees the changed marking.

### More intelligence context

- Hunt plans exclude indicators whose default verdict lifetime has expired, retaining any restricted
  label that affected the result. Retired ATT&CK tags remain visible in the Enterprise compatibility view.
- **Intel Brief** starts with the last 30 days, with the 7-day option retained. A new **Sector / Industry**
  focus uses saved industry mappings and sources to explain relevant threat groups. Reports mentioning
  sector terms and reports explicitly linked to those groups state why they match. Catalog background
  stays separate; neither match proves a sector was attacked.
- **Threat Hunt** also offers **Sector / Industry**. Browse or search the same 15 categories to build a
  sourced guide, download Markdown/PDF or save an audited draft hunt package. It uses a 30-day report
  window and keeps sector mentions distinct from explicit group links. It never assigns the package to
  an arbitrary actor or turns a sector match into attribution.
- The bundled ATT&CK technique catalogs include **Mobile** and **Industrial control systems (ICS)**.
  The technique explorer and Navigator exports can select a domain; explicit technique IDs in reports
  are recognised across the catalogs. Existing API requests keep the Enterprise default.
- Optional **Censys Platform** host enrichment adds approved infrastructure context for reviewed public
  IP indicators. It uses the operator's token, a bounded metadata cache and shared rate limits. No lookup
  is scheduled. Censys data stays out of intelligence exports and is unavailable in temporary open-access
  mode; account terms and lookup approval still apply.

### Guided threat hunt workspace

- Graphite surfaces, electric cyan accents, sharper cards and console-style navigation replace the purple
  workspace palette. The executive summary and its text span the page; the brief context sidebar is removed.
- Workspace text, report bodies and hunt guides use the available panel width, with wrapping on phones.
  The outer workspace no longer has a fixed desktop width cap.
- **Intel Brief** leads with affected products, known attacks and plain-English impact and next steps.
  The 7/30-day choices, exact CVE/score evidence and date rules remain. The visible last-24-hour receipt
  section and attention highlight are removed; `recent_reports` remains API metadata for compatibility.
- The workspace executive summary shows up to three short, fact-based takeaways and one limitations note.
  API responses and briefing exports retain their full summaries. **Import Intel** opens the existing
  intelligence import dialog from the toolbar.
- A top search bar focuses **Intel Brief** on the same nine starting types as Threat Hunt. Search all
  types or filter to one, choose a match and select **Show brief** for a concise summary with supporting
  reports. **All intelligence** restores the overview. The landing eyebrow text is removed.
- Actor briefs add available background, targets, plain-English methods, watch guidance, tools, aliases
  and catalog sources. Recent linked-report coverage is shown separately from historical catalog context.
- A leaner lower brief keeps **Exploited now** and **Most severe** under **Vulnerabilities to watch**.
  Separate attacker-tactic, watch-term, repeated-indicator and vendor panels, plus the four bottom counters,
  are removed from the landing page. The underlying API and briefing-export details remain available.
- **Threat Hunt** builds a reviewable guide from a sector/industry, threat type, actor, CVE, report/advisory,
  exploit activity, malware/tool, indicator or campaign. Download metadata-only Markdown or PDF; no AI,
  network lookup, telemetry search or rule execution. Guide generation is audited.
- **Save as hunt package** keeps a built guide's focus, guidance and eligible facts in an audited draft,
  then opens its editor. **Open saved package** returns to that draft. Publication remains a separate action.
- Hunt packages move from Share to **Threat Hunt → Saved hunt packages**, with a separate blank-package
  option. Existing products remain under **Advanced: intelligence reports**. Requirements remain under
  **Settings → Intelligence questions (advanced)**, with their APIs and report links intact.
- Sharing badges explain the audience while retaining standard TLP tokens. **Public · TLP:CLEAR** still
  carries copyright and source terms; no records or access limits are relabelled.
- New read endpoints: `GET /api/hunt-guides` and `GET /api/hunt-guides/{kind}/{ref}`. No schema migration or
  dependency change. See [Threat hunt](docs/THREAT_HUNT.md) and [ADR 0041](docs/adr/0041-guided-threat-hunt-workspace.md).

### Poll a TAXII 2.1 collection (TIP 4.5, part 2)

- Add a publisher's collection in Settings, with an optional host environment variable for its credential.
  Poll it once or on a schedule. Each successful import saves the position for next time.
- While temporary open access is on, a collection's credential is never sent: any visitor could repoint the
  source to another host. Such a source shows as not configured; collections without a credential still sync.
- Imports enforce the source and publisher sharing rules, including when a report is updated. A failed
  batch keeps the previous position and reports.
- Migration `0032` adds TAXII settings and records publisher restrictions on imported reports. Downgrading
  to `0031` drops TAXII subscriptions and their sync state. It keeps reports and their handling labels,
  with metadata-only sharing for removed collections. Restore a backup to recover original subscriptions.

### Operator-defined RSS and Atom sources (TIP 4.5, part 1)

- Add a feed in Settings, give it a TLP label and choose whether its publisher permits sharing the text.
  New feeds start off with metadata-only sharing. Switch one on for a manual sync or an optional schedule.
- Removing a source keeps its reports. Future exports of those reports share metadata only, including
  when a client reads them through MCP or TAXII.
- On upgrade, migration `0031` adds operator sources after `0030`. Existing curated feeds keep their settings.
  Downgrading drops the new feed definitions and schedules. Retained reports keep their IDs, text and TLP
  labels and use the earlier schema's metadata-only source key. Restore a pre-upgrade backup to recover its
  original configuration.

### Changed: platform branding

- The workspace, browser title, and sign-in and sign-out pages now use **Cyber Threat Intelligence Platform**
  as the descriptor. The **Insight** name and symbol stay the same.

### Fixed

- Opening a link from another site no longer loops between the workspace and sign-in page when temporary
  password-free access is on. A same-origin page confirms the session before continuing, with a link for
  browsers that block scripts. Session cookies remain `SameSite=Strict`, secure where configured, and
  HTTP-only; password, MFA, origin and CSRF checks are unchanged.

### Added: actor activity timelines and software Navigator (TIP 4.7, part 3)

- Threat guides, JSON and Markdown include a dated timeline: public ATT&CK campaigns, explicitly associated
  analyst campaigns, current reports linked to or naming the group, the latest hunt package publication and
  retirement, and sightings of accepted indicators in current linked reports. Every event states its source,
  date meaning and sharing label. This is not inferred attribution or a complete historical archive.
- `GET /api/actors/{ref}/timeline` and explicit campaign association APIs/editor; campaign labels retain the
  strictest association label after removal. Software Navigator layers use only catalog techniques; actor
  layers add software-only context at score zero without changing existing scores or hunt hypotheses.

### Added: read-only MCP (TIP 4.8)

- Eight tools at `POST /mcp` search reports and indicators, show report summaries and indicator context,
  and read open requirements, hunt packages, threat groups and the landscape.
  Supports protocols 2026-07-28 and 2025-11-25, API-key TLP ceilings, publisher reuse rules and a separate
  per-key rate budget. Browser sessions never authorize it.
- Calls are audited as `mcp.call`; no write tools, OAuth, model calls, new dependencies or schema migration.
  See [MCP.md](docs/MCP.md) and [ADR 0039](docs/adr/0039-read-only-mcp.md).

### Added

- TIP 4.6 part 1: optional manual RDAP and RIPEstat infrastructure lookups with off-by-default Settings
  switches, explicit disclosure approval, a 24-hour cache, and provider/date-labelled link-map context.
  Only reviewed indicators in current TLP:CLEAR reports qualify. RDAP contact data is discarded.
  No migration is required.
- Long certificate names and issuer text stay within the phone dialog when a result is expanded.

- Long domains wrap within the pivot title and approval label on phones, including larger text.

### Added: certificate transparency (TIP 4.6 part 2)

- Optional crt.sh pivots show up to 500 distinct certificate names, issuer and validity dates from a reviewed
  domain in a current CLEAR report, with provider/date links in the map. Settings starts off; each uncached
  lookup needs explicit consent. Cache reads recheck eligibility; shared throttling and audit apply.
- Includes shared infrastructure-pivot API and workspace support. The same boundary applies to RDAP and RIPEstat. [Operator guide](docs/INFRASTRUCTURE_PIVOTS.md), [ADR 0037](docs/adr/0037-infrastructure-pivots.md).
- Upgrade: no database migration or new dependency; no outbound calls until enabled and approved.

- Long passive DNS names and answers stay within the phone dialog when a result is expanded.

### Added: passive DNS (TIP 4.6 part 3)

- With approved CIRCL access and host credentials, an optional manual pivot shows up to 500 DNS history
  records with dates and counts. Its active resolver is explicitly disabled. The provider starts off and
  each uncached lookup needs consent for a reviewed value in a current CLEAR report.
- Shared pivot API, cache, audit, throttle and link-map controls keep provider context separate from
  reviewed indicators.
  [Guide](docs/INFRASTRUCTURE_PIVOTS.md) · [ADR 0037](docs/adr/0037-infrastructure-pivots.md).
- Upgrade: no database migration or dependency. No CIRCL calls without host credentials, Settings opt-in and approval.

### Added: finished intelligence products (TIP 4.4)

- **Cases are now Products**, written where the evidence is: a bottom line up front, key judgements in ICD
  203's estimative language (almost no chance to almost certain) with the analyst's confidence and the evidence
  behind each, the analysis, and intelligence gaps ([ADR 0036](docs/adr/0036-intelligence-products.md)).
- A gap can be asked as a request for information in one click.
- **Publish** keeps the product exactly as it is as a numbered version. It needs a bottom line and at least one
  key judgement, each with evidence. The label is never below the strictest source, judgement or gap it holds.
- Download the draft or any version as **Markdown** (the label first and last) or as a **STIX 2.1** report with
  a note per key judgement and gap; cited reports go out as references, never their text. Sources show their
  Admiralty grade, and indicators their confidence.
- Or download it as a **PDF** to hand to readers: the TLP label at the top and bottom of every page in TLP 2.0
  colours, network indicators defanged so no one opens one by accident, headings and lists tagged for screen
  readers, and a bookmark per section. Insight writes it itself: no new dependency.
- `/api/cases/{id}/judgements`, `/gaps`, `/gaps/{id}/rfi`, `/publish`, `/product` and `/export`; the case
  routes take and return the product fields. The API keeps the name `cases`.

### Added: software links and sharing (TIP 4.7 part 2)

- Search software in **Investigate > Threat groups**, review reports that name it, and save or remove
  labelled report links. Name matches are candidates only. The report reader also offers software links.
- Actors and campaigns can have explicit software-use links through their existing links editor and API.
  Report co-occurrence never creates an attribution or a `uses` relationship.
- STIX exports and the Reviewed indicators TAXII collection include linked malware and tools, with stable
  software IDs and sharing labels on every association. More restricted links do not alter a report's label.
- `/api/software`, software detail and report-link routes, and `/api/documents/{id}/software`.
- TAXII polling picks up later label changes to explicit actor/campaign links and includes the updated
  subject version, even when the subject was created before the link.

### Added: sightings from hunt tools (TIP 4.2)

- A hunt tool reports a known indicator it saw in its own data with `POST /api/sightings`: when, how often,
  where, and which hunt package it was running ([ADR 0035](docs/adr/0035-sightings.md)). A key with
  `read-feedback` access may send sightings and requests for information, and nothing else.
- Sightings are the strongest confidence signal: each place an indicator was seen counts as a completely
  reliable source, ageing from when it was last seen. The indicator explorer shows **Seen in your own data**.
- `GET /api/sightings` and `DELETE /api/sightings/{id}`.

### Added: adversary library software and aliases (TIP 4.7 part 1)

- Both library editions include every current ATT&CK malware and tool, with aliases, descriptions,
  platforms, techniques and groups that use it, including software with no listed group.
- MISP synonyms from uniquely matched entry names improve group searches and reports naming a group.
  Every alias retains its source. Ambiguous names and similar links never merge groups or create analyst links.
- The pure, pinned build keeps the MITRE and MISP notices and a bundled edition under 1 MB.
  See [ADR 0038](docs/adr/0038-adversary-library.md) and [the guide](docs/THREAT_GUIDES.md).

### Added: hunt packages over TAXII (TIP 4.3)

- **Hunt packages** in Share: one hypothesis for a hunt tool to test, with the ATT&CK techniques, indicators,
  detection rules and reports behind it, and a TLP label that is the strictest of what it holds
  ([ADR 0034](docs/adr/0034-hunt-packages.md)). **Add to hunt package** in the reader and the indicator
  explorer.
- Published packages are served in a new TAXII collection, **Hunt packages**, as STIX 2.1: a `grouping` with
  the hypothesis, `attack-pattern`s, `indicator`s, and each rule as an `indicator` whose `pattern_type` is its
  rule language. Retired packages come back as revoked, so hunt tools learn they no longer apply.
- Detection rules can now be **Suricata** and **Snort** rules as well as YARA and Sigma (stored as text, never
  run).
- `/api/hunt-packages` routes, including a STIX download to check a draft, and a glossary entry for TAXII.
- Hunt records (TIP 2.10) stay as they are: running hunts and recording their results belong to the hunt tool.

### Added: confidence and source reliability (TIP 4.2)

- Grade each source on the Admiralty scale, from **A** (completely reliable) to **F** (cannot be judged), and
  each report from **1** (confirmed by other sources) to **6** (cannot be judged)
  ([ADR 0033](docs/adr/0033-confidence-and-source-reliability.md)).
- Every indicator gets a **confidence** from 0 to 100, built from how many independent sources report it, how
  far each is trusted, and how old the reports are. IP addresses lose half their weight every 30 days, domains
  every 90; hashes do not age. A source can age faster. The indicator view shows the score and the sources
  behind it.
- **Settings > Source reliability** grades sources and shows what each adds: reports, indicators, indicators
  no other source reported, and how often its indicators were rejected.
- `GET`/`PUT /api/source-ratings`, `PUT /api/documents/{id}/credibility`, `GET /api/entities/{id}/confidence`,
  `confidence` in `GET /api/entities/{id}`, and glossary entries for reliability, credibility and confidence.

### Added: intelligence requirements and requests for information (TIP 4.1)

- A **Requirements** section (second in the menu) for priority intelligence requirements (PIRs), narrower
  requirements under them, and requests for information (RFIs): each a question with who needs the answer, a
  priority, a due date and a TLP label ([ADR 0032](docs/adr/0032-intelligence-requirements.md)).
- Criteria say which reports address a requirement: a term, a CVE, an ATT&CK technique, a threat group or a
  campaign. Matches are counted on read from the reports each reader may see, so each requirement shows how
  many recent reports address it, and one with nothing in 30 days shows as **quiet**.
- The reader lists the requirements a report addresses, with **Cite as evidence**. Requirements keep their
  cited reports and the current answer; answering an RFI marks it answered.
- A new API key access level, **`read-feedback`**: read, plus filing requests for information with
  `POST /api/rfis` and sightings with `POST /api/sightings`, and nothing else. A hunt or response tool can ask
  a question and poll for the answer, and report what it saw.
- `/api/requirements` routes, `GET /api/documents/{id}/requirements`, an **Open requests** counter on Today,
  and glossary entries for PIR and RFI.

### Changed: a side menu built around the analyst's day

- The workspace is organised as **Intel Brief**, **Triage**, **Investigate**, **Threat Hunt**, **Share** and
  **Settings** instead of eight tabs under the brief. Investigate holds indicators, CVEs, ATT&CK techniques and threat
  groups; Settings holds sources, lookups, watch terms and alerts; Share gathers the IOC export and how to
  set up TAXII, API keys and MISP.
- **Ingest intelligence** is now **Add intelligence**.
- Nothing was removed, and the API is unchanged.

### Changed: dependencies

- Runtime libraries refreshed (#119): FastAPI 0.165.0, NiceGUI 3.19.0, python-socketio 5.18.1, Pydantic 2.14.4,
  SQLAlchemy 2.1.9, certifi 2026.11.20 and patch releases. The locks stay hash-pinned.

### Changed: darker colours

- The dark theme is now graphite with a cyan accent; the light theme uses a deep teal accent. Every text
  colour still meets WCAG AAA (7:1) and APCA on every background. Set `INSIGHT_THEME=dark` to make the dark theme the default for every browser.

## 0.9.0 - 2026-11-22

### Upgrade notes

- Migration `0019` adds the `exploit_signals` table at start-up. Run `make exploit-backfill` once to read
  reports stored before this release (safe to rerun).
- Migration `0020` records when each KEV entry last changed; existing entries start with their last sync time.
- Migration `0021` adds the `cases` and `case_items` tables.
- **PostgreSQL:** migration `0022` turns 48 timestamp columns into `timestamptz`, rewriting those tables once
  in a single transaction. Back up first (`pg_dump --format=custom`); a value that is not a timestamp stops
  the upgrade and changes nothing. SQLite is unchanged.
- Migration `0023` adds where a paged feed resumes (`fetch_state.cursor`).
- `GET /api/cves` has two new groups, so `tier` numbers after *Known exploited* move down by two. Scripts that
  compare tier numbers should use the new numbers or the `label`.

### Added: Shodan exposure context (TIP 3.7)

- With your own `INSIGHT_SHODAN_KEY`, **Shodan exposure context** in Entity explorer looks up a reviewed
  public IPv4 from a current TLP:CLEAR report after you approve it: open ports, host names, organisation,
  network, tags and the CVEs Shodan links to the host. No key, no calls; nothing runs on a schedule.
- Refusals for the key, plan or credits are shown in the dialog. Answers are reused for 24 hours, attributed
  to Shodan, and banners are never kept. `POST /api/enrichment/shodan/{ip}` and `GET /api/ips/{ip}/shodan`
  for scripts. Censys waits for its new Platform API. [ADR 0031](docs/adr/0031-shodan.md)

### Changed: PostgreSQL timestamps and OTX paging (issue #11)

- On PostgreSQL, timestamps are real `timestamptz` columns, so the database compares and indexes moments
  instead of text. The API, exports and workspace show the same ISO-8601 UTC values as before.
- OTX syncs read up to four pages of subscribed pulses (was one), then only pulses changed since the last
  pass. A longer backlog or a sync that fails part-way continues from the next page at the following sync.
- The milestone gate holds PostgreSQL to a tighter performance budget of its own.
  [ADR 0030](docs/adr/0030-postgres-timestamps-and-feed-cursors.md)

### Added: cases (TIP 3.8)

- **Cases** group one investigation's reports, indicators, actors and campaigns with your notes. Open one in
  the new **Cases** tab, or use **Add to case** in the reader and the entity explorer. Each case shows what
  happened to it (from the audit log) and closes with a note saying what you found; a closed case does not
  change until you reopen it.
- A case's label is the strictest of what it holds and of TLP markings in its text, and removing an item does
  not lower it. Deleting a report, indicator, actor or campaign removes it from every case.
- `/api/cases` for scripts, within each key's TLP limit. [ADR 0029](docs/adr/0029-cases.md)

### Added: more in the TAXII server

- **Techniques, actors and campaigns.** The *Reviewed indicators* collection now also serves the ATT&CK
  techniques tagged on its reports, and your actors and campaigns with their links, within the key's TLP
  limit. Their IDs are stable, so a polling client updates them instead of storing duplicates, and an old actor
  you link today reaches the client at its next poll.
- **A CISA KEV collection.** A second collection serves every synced KEV entry (public, TLP:CLEAR) with its
  dates, required action and ransomware use. An entry appears again only when CISA changes it.
  [TAXII.md](docs/TAXII.md)

### Added: exploit availability (TIP 3.3)

- **Public exploit signals from your reports.** When a report mentions a public proof of concept, a Metasploit
  module or an Exploit-DB entry near a CVE, Insight notes it (not when the text says there is none). The reader
  says so beside the CVE, and the CVE moves to a new **Public exploit** group, above EPSS and CVSS. Only the
  fact is stored, never exploit code.
- **VulnCheck KEV lookups (optional).** With your own free VulnCheck community token
  (`INSIGHT_VULNCHECK_API_KEY`) and the switch on in **Sources**, Insight asks VulnCheck KEV about CVEs in
  TLP:CLEAR and GREEN reports, like NVD and EPSS. A listed CVE goes to **Reported exploited**; its public
  exploits are counted and linked on VulnCheck's site. Only dates, counts and VulnCheck links are kept, and
  every view with VulnCheck data credits it, as its terms require.
- **The brief** marks new KEV entries that also have public exploit code and says how many.
- `GET /api/cves`, `GET /api/cves/{cve}/scores` and `GET /api/entities/{id}` (CVEs) gain an `exploit` field,
  within the caller's TLP limit. [ADR 0028](docs/adr/0028-exploit-availability.md)

### Added: ranked search and a link map (TIP 3.2)

- **Best match first.** Typing in the inbox search now ranks reports: every word must match, in any order
  (quotes keep a phrase together), and reports about the subject come before reports that mention it once.
  Each result shows the text around the match. The ranking is the same on SQLite and PostgreSQL.
  `GET /api/search` returns it with scores; `GET /api/documents?q=` is unchanged.
- **Link map.** **Show links** on a report or an indicator lists what it links to (indicators, reports, ATT&CK
  techniques and groups, your actors and campaigns) and, on request, what is two steps away. Any entry can be
  put in the centre. `GET /api/graph` returns the nodes and edges. Only recorded links appear, within your TLP
  limit, capped and in a fixed order. [ADR 0027](docs/adr/0027-ranked-search-and-link-graph.md)

### Added: MISP on your own network

- `INSIGHT_MISP_PRIVATE_NETWORK=on` lets `insight misp-export --push` and `misp-import --fetch` reach a MISP
  instance on a private network. It is off by default; loopback, link-local (cloud metadata), multicast and
  reserved addresses stay blocked, and only MISP transfers are affected. A private address without the setting
  now says which setting to use. [MISP.md](docs/MISP.md)

### Fixed

- A PDF import now checks its details and parses the file before it opens a database session, in the API, the
  workspace and `insight import-pdf`. The sandboxed parse can take up to 10 seconds; no session waits on it, and
  a later change cannot make one hold a connection or lock during it. A test pins the order.

## 0.8.0 - 2026-11-21

### Upgrade notes

- Migrations `0015` to `0018` run at start-up (manual threat links, PDF provenance, MFA seed encryption,
  review times). **Keep `INSIGHT_SESSION_SECRET` unchanged:** it now also encrypts the authenticator pairing,
  and `0017` refuses to run, leaving the database as it was, if the secret is missing. Changing it later
  means pairing the authenticator again.
- Public deployments: turn on MFA (`make mfa-enable`), then set `INSIGHT_REQUIRE_HARDENED=on`.
- PDF import needs Linux with libseccomp (the container image has it); elsewhere it is refused, never run
  unsandboxed.

### Added: a read-only TAXII 2.1 server (TIP 3.1)

- SIEMs and threat-intelligence platforms can poll `/taxii2/` with the API key (`Authorization: Bearer`).
  One collection, **Reviewed indicators**: the indicators and CVEs an analyst accepted, their reports and TLP
  markings, within the key's TLP limit and the publishers' reuse rules, validated like the STIX export.
  [TAXII guide](docs/TAXII.md), [ADR 0026](docs/adr/0026-taxii-server.md)
- Objects keep the same ID in every poll, and `added_after` returns only what changed, including indicators
  accepted long after their report arrived. Reads are audited (`taxii.read`) and have their own budget of 240
  per hour per key. Nothing can be written.
- **Upgrade:** migration `0018` records when each mention is reviewed (`observations.reviewed_at`).

### Changed: the KEV inbox policy (TIP 1.1)

- After the first sync, every CVE that CISA adds to KEV becomes an inbox report, even when more than 100
  arrived between syncs or the entry carries an older date (up to 500 per sync). The first sync still makes
  reports for only the newest 100 entries. Older entries stay catalog-only and still mark their CVEs in the
  reader, the brief and the Prioritised CVEs tab. The policy is written down in RUNBOOK section 8.

### Added: a hardened mode for public deployments (TIP 0.3)

- **`INSIGHT_REQUIRE_HARDENED=on`** refuses to start unless `INSIGHT_SECURE_COOKIES=1` and `INSIGHT_MFA=on`,
  and password-free access is off. The message names each missing setting. Default `off`, so local
  development is unchanged; anything other than on/off stops start-up. CLI commands still run, so
  `make mfa-enable` can fix a refusal. [Reverse proxy](docs/RUNBOOK.md#reverse-proxy-public-deployment)
- **One start-up warning** when an instance answers to a non-local host name or trusts a reverse proxy but
  secure cookies or MFA are off, or password-free access is on. It replaces the separate secure-cookie
  warning. Password-only sign-in behind a proxy is now a warning, not a note.

### Authenticator pairing secrets encrypted at rest (review L2)

- Migration `0017` encrypts existing MFA pairing secrets with a key derived from `INSIGHT_SESSION_SECRET`.
  Keep that value in the migration and server environments to continue using the same authenticator.
  Restoring an encrypted database requires the matching secret to keep its pairing. After deliberately rotating
  the secret, pair the authenticator again using the host CLI. [Upgrade and recovery](docs/RUNBOOK.md#sign-in-second-factor-mfa)

### Local PDF advisories

- Import text from a local PDF into the normal report review workflow using the workspace, CLI or API.
  The provenance panel and report JSON include the original file’s SHA-256, size and page count.
  Migration `0016` adds the attachment metadata table. [Usage and limits](docs/API.md#post-apidocumentspdf)

### Manually tracked actors and campaigns

- Analysts can create campaigns in the workspace or API and explicitly link their actors and campaigns to
  reports, indicators and ATT&CK techniques. STIX exports carry the selected links with their TLP markings.
- Migration `0015` adds campaigns, explicit links and sharing labels for existing actor/report links.
  Existing notes and actor descriptions that contain a higher TLP marker now raise the label.

### Detection rule files

- Attach YARA or Sigma rules to reports, actors, techniques, CVEs and malware families. Download the original
  text with its SHA-256, licence, source and sharing label. [Rule files](docs/THREAT_GUIDES.md#rules)

## 0.7.0 - 2026-11-21

### STIX 2.1 export

- Export indicators, CVEs and report provenance with TLP 2.0 markings from the workspace, the CLI
  (`insight export-stix FILE`) or `GET /api/iocs/stix`. Every bundle is validated locally before download.
  The existing report, review and publisher sharing rules apply. [Export guide](docs/IOC_EXPORT.md#stix-21-export)

### STIX 2.1 import

- Import local STIX bundles from the ingest dialog, `insight import-stix FILE` or `POST /api/import/stix`.
  Each report keeps its source identity, typed observations, TLP and publisher handling restrictions.
  [Import guide](docs/API.md#post-apiimportstix)

### GreyNoise Community IP context

- Entity explorer and the API support a manual GreyNoise lookup for accepted public IPv4 indicators in current TLP:CLEAR reports. Insight caches provider context and no-record responses for 24 hours. [Operator guide](docs/RUNBOOK.md#greynoise-community-ip-context)

### MISP event exchange

- The host CLI now exports reviewed indicators to MISP event JSON and imports trusted events into the inbox.
  It also supports explicit transfers to a configured MISP instance. [MISP guide](docs/MISP.md)

### Optional indicator feeds

- The Sources tab can now sync URLhaus, ThreatFox and MalwareBazaar using an operator's abuse.ch key.
  The feeds start switched off. They ingest recent indicator metadata and keep source evidence in Insight.
- Added optional AlienVault OTX subscription sync. With your own key, Insight imports public CLEAR/WHITE
  pulses as reports and links revisions to their OTX pulse ID. [Runbook](docs/RUNBOOK.md#8-sources-enrichment-and-their-failures).

**Upgrading from 0.6.0:** migrations `0009` (ATT&CK technique tags), `0010` (source switches), `0011`
(alerts), `0012` (CVE lookup failures), `0013` (more KEV fields; the next KEV sync fills them) and `0014`
(threat guides: actors, report links, industry decisions, rules, hunts) run at start-up, or with `make migrate`. Reports stored before the upgrade get their technique tags when you run
`make attack-backfill` once (safe to run again). The new threat-research sources start switched off: Insight
contacts no new host until you switch one on. **Exports change for SANS ISC and NCSC reports:** their text and
evidence are no longer included (their publishers allow metadata only). The public `GET /health` response now
contains only `{"status":"ok"}`. Clients that used it to read the running version can get `version` from
`GET /api/session` with a signed-in browser session. TLP-limited API keys may now read cached CVE scores (`GET /api/cves/{cve}/scores`) for
CVEs in reports they can see; starting a lookup stays refused to them. The new password-free access
(`INSIGHT_DEV_NO_AUTH`) is off unless you set it to `on`.

### More defanged indicators in reports

- The extractor now recognizes web links beginning with `[http]://` or `[https]://`, plus e-mail addresses
  written with `[at]` or `(at)`. The highlighted text keeps the spelling from the source report.
- New reports and revisions record extractor version `regex-v5`. The benchmark includes three attributed
  U.S. government advisory excerpts and four new synthetic cases.

### E-mail addresses in reports

- Insight can highlight an e-mail address in its source report and show other reports that mention the same
  mailbox. Each address carries a personal-data warning. IOC exports can filter out entries with that flag.
- E-mail support was introduced with `regex-v4`. Earlier reports keep their original observations and review decisions.

### Alerts for network sensors

- Download Suricata or Snort 3 rules from the IP or domain blocklist. Rules alert on traffic involving a
  reviewed address or a DNS lookup for an exact reviewed name. [Sensor rule formats](docs/IOC_EXPORT.md#network-sensor-rules).

### Network ranges in reports

- Insight now recognizes IPv4 and IPv6 network ranges (CIDR). Analysts can review a whole range,
  find other reports that mention it, and include it in indicator exports. The original spelling stays in
  the evidence. CIDR support was introduced with `regex-v3`. Insight skips the universal networks
  `0.0.0.0/0` and `::/0`, which occur in firewall and cloud rules.
- **IOC exports:** the default now includes `cidr` entries. Select the previous kinds with `--kind` or the API's
  `kinds` field. Consumers that validate indicator kinds need the updated schema.

### Manage alert destinations on the host

- `insight notify` lists, adds, enables, disables and removes destinations. It reads new addresses from
  a hidden prompt or standard input and saves JSON signing keys to a new owner-only file. The list shows the name, ID, style, state and TLP limit.

### Added: a prioritised CVE view, and a brief that uses ransomware use, NVD and EPSS (TIP 1.3)
- **Prioritised CVEs** tab and `GET /api/cves` ([ADR 0024](docs/adr/0024-prioritised-cves.md)): the CVEs in your
  reports, most urgent first by stated rules: used in ransomware (CISA KEV), known exploited, likely to be
  attacked soon (EPSS 10% or more), critical (CVSS 9 or more), high (CVSS 7 or more). Each row says why it is
  there, lists the facts behind it and opens its newest report. Follows the TLP limit; the demo is left out.
- **The brief:** *Exploited now* lists ransomware-linked entries first; the summary says how many; new findings
  **Used in ransomware attacks** (first) and **Likely to be attacked soon** (with the EPSS caveat). *Most
  severe* now also uses NIST NVD's score for any CVE a new report mentions, says where each score comes from,
  and shows NVD's beside a CISA advisory's when they differ.
- **More of CISA KEV (TIP 1.1):** the weakness name, known ransomware use, notes and CWEs are kept (migration
  `0013`), and the reader shows ransomware use and the name beside a CVE. KEV report text is unchanged.

### Fixed: field labels no longer overlap their examples
- An empty field showed its label and its example on top of each other (for example "Watch term" over
  "e.g. Palo Alto, VPN, identity"). The example now appears only once the label has moved up, as the
  framework intends; the readable colour of examples is unchanged.

### Security: fixes from the 2026-11-21 code review
- **M1, sign-in lockout:** 30 wrong passwords a minute from anyone used to refuse every sign-in, the right
  password included, and the operator's attempt waited behind every pending bad guess. The backstop now
  refuses only wrong passwords (still after the 1 s delay), and the delay no longer holds the check lock
  ([ADR 0002](docs/adr/0002-login-delay-not-lockout.md)).
- **M2, one bad CVE could stop NVD scoring:** a CVE NVD cannot answer for is now set aside with a growing wait
  (1 hour, doubling up to 7 days) while the rest of the batch goes on; the job fails only when every CVE in it
  failed or the provider itself is unavailable. Migration `0012` adds `lookup_failures`
  ([ADR 0023](docs/adr/0023-automatic-cve-lookups.md)).
- **M3, the image's Python was not fully tested:** the container ships Python 3.15 (a Dependabot bump), but
  pull requests ran the full suite on 3.11 and 3.14 only. 3.15 is now in the test matrix and the package
  classifiers. Add `Tests (Python 3.15, SQLite)` to the required checks on `main` (docs/CI_CD.md).
- **L1, DNS rebinding (TIP 0.4):** source syncs, CVE lookups and alert webhooks resolved a host to check it and
  again to connect, so a changing DNS answer could reach loopback, a private network or cloud metadata. They
  now connect to the checked address, keeping the host name for TLS and the `Host` header, and judge
  IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) by the address they reach.
- **L3, watch terms for TLP-limited keys:** `GET /api/watch-terms` is now refused (`403`) to TLP-limited API
  keys, like the audit log: terms often name clients, internal hosts or sensitive projects.
- **L4, the demo through an API key:** `POST /api/demo` is now for browser sessions only (keys get `403`), and
  the demo leaves out reports above `INSIGHT_MAX_TLP` instead of storing its AMBER+STRICT report past the limit.
- **L5, one lock for every background job:** source syncs, CVE lookups and alert deliveries shared the sync
  lock, so a lookup batch made *Sync all* answer `409` and alerts waited behind long syncs. They now run in
  separate lanes, side by side, each with its own lock; only syncs share the lock of *Sync now*
  ([ADR 0018](docs/adr/0018-opt-in-scheduled-syncs.md)).
- **L6, downloads without an overall time limit:** the 25 s timeout applied to each read, so a server sending a
  little data every 24 s could stretch one sync out for hours. Every download now stops after 120 seconds and is
  recorded as a failed fetch.
- **L7, CI images pinned by tag:** gitleaks (with the repository mounted), ZAP (on the host network) and the
  rehearsal's registry now run from digests, and `scripts/check_pins.py` fails on any third-party `docker run`
  image that is not pinned by digest. Dependabot does not update these; docs/CI_CD.md says how to.
- **N1, spreadsheet formulas in the blocklist CSV:** a cell starting with `=`, `+`, `-`, `@`, a tab or a carriage
  return now gets a leading `'`, so a spreadsheet shows it as text.
- **N2, the CVE due list:** the 15-second check for CVEs to look up now filters in the database (`NOT EXISTS`,
  `LIMIT`) instead of loading every CVE and cache row.
- **N3, a stale gitleaks exemption:** the test's fake API key carries an inline `gitleaks:allow`, so scans of
  the working tree stay clean wherever the line moves; the history fingerprint stays for `gitleaks detect`.
- **N4, the password's length:** sign-in pads the supplied and stored password to one fixed width before the
  constant-time comparison (no hashing), so response times no longer hint at its length. (The first version
  compared SHA-256 digests, which CodeQL flags as weak password hashing.)
- **N5, formatting:** the Python examples in docs/ALERTS.md, docs/API.md and docs/LLM_EXTENSION.md are
  formatted, so `ruff format --check .` passes on the whole repository.

### Changed: a clearer executive brief (from #39)
- Keep the **Insight** name and symbol; use **Cyber Threat Intelligence Feed** as the tagline and remove
  **Collect. Connect. Understand.** The threat landscape now leads the page, above the report tools.
- The threat landscape adds **What needs attention**: plain findings (known exploitation, a recurring topic or
  vendor, the highest severity, your watch terms, the last 24 hours), each with a conditional next step and
  links to its evidence; a **Last 24 hours** count beside the executive summary; and **About this brief**, the
  limits of the data and how fresh each source in use is.
  **Exploited now** and **Most severe** remain separate: known exploitation and technical severity are
  different signals. Repeated reporting is described as attention in collected sources, never as proof that
  attacks are increasing or that the operator's systems are affected.
- `GET /api/brief` retains `days`, `since`, `summary` and `sections`, and adds `as_of`, `recent_reports`,
  `report_count`, `source_count`, `highlights` and `coverage`. The brief uses stored reports and public KEV
  context; it makes no external AI call or new source request. Counts and evidence respect the caller's TLP
  limit. No database migration is needed. Field reference: [API](docs/API.md#executive-brief).
- Design, evidence rules and limits: [Executive brief](docs/EXECUTIVE_BRIEF.md).
- Phone header controls wrap at narrow widths, including temporary open access with larger text at 320 px.
  Long feed titles, URLs and source names wrap within their cards and opened reports instead of being cut off.
  Report review controls and extracted values also stay within a narrow reader.

### Added: temporary password-free operator access
- `INSIGHT_DEV_NO_AUTH=on` lets a visitor enter through `/login` without a password. It is **off by default**,
  rejects invalid values and cannot be combined with MFA. Password and signing-secret configuration remain
  required. On a public domain, enabling it deliberately gives anyone access to reports and operator tools.
- This mode uses normal expiring sessions, CSRF and same-origin checks; direct API calls still need a
  session or key. Turning it off and restarting with the changed environment invalidates open-mode sessions
  and restores the retained password. A workspace notice identifies the active mode.
- Configuration, consequences and restoration checks: [Runbook](docs/RUNBOOK.md#temporary-password-free-access)
  and [security record](docs/SECURITY.md#temporary-public-operator-access). The switch has no automatic expiry.

### Added: industry threat profiles and actor threat guides (TIP 2.10; minimum of TIP 2.5 and 2.7)
- **Industry threats tab** ([ADR 0025](docs/adr/0025-threat-guides.md), [docs/THREAT_GUIDES.md](docs/THREAT_GUIDES.md)):
  pick one of 15 industries and see up to ten groups that a cited source says target it, ordered by how many of
  your reports name them, then latest public activity, then known techniques, with the evidence for each: the
  quoted MITRE ATT&CK sentence or the MISP galaxy sector label, linked to its source. Never inferred from
  indicators, techniques or co-occurrence.
- **Threat guides** for any ATT&CK group or an actor you track: aliases, industries and victim countries,
  campaigns, techniques by tactic (downloadable as an ATT&CK Navigator layer), tools and malware, mitigations,
  your linked reports and reports that name the group, sources and the TLP label. Download as Markdown or JSON
  (`insight-threat-guide-1`), optionally at a lower TLP (`max_tlp`), audited as `actor.guide`.
- **Threat hunting**: one starting hypothesis per technique from ATT&CK detection strategies and data components,
  with log sources; an indicator sweep list (JSON or CSV) from the reports you **linked** to the group, without
  private, benign or expired indicators (reports that only *name* the group are listed in the guide but feed
  the sweep list only on request: `linked_only=false`, `--include-named`, or the second download in the UI); YARA and Sigma rules stored as text (never run) and linked to groups,
  techniques or reports; and hunt records of what was checked, when, and the result.
- **Actors and report links (TIP 2.5 minimum)**: track your own actor, optionally the same as an ATT&CK group;
  link reports to a group from the reader (**Threat groups**); add an industry with a citation or remove one
  with a reason. Every change is audited and carries its own TLP label.
- **A bundled threat-group library** (`src/insight/data/actors.json`, about 600 KB) built by
  `scripts/update_actors.py` from MITRE ATT&CK Enterprise 20.1 and the MISP galaxy threat-actor cluster
  (version 359), both pinned by commit and SHA-256, so it works offline. `insight threat-library-sync`
  (`make threat-library-sync`) fetches the same pinned releases on request for a fuller copy (whole
  descriptions, procedure examples, analytics). Attribution in NOTICE.
- API: `GET /api/industries`, `GET /api/industries/{key}/actors`, `GET|POST /api/actors`,
  `GET /api/actors/{ref}`, report links, industry decisions, `GET /api/actors/{ref}/guide|navigator|sweep`,
  hunts (`/api/actors/{ref}/hunts`, `/api/hunts/{hunt_id}`) and rules (`/api/rules`). All follow the caller's TLP
  limit; labelled writes also follow `INSIGHT_MAX_TLP`.
- CLI: `insight industries`, `insight threat-profile INDUSTRY`, `insight threat-guide REF FILE`
  (`--format md|json|navigator|sweep-csv|sweep-json`, `--max-tlp`, `--include-named`), `insight rule-add FILE` and
  `insight threat-library-sync`.
- Deleting a report also removes its group and rule links, and industry decisions that cited only that report.
- Review fixes before release: a guide's label (banner, JSON `tlp`, CSV `# TLP:` line, Navigator metadata) is
  now at least as restrictive as every sweep row (a verdict's label can be stricter than its report's) and as the
  reports behind its "recent reports" counts; the sweep list defaults to linked reports only; replacing an
  industry decision above a key's TLP limit answers `404` like other hidden items; the guide dialog's
  `aria-label` is no longer formatted into a props string.

### Added: automatic CVE lookups at NIST NVD and FIRST EPSS (TIP 1.2)
- **Severity and attack likelihood beside every CVE** ([ADR 0023](docs/adr/0023-automatic-cve-lookups.md)): the
  reader shows a line such as "CVSS 9.8 (Critical), NIST NVD · EPSS 4.2% chance of exploitation attempts within
  30 days, higher than 91% of CVEs (FIRST)", and the lookup dialog shows the parsed scores, NVD's description and
  weakness types, with the provider's raw answer one click away (review C2).
- **Automatic lookups**, off until switched on per provider in the **Sources** tab (audited): the job runner looks
  up CVEs from current TLP:CLEAR and GREEN reports, newest first, and refreshes EPSS weekly and NVD monthly. CVEs
  seen only in AMBER or RED reports are never looked up by themselves; only CVE numbers are sent.
- **One throttle per provider** shared by people, the API and the job runner (review B2): NVD every 6.5 s, or
  every 0.7 s with the new optional `INSIGHT_NVD_API_KEY`; EPSS every second. EPSS and NVD no longer share one
  window, so a lookup at one never makes the other wait.
- `GET /api/cves/{cve}/scores` reads the cached scores without contacting anyone, following the caller's TLP
  limit.
- Insight shows NVD's notice where NVD data appears: "This product uses the NVD API but is not endorsed or
  certified by the NVD."

### Added: alerts (#15)
- **Alerts when a new report mentions a watch term, or CISA adds a KEV entry** ([ADR 0022](docs/adr/0022-alerts.md),
  [docs/ALERTS.md](docs/ALERTS.md)), to a chat webhook (Slack, Mattermost, Google Chat), a signed JSON webhook
  (`insight-alert-v1`, HMAC-SHA256) or e-mail. Set up on the **Watch terms** tab, with **Send a test alert** and
  **Recent alerts**; workspace only, never with an API key; audited.
- Each alert fires once per destination: revisions and re-imports add nothing, the first KEV import is not news,
  and the demo is quiet. Sent by the job runner within about 15 seconds; a failure is retried twice.
- **TLP:** each destination has a limit (default AMBER). Above it, and for every TLP:RED report, an alert carries
  only the label, the watch term and a link. Report text and evidence never leave.
- Webhooks must be HTTPS to public addresses (`INSIGHT_ALERT_PRIVATE_TARGETS=on` for your own network; never
  link-local), without redirects. New settings: `INSIGHT_PUBLIC_URL` (links to `/?report=<id>`, which now opens
  that report) and `INSIGHT_SMTP_*`; a wrong value stops start-up.

### Added: threat-research sources, and each publisher's reuse rule
- **Six optional sources** for reporting on attacker groups, campaigns and malware: Cisco Talos, Microsoft Threat
  Intelligence, The DFIR Report, ESET WeLiveSecurity, Kaspersky Securelist, and The Record (security news)
  ([ADR 0021](docs/adr/0021-threat-research-sources.md)). They feed the threat landscape and the inbox like
  any source. Insight keeps each item's title, the publisher's short summary and the link, never the article.
- **Switch any source on or off** in the Sources tab (audited as `source.on` / `source.off`). A source that is
  off is never contacted: *Sync now* refuses it, *Sync all sources* and "schedule every source" skip it, and
  switching it off also turns its schedule off. `insight schedule` follows the same rule.
- **Per-source reuse rules (review J3).** Only CISA's KEV list and CSAF advisories are exported with their text.
  For every other feed, the report export leaves out the text and evidence, and the IOC export's `evidence` is
  `null` for its mentions; titles, links, dates and indicators are still exported.
- `GET /api/sources` gains `category`, `optional`, `reuse` and `in_use`; syncing or scheduling a source that is
  off answers `409`.

### Added: a threat landscape that opens the workspace
- **An executive summary of what is trending and why it matters**, in plain English, for the last 7 or 30 days,
  compared with the 4 weeks or months before ([ADR 0020](docs/adr/0020-threat-landscape.md)). It says how busy
  the period was, which kinds of threat are **rising**, **new** or **quieter**, what attackers are doing by ATT&CK
  tactic ("getting in (Initial Access)"), then the brief's lines: weaknesses CISA says attackers use (now with
  "more than usual"), deadlines, the most severe weakness, your watch terms and a first step.
- **Trending threats**: 13 kinds of threat (ransomware, phishing, data theft and extortion, password and account
  theft, supply-chain attacks, zero-days, state-backed spying, wipers, DDoS, botnets, hacktivism, cryptomining,
  insider threats), each with what it is, why it matters, what to check, its newest reports and **How Insight
  spots this** (the words and ATT&CK techniques it counts).
- A rise must show in the **share** of reports as well as the count, so a new or busy source does not make
  everything look like it is rising. Without earlier reports, the landscape says it cannot show trends yet.
- The landscape carries the **most restrictive TLP** of the reports it counted. **Download as a briefing to
  share** gives the same as Markdown, TLP-marked; downloads are audited (`landscape.briefing`).
- API: `GET /api/landscape` and `GET /api/landscape/briefing` (`days` 1-30), limited to the reports the key may
  see. `GET /api/brief` is unchanged.

### Added: MITRE ATT&CK® techniques on reports

- STIX exports now link each included report to its tagged ATT&CK techniques. Each technique includes a
  MITRE reference and keeps the report's TLP label. Removed tags and tags outside the current catalog are
  omitted.
- **Tags from the report text.** A report is tagged with every Enterprise ATT&CK technique ID written in it
  (`T1059`, `T1059.001`), with the words around it as evidence. Insight never guesses a technique from prose and
  never infers an actor ([ADR 0019](docs/adr/0019-attack-techniques.md)).
- **Analysts decide the rest.** The reader's new **ATT&CK techniques** section adds a technique by ID or name and
  removes a wrong one. A new revision of a synced report keeps those decisions. Audited as `technique.tag` and
  `technique.untag`.
- **The ATT&CK techniques tab** groups the techniques in current reports by tactic, in matrix order, over the last
  7, 30 or 90 days, 12 months or all time, with the number of reports for each; opening a technique lists its
  reports. **Download a layer for ATT&CK Navigator** exports the same view as a Navigator layer (format 4.5),
  scored by report count.
- **API:** `GET /api/attack/techniques`, `/api/attack/summary`, `/api/attack/techniques/{id}/documents`,
  `/api/attack/navigator` and `GET`/`POST`/`DELETE /api/documents/{id}/techniques`. Every read takes the API
  key's TLP limit: a technique written only in an AMBER report does not exist for a GREEN-limited key.
- **The catalog ships with Insight** (Enterprise ATT&CK 20.1, about 700 techniques and sub-techniques, revoked and
  deprecated ones left out), so tagging works offline. `scripts/update_attack.py` regenerates it from MITRE's
  `attack-stix-data`. Reproduced under MITRE's terms of use; see `NOTICE`.
- `insight attack-backfill` / `make attack-backfill` tags reports stored before this release.
- Workspace tabs that do not fit now wrap onto a second line instead of scrolling sideways, which keyboard
  users could not reach.

### Documentation: a roadmap toward a premium TIP; corrected session and schedule notes
- `ROADMAP.md` now plans releases 0.7.0 to 1.0 and later from a detailed gap analysis against premium threat
  intelligence platforms, kept in `docs/ROADMAP-TIP.md`: security fixes first, then complete vulnerability
  intelligence, alerts and more feeds, STIX/ATT&CK/MISP, and analyst-created context.
- The README no longer says sessions are in memory and that a restart signs everyone out (stored sessions survive
  restarts since 0.6.0; use **Sign out everywhere**), nor that there is no scheduling. `docs/ARCHITECTURE.md`
  describes the job runner and opt-in schedules.

## 0.6.0 - 2026-11-20

**Upgrading from 0.5.0:** migrations `0006` (jobs, schedules, remembered feed downloads), `0007` (verdicts) and
`0008` (sessions) run at start-up, or with `make migrate`; nothing to do by hand. Take a backup first, as always.
The upgrade's restart signs you out once; after that, restarts keep you signed in. Schedules start **off**:
nothing syncs by itself until you choose a schedule. Every 0.5.0 API field and the `insight-ioc-v1` export
format are unchanged; new fields are additive.

### Changed: the container image runs Python 3.15
- The Docker image's base moves from `python:3.13-slim` to `python:3.15-slim` (pinned by digest; Dependabot #1).
  The container build, vulnerability scan, read-only smoke test and the release gate's browser and ZAP tests
  run against it. The Python package itself still supports 3.11 and later and is tested on 3.11 to 3.14.

### Changed: a restart no longer signs you out; **Sign out everywhere**
- **Sessions are stored in the database** (migration `0008`, review B4), so restarting or upgrading Insight
  keeps the operator signed in. Only a hash of each session ID is stored, keyed to the password and MFA setting:
  a copy of the database cannot sign anyone in, and **changing the password or turning MFA on or off still
  signs everyone out**, as the restart it needs always did. Sessions still last 8 hours.
- **Sign out everywhere** on the sign-out page ends every session on every browser and device (audited as
  `session.end_all`), for example after using a shared computer.
- Rate limits and the sign-in throttle stay in memory, so still run one worker.

### Added: scheduled syncs (off by default)
- **Sources can sync by themselves**: *Off* (default), *Every hour*, *Every 6 hours* or *Every day*, per source
  or for all sources at once, in the Sources tab, which also shows the next sync. **Start at** picks the time of
  day (UTC) the syncs run from, and every next sync keeps that slot, so a daily sync stays at, say, 00:00 UTC.
  On the host: `insight schedule SOURCE|all --every off|1h|6h|24h [--at HH:MM]` (`insight schedule` lists
  them). Over the API:
  `GET /api/schedules` for anyone signed in; `PUT /api/schedules/{key}` (with an optional `at`) from a browser
  session only, never an API key. Changes are audited (`schedule.update`). [ADR 0018](docs/adr/0018-opt-in-scheduled-syncs.md).
- **A job runner inside `insight serve`** runs them (`INSIGHT_RUN_JOBS`, default `on`; set `off` in every
  process but one if you run several). Jobs are stored (migration `0006`), one at a time per source, and never
  overlap a sync someone started. A failed scheduled sync is tried again after 5, then 10 minutes; every attempt
  appears in *Recent sync activity*, and `GET /api/jobs` lists recent jobs. Jobs a stopped server left running
  run again at the next start; finished jobs are kept 30 days.

### Changed: an unchanged feed is not downloaded again
- Every sync sends the feed's last `ETag` / `Last-Modified` and compares the bytes with last time. An unchanged
  feed records `Unchanged since the last sync.` and nothing else, so KEV's 1.3 MB catalogue is no longer
  re-read and rewritten when nothing changed. After an upgrade, each source is read once in full.

### Added: deleting a report (`insight delete-report`)
- **`make delete-report ID=... REASON='...'`** (or `insight delete-report ID --reason TEXT [--yes]`) deletes one
  report for legal or retention reasons (review finding C4): its observations and notes, and indicators no
  other report mentions, with their verdicts. It shows what will go and asks you to type `delete` first.
- The revision chain is repaired, and a synced item always keeps a current revision. The runbook's manual
  SQL procedure left an item with none when its first revision had been made current again, and it now
  failed on indicators with a verdict. The command replaces it.
- Audited as `document.delete` (actor `cli`) with the reason, content hash and counts, never the title or
  text. CLI only, like API keys and MFA.
### Changed: a lighter pipeline, the same guarantees (review G1, first part)
- Pull requests and pushes test Python 3.11 and 3.14; 3.12 and 3.13 run every night and in the milestone gate,
  which still tests all four.
- Mutation testing and the newest-dependency check run weekly (Sunday); live contracts, deep property tests and
  the image re-scan stay daily. A manual *Nightly* run does everything.
- Dependabot batches action and base-image updates into one pull request each per month.
- The nightly image re-scan and mutation testing, which had failed since 17 November because of the pipeline
  itself (an image tag with a stray `v`, and test settings mutmut lost), run again.
- **One tag per release.** The release workflow now runs the whole milestone gate on the final tag, then waits
  for approval before publishing; a release-candidate tag is no longer required (it remains an optional dry
  run, as does running the gate by hand). See `docs/RELEASING.md`.

### Added: verdicts, warning flags and a blocklist
- **Verdicts.** An analyst can now say what an indicator *means*: `benign`, `suspicious` or `malicious`
  (`POST /api/entities/{id}/assessment`), with a reason, an optional expiry date and the reason's own TLP label
  (default AMBER, since it may quote a restricted report). Review still says only that a value was copied
  correctly. Audited as `entity.assess`. A TLP-limited key sees a verdict only within its limit, and can neither
  set nor replace one above it. Stored in the new `entity_assessments` table (migration 0007).
- **Warning flags**, computed from each value and never stored: `non-routable` (private, loopback, shared,
  multicast or reserved addresses), `documentation` (the RFC 5737, 3849 and 9637 example ranges),
  `reserved-name` (`.local`, `.test`, `example.com` and other special-use names) and `common-benign` (a short
  list of vendor domains that reports cite constantly).
- **`GET /api/iocs/blocklist?kind=ip|domain|url|md5|sha1|sha256|sha512`**: values safe to load into a firewall
  or SIEM, as text or CSV. Only `malicious` verdicts that have not expired (their own date, or 30 days for IP
  addresses and 90 for domains and URLs; hashes do not expire), with an accepted mention and no warning flag,
  within the caller's TLP limit. Audited as `ioc.blocklist`; shares the IOC-export budget.
- **IOC export (`insight-ioc-v1`, additive):** each IOC gains `verdict`, `verdict_valid_until` and `flags`;
  new filters `verdict` and `exclude_flag`. The JSON Schema and the example are updated.
- `GET /api/entities/{id}` gains `flags`, `assessment`, `first_seen_at` and `last_seen_at`. First and last seen
  are computed from the reports the caller can see, so a TLP-limited key learns nothing from restricted ones.
- The SIEM recipe in the API guide now pulls the blocklist instead of the raw export (review finding C1).
- **In the workspace:** each observation in the reader, and each entity in the entity explorer, shows its
  warnings as badges and its verdict, with **Set verdict** / **Change verdict** (a reason, its TLP label and an
  optional end date). The reason's label defaults to AMBER, or to the report's own label when that is stricter.
  The explorer also shows when the value was first and last seen. New glossary entries explain verdicts, each
  warning and the blocklist; the verdict dialog is in the accessibility (axe) walk.

### Changed: the service layer is a package (internal)
- `services.py` (1,300 lines) is now `insight/services/`, one module per domain: `tlp`, `audit`, `common`,
  `documents`, `search`, `entities`, `triage`, `brief`, `exports`, `sources`, `jobs` and `access`. Every public
  name is re-exported, so `services.ingest(...)` and every other call site work unchanged. New architecture
  tests keep the modules small, keep `services.tlp` free of other domains' logic, and fail if a public name is
  not re-exported (review finding B3). No behaviour changes.
- The same for `main.py` (990 lines): the API now lives in `insight/web/`: `app` (the factory), `boundary` (the
  ASGI boundary and security headers), `auth` (callers, sessions, sign-in) and `routes/`, one module per area.
  `main.py` remains as a compatibility module, so `insight.main:create_app` and existing imports keep working.
  The TLP-limit architecture test now checks every route module.

### Changed: CI actions updated
- `actions/checkout` v5 → v7.0.1, `actions/setup-python` v6 → v7.1.0 and the CodeQL Action v3 → v4.39.3, in
  every workflow (from Dependabot's #19). None of the workflows uses `pull_request_target`, `workflow_run` or
  setup-python's removed `pip-install` input, the two breaking changes in these majors.
- The release-only actions, also from #19: `docker/setup-buildx-action` v4.4.1, `docker/login-action` v4.8.0,
  `docker/metadata-action` v6.2.0, `docker/build-push-action` v7.4.0, `sigstore/cosign-installer` v4.1.3 and
  `actions/attest-build-provenance` v4.2.2. Releases are now signed with cosign v3; verify them with cosign v3
  or later.
- **A release rehearsal** (`release-rehearsal.yml`) runs on every pull request that touches `release.yml`, the
  `Dockerfile` or its own files, because CI never runs the release workflow. It builds the image with its SBOM
  and provenance, pushes it to a throwaway local registry, signs and verifies it with cosign, checks that this
  cosign still verifies the last published release, then pulls by digest and smoke-tests the container, all
  with the release's action versions and without publishing anything. `scripts/check_release_actions.py`
  reads each pinned action's `action.yml` and fails if `release.yml` passes an input it no longer accepts.

### Fixed: documentation drift
- The API reference and guide said a refused enrichment request for an unknown CVE starts the 6.5 s window;
  since 0.5.0 it does not. The SIEM recipe implied that *accepted* means *malicious*; it now says accepted
  means copied correctly, and warns against using the export as a blocklist without review. The runbook's
  "Known limitations" heading no longer says 0.2.0.

### Added: Sync all sources and an intel brief on the landing page
- **Sync all sources**, next to *Export IOCs*, syncs every source in turn and shows how far it has got
  (`Syncing 2 of 4: …`). A failing source does not stop the others; the message names it and the *Sources* tab
  shows why. Same as `POST /api/sources/sync-all`. Nothing syncs by itself, as before.
- **Intel brief**, under the counters: what the last 7 days add up to, built from the data rather than written by
  AI, so it never says anything the reports do not.
  - An **executive summary** at the top, in a few plain sentences, most urgent first: what came in; how many
    more weaknesses CISA says attackers are using, in whose products, and the next US federal fix-by date (or
    that it has passed); exploited weaknesses that other sources also report; the most serious new weakness;
    what matches your watch terms (or a nudge to add some); and a first step when something is urgent.
  - Five short sections: *Exploited now*, *Most severe* (CVSS 9 or higher in new CISA advisories), *Your watch
    terms*, *Seen in several sources* and *Most-mentioned vendors*. Each line opens its report, the indicator in
    the entity explorer, or the inbox searching for that vendor or term.
  - "New" means published in the window: KEV entries by the day CISA added them, CISA advisories by their first
    release, other reports by the day Insight received them. A first sync of years of KEV history, or CISA
    updating old advisories, does not flood it. The synthetic demo is left out, and vendor names that differ
    only in capital letters count as one.
  - Also `GET /api/brief?days=7`, which honours the key's TLP limit.

### Changed: CISA advisories now come from CISA's CSAF files
- **CISA Security Advisories** (`cisa-csaf`) replaces **CISA Cybersecurity Advisories** (`cisa-advisories`).
  cisa.gov answers `403 Access Denied` to automated clients for its advisories RSS feed, whatever their request
  headers, so the old source never worked. The new one reads CISA's machine-readable CSAF 2.0 advisories from
  its GitHub repository: per sync, the 25 newest industrial control system and other vulnerability advisories,
  by the publication date in their file names (not by when CISA last re-saved a file, which it sometimes does
  for years-old advisories in bulk).
  Each report keeps the advisory's summary, vendors, sectors and every CVE with its CVSS score, is TLP:CLEAR,
  and links to CISA's web page for the advisory. An updated advisory becomes a revision of its report. CISA does
  not publish threat-actor advisories as CSAF, so they are not included.
- **API:** the source key `cisa-advisories` is gone; use `cisa-csaf`. Reports already imported keep their source.
- **Outbound traffic:** syncing this source contacts `raw.githubusercontent.com`. If you run an egress allow-list,
  add that host.

## 0.5.0 - 2026-11-19

### Fixed before release: CVE enrichment throttle
- **CVE enrichment:** a request for a well-formed CVE that no report mentions is still refused (`422`) but no
  longer starts the 6.5 s enrichment window, so the next valid lookup is not throttled (#8).

### Fixed before release: CI and container image
- **Every GitHub Action is pinned to a commit SHA and the base image to a digest**; zizmor now enforces
  `hash-pin` and the release gate's pin check passes. `aquasecurity/trivy-action` moves from `0.28.0`, a tag that
  no longer exists (removed after the March 2026 trivy-action tag hijack, GHSA-69fq-xp46-6x23), to `v0.36.0`.
  This had broken the container job and the nightly image re-scan.
- **Mutation testing scored 0%:** a repository-hygiene test failed inside mutmut's `mutants/` copy (which git
  ignores), so mutmut aborted before testing any mutant. The test now skips when run from such a copy.
- **The newest-dependencies job failed on NiceGUI 3.19**, whose test simulator routes `ui.navigate.to` through
  `Client.open` and drops `new_tab`. The test helper now records the call on 3.18 and 3.19; the application was
  unaffected.
- **Container image: six HIGH findings from Trivy removed.** The runtime stage now applies pending Debian
  security updates (zlib, CVE-2026-85091) and uninstalls `pip` after installing Insight, which removes the
  `msgpack`, `urllib3` and `setuptools` copies that pip vendors. Nothing in the running container uses pip.
- **Secret scan:** `.gitleaksignore` lists the fake `insk_` key that `tests/unit/test_scripts.py` builds to test
  the forbidden-files check (a false positive in gitleaks' generic rule).
- `docs/examples/insight-iocs-example.json` regenerated for 0.5.0 (generator version).
- **Release fixture:** `tests/fixtures/releases/insight-0.5.0.sqlite3` committed, created by the new manual
  **Release fixture** workflow (`.github/workflows/release-fixture.yml`) for releases prepared without a local
  environment.

### Added: readability for people with reading difficulties (ADR 0017)
An audit against WCAG 2.2, W3C COGA, the British Dyslexia Association style guide, APCA and plain-language
guidance found six WCAG A/AA failures and many readability gaps. The GUI now meets WCAG 2.2 AA plus the AAA
criteria written for reading, and a browser test (axe-core) checks every screen in both themes on desktop and phone.
- **Easier to read:** 16 px minimum text (was down to 10 px; 98% of desktop text was under 16 px), line spacing of at
  least 1.5, lines of about 70 characters (were up to 130), sentence case instead of capitals, left-aligned text, and
  report text in the page instead of a small scrolling box.
- **Stronger contrast:** every text colour at least 7:1 in both themes (WCAG AAA) and APCA Lc 75 or more; dark-mode
  grey text was APCA Lc 51. Light-theme field borders 4.2:1 or more (were 1.78:1).
- **Larger text** button (per device, remembered): a 19 px base with more space between letters, words and lines.
- **What the words mean:** a plain-language glossary of every abbreviation and specialist term (TLP, IOC, CVE,
  KEV...). Interface text rewritten in plainer words: Flesch-Kincaid grade 7.4 → 4.2; no sentence above grade 9.
- **Messages stay until you dismiss them** (they vanished after about 5 seconds, errors included); a new one replaces
  the last. They never cover a dialog or the control you are on.
- **Clear errors:** problems are explained on the field itself, in plain words that name the field as you see it
  (was `title: String should have at least 1 character`), and the cursor goes to the first one. Problems inside an
  open dialog are shown in the dialog.
- **Structure for assistive technology:** page language (`lang="en-US"`), real headings, named dialogs, links that say
  they open a new tab, invalid fields marked `aria-invalid`, a decorative loading bar hidden from screen readers.
- **Keyboard and motion:** a 3 px focus outline on every control (was a faint tint, 1.2–1.9:1); 44 px targets;
  animations off when the device asks for reduced motion.
- **You keep your place:** a page that loses its connection for up to 30 seconds (a phone losing signal or going to
  sleep) carries on where it was. After NiceGUI's default of 3 seconds it reloaded, losing the reading position and
  any unsaved note.

### Fixed: found by the readability audit
- Page language missing on the workspace (WCAG 3.1.1, Level A).
- No headings anywhere in the workspace (WCAG 1.3.1).
- The report text box could not be scrolled with the keyboard (WCAG 2.1.1).
- Light theme: field borders 1.78:1 (WCAG 1.4.11); selected report title 4.0:1 on hover (WCAG 1.4.3).
- Light theme: Quasar's "dark text" colour was remapped to the light panel colour (a defect from the theme work).
- Words were broken mid-word in narrow boxes ("docume-nts", especially with larger text): only hashes and URLs
  may break now, and the counters wrap to fewer columns instead.

### Added: light and dark themes, and a GUI that reads well on phones
- **Theme switch.** **Light / Dark / System** buttons at the top right of the workspace (icons only on a phone)
  switch at once. The browser remembers the choice for a year in the `insight_theme` cookie, per device, and the
  sign-in and sign-out pages use it too. **System is the default:** it follows the device's light/dark setting
  and changes with it. The workspace was dark only before. ADR 0016.
- **`INSIGHT_THEME=system|light|dark`** sets the default for browsers that have not picked a theme.
  `make theme THEME=dark` writes it to `.env` and restarts; `make up THEME=light` does the same while building.
  An invalid value stops start-up.
- **Phone layout:** larger text (16 px report text), 16 px inputs so iOS no longer zooms when a field is focused,
  touch targets of at least 40–44 px, short tab labels (Inbox, Entities, Watch, Sources) that fit without
  scrolling, the three counters in one row, tighter dialogs, and report text that no longer scrolls inside the
  scrolling page. Opening a report on a phone scrolls to it, and **← Back to list** returns to the list with that
  report in view.
- The mobile address bar follows the theme (`theme-color`).

### Fixed: readability defects found while adding the themes
- **Filled buttons were unreadable** (white on mint, 1.6:1) in the dark theme. Labels are now dark on mint
  (9.7:1). Every text colour is tested at WCAG AA (4.5:1) in both themes, from the palette and as rendered in
  Chromium.
- **The sign-in card ran off the right edge of a phone screen.**
- **Responsive labels that never showed:** the header tagline (`hidden sm:block` loses to Quasar's `!important`
  `.hidden`). Now visible on wider screens; an architecture test forbids the pattern.

### Changed: sign-in style sheet
- `static/app.css` now holds only the sign-in and sign-out pages' styles (about 150 unused rules from an earlier
  front end were removed); the sign-out page uses it instead of inline colours.

### Added: HTTP API for scripts and SIEMs
- **API key.** One key at a time, sent as `Authorization: Bearer insk_…` (no sign-in flow, cookie or CSRF token).
  Created, rotated, revoked and inspected only on the host: `make api-key-create|status|rotate|revoke` or
  `insight api-key create|status|rotate|revoke` (`--name`, `--access read|read-write`, `--expires-days`,
  `--max-tlp`). Read-only by default; expiry required (default 90 days, at most 365); shown once, stored as a
  SHA-256 hash only. Rotation and revocation apply on the next request, without a restart. Invalid, revoked
  and expired keys all get the same `401`. Audited as `api_key.create` / `api_key.revoke`; every write made
  with the key is logged with its key ID, never the key. ADR 0012.
- **TLP limit per key** (`--max-tlp GREEN`, `MAX_TLP=GREEN`): reports above it are invisible to the key on every
  route (indistinguishable from missing ones), its IOC exports are capped at the limit, and it cannot store
  reports above it. Limited keys cannot read the audit log or run CVE enrichment. `--max-tlp RED` removes the
  limit. ADR 0014.
- **Rate limits per caller** on every authenticated `/api` request: `read` 300/min, `write` 60/min,
  `ioc-export` 30/hour; the key and the browser session have separate budgets. Invalid keys are limited to 10
  per minute per client address without ever refusing the valid key. Responses carry `RateLimit-Policy` and
  `RateLimit` (IETF draft); `429` adds `Retry-After`.
- **Audit events record who acted**: `operator`, `api-key:<key ID>`, `cli`, `connector:<source>` or `system`
  (`GET /api/audit` returns `actor`).

### Added: publishing an instance
- **Reverse proxy support.** `INSIGHT_TRUSTED_PROXIES` (IPs or CIDR networks) makes Insight honour
  `X-Forwarded-For`/`X-Forwarded-Proto` from the proxy only. Before, sign-in and every other browser write
  behind an HTTPS proxy failed with `403` (Insight saw `http`, the browser's `Origin` said `https`), and every
  client appeared to come from the proxy. `*` and malformed entries stop start-up.
- **TLP:RED is refused by default.** `INSIGHT_MAX_TLP` (default `AMBER+STRICT`) is the most restrictive label
  the instance stores. A report labelled above it, or raised above it by a `TLP:` marking in its text, is
  refused on upload from the workspace and the API (`422`, with the reason) and nothing is stored; the workspace
  offers only permitted labels. Connectors and the demo are exempt. Start-up logs how many stored reports exceed
  the limit. ADR 0013.
- **Optional sign-in MFA, off by default.** `INSIGHT_MFA=on` requires an authenticator-app code (TOTP, RFC
  6238). `make mfa-enable` pairs the app if needed (nothing is saved until a code matches), sets `INSIGHT_MFA=on`
  in `.env` and restarts; `make mfa-disable` turns it off and keeps the pairing; `make mfa-status`,
  `make mfa-reset`; CLI `insight mfa setup|reset|status`. Each code works once; a wrong password never uses up a
  code; either mistake gets the same message. MFA on with no app paired locks sign-in (`503`) instead of
  falling back to the password. ADR 0015.
- `Strict-Transport-Security: max-age=31536000` on every response when `INSIGHT_SECURE_COOKIES=1`.
- `compose.yaml` passes `INSIGHT_ALLOWED_HOSTS`, `INSIGHT_TRUSTED_PROXIES`, `INSIGHT_SECURE_COOKIES`,
  `INSIGHT_MAX_TLP` and `INSIGHT_MFA` through from `.env`, with safe defaults. Invalid values stop start-up.

### Added: Makefile
- `make help` lists 48 targets: first run (`env`: `.env` with generated credentials, never overwritten), running
  (`up`, `stop`, `restart`, `down`, `logs`, `ps`, `health`, `version`), data (`backup`, `restore` with a
  confirmation prompt, `export-iocs`, `migrate`, `db-shell`), the API key, MFA, checks against a running
  instance (`smoke`, `test-e2e`), development (`dev`, `serve`, `test*`, `lint`, `format`, `typecheck`), CI gates
  (`check`, `ci`, `package`, `benchmark`, `drill`) and maintenance (`locks`, `ioc-example`, `update-tlds`,
  `release-fixture`, `release-check`, `clean`). Backups and exports land in owner-only `backups/` and
  `exports/`, which git and Docker ignore; editing `.env` never loosens its permissions.
- `scripts/check_forbidden_files.py` also refuses files under `backups/` and `exports/`, and Insight API keys
  (`insk_…`) in any committed file.

### Licence
- Insight is released under the **MIT License** (`LICENSE`). The wheel and image carry `LICENSE` and `NOTICE`;
  the package metadata declares `License-Expression: MIT`.

### Documentation
- New [docs/API_GUIDE.md](docs/API_GUIDE.md): authentication (key and session), status codes, errors, rate
  limits, TLP and paging, a `curl` command for every route, recipes (SIEM pulls, ingesting files, paging,
  bulk review, back-off on `429`, Python) and troubleshooting. Its commands were executed against a running
  instance, and a test fails if a route has no `curl` example.
- RUNBOOK: reverse proxy setup, MFA, the API key, monitoring signals for the new log lines, Makefile
  equivalents. SECURITY: a checklist for publishing an instance. ARCHITECTURE: the API request pipeline and the
  deferred API work. ADRs 0012-0015. VALIDATION: what the unreleased work was verified against.

### Fixed before release
- Found while building the above, each with a regression test: a full-width or other non-ASCII digit in a
  sign-in code caused a server error; `--max-tlp RED` stored a RED limit instead of lifting it, locking the key
  out of the audit log for good; a clock stepping backwards could drain a rate-limit bucket and lock a caller
  out.

### Added: cross-report IOC export
- **One JSON file with every indicator of compromise across your reports** (`format: insight-ioc-v1`). Each
  indicator appears once, with:
  - every report that mentions it (title, source, URL, TLP, triage status, ingestion time, extractor version,
    number of mentions and the first mention in context);
  - mention counts per review state, CISA KEV context for CVEs, and first/last ingestion times.
- **TLP is never lowered.** Each indicator carries the most restrictive label of its included reports, and the file
  carries the most restrictive label of every report it includes (`AMBER` when empty).
- **Filters:** indicator type, observation review state, highest TLP to include (`max_tlp`), chosen reports
  (`document_id`, `--document`), and the inbox search, status, TLP and superseded-revision filters. By default,
  mentions rejected during review are left out.
- **Sharing controls:**
  - defanging of values, report titles and evidence, including e-mail domains, CIDR ranges, file-like names
    (`update.zip`) and words cut at the edges of an excerpt. Source URLs stay as stored; each defanged value refangs
    to the original;
  - evidence can be left out (`--no-evidence`, `evidence=false`, **Include evidence excerpts**) so excerpts cannot
    carry context an analyst rejected.
- Available in four places:
  - the workspace (**Export IOCs**), with a live count preview that refuses empty or over-limit downloads;
  - the report reader (**Export this report's IOCs ↗**);
  - the API (`GET /api/iocs/export`, see docs/API.md);
  - the CLI: `insight export-iocs FILE`, which never overwrites, writes mode 0600, requires a current schema,
    lists every option's values and examples in `--help`, and reports problems as one-line messages.
- Error messages name the parameter or option as the caller wrote it (`kind 'IP': …`, `--kind 'ipv4': …`).
- Every export is audited as `ioc.export`. The audit event's object ID is the `export_id` inside the file.
- Not STIX. An export is not permission to redistribute.

### Fixed before release: found by exporting the synthetic reports
The two synthetic full-length reports (`tests/corpus/reports/`) were ingested through the API and exported through
the API, CLI and workspace. The exported indicators matched the hand-labelled ground truth exactly (apart from
the extractor's documented even-split hash). These export defects were found and fixed, each with a regression
test (`tests/api/test_ioc_export_reports.py` and `tests/unit/test_ioc_export.py`):
- defanged exports left **e-mail domains** (`billing@invoices.example.net`) and **CIDR ranges**
  (`203.0.113.0/24`, `2001:db8::/32`) live, because the extractor deliberately does not report them as indicators;
- defanged exports left **URLs and names cut at the edge of an excerpt** live (`…ttps://mail-relay.example.org/…`);
- **titles** were never defanged, although they often name indicators;
- a **rejected victim address** (`10.20.30.40`, "victim network") still reached recipients inside the excerpt of
  an accepted neighbour. Evidence can now be left out, and the guide recommends it for sharing;
- the CLI printed a **traceback** for an unwritable or read-only destination, and a raw `[Errno 17]` for an
  existing file;
- the dialog opened a tab with a **JSON error or an empty file** instead of explaining that nothing matched;
- a wrong `--kind` produced a confusing **second error** ("should have at least 1 item"), and messages used
  internal field names (`kinds.0`);
- summaries said "from **1 reports**".

### Documentation
- New guide [docs/IOC_EXPORT.md](docs/IOC_EXPORT.md): quick start (workspace, CLI, Docker, curl, Python), recipes,
  how the filters combine, reading the file, TLP and sharing, defanging, `jq` recipes, STIX mapping notes,
  troubleshooting and format versioning.
- JSON Schema [docs/schemas/insight-ioc-v1.schema.json](docs/schemas/insight-ioc-v1.schema.json) and example file
  [docs/examples/insight-iocs-example.json](docs/examples/insight-iocs-example.json) (synthetic demo data),
  regenerated by `scripts/make_ioc_example.py`; tests keep both in step with the code.
- IOC export coverage in the README, API reference, RUNBOOK, security notes, CONTRIBUTING and test catalogue.

### Changed (internal; no behaviour change)
- `jsonschema` (already installed through `check-jsonschema`) is now a declared development dependency; the tests
  use it to validate exports. Lock file pins and hashes are unchanged.
- `starlette` is now a declared runtime dependency (`>=1.3.1,<2`). `main.py` imports it directly; it was only
  installed because FastAPI and NiceGUI require it. The lock files keep the same versions and hashes.
- `extraction.extract` is split into one pass per indicator family over a small collector (`_Mentions`). Output
  is identical: same mentions, offsets, evidence and limit error, checked against the previous implementation
  on the labelled corpus and 200,000 generated texts. `EXTRACTOR_VERSION` is unchanged.
- `main.create_app` only composes the application; routes are registered by one function per area, and the
  session check, auth dependency, session rotation and IOC query parsing are importable, separately tested
  functions. Routes, middleware order and responses are unchanged.
- Type annotations follow current typeshed (`Generator`/`AsyncGenerator` for context managers); the app's
  shutdown releases database connections even if shutdown fails. Two unused definitions were removed.

### Upgrade notes
- **TLP:RED uploads are refused by default.** To keep storing TLP:RED material deliberately, set
  `INSIGHT_MAX_TLP=RED` in `.env`. Existing RED reports are kept either way; start-up logs how many exceed the
  limit. The browser (e2e) tests need `INSIGHT_MAX_TLP=RED` on the server they run against.
- Schema migrations `0004` (`api_keys`) and `0005` (audit `actor`, the key's `max_tlp`, `operator_mfa`) run
  automatically at start-up; back up first, as always. No existing data changes. Audit events from before
  `0005` have an empty actor.
- MFA stays off unless you turn it on (`make mfa-enable`). The new settings (`INSIGHT_TRUSTED_PROXIES`,
  `INSIGHT_MAX_TLP`, `INSIGHT_MFA`) are validated strictly: a typo stops start-up with a message naming it.
- Browser API clients are rate limited too (far above interactive use). Scripts that scraped the sign-in form
  can switch to the API key (docs/API_GUIDE.md).
- The inbox search now builds its report filters with the same helper as the IOC export; results are
  unchanged.

## 0.2.0 - 2026-11-13

Schema migrations `0002` and `0003` run automatically on start-up. **Back up first** (`insight backup FILE`).
See "Upgrade notes" at the end of this section.

### Fixed: found by running two synthetic intrusion reports through the pipeline
Reports: `tests/corpus/reports/` (GLASS HARBOR and SALT MERIDIAN, with hand-labelled ground truth).
- **Fabricated or truncated indicators** (worse than missed ones) are no longer produced:
  - homoglyph domains (`exаmple-login.com` → `mple-login.com`) and zero-width characters (`exam\u200bple.com` →
    `ple.com`);
  - half-defanged names (`files.example[.]net` → `files.example`);
  - the IPv4-mapped `::ffff:203.0.113.9` truncated into the different address `::ffff:203`;
  - URL path segments (`logon.aspx`, `b.js`) reported as domains.
  The extractor is now `regex-v2` (see docs/EXTRACTION.md).
- **Defanged indicators are refanged** (`hxxp`, `hxxps`, `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[://]`). Offsets
  and evidence still point at the defanged source text.
- **International domains** are extracted as punycode (`xn--…`), including NFD-accented and homoglyph names.
- **Domains must have a real TLD** (bundled ICANN list, plus special-use names such as `.example`, `.onion`,
  `.internal`), so `svchost.exe`, `update.bin` and `Net.WebClient` are no longer domains. Two-label names whose
  TLD is also a common file extension (`update.zip`, `setup.py`, `app.run`) count only as URL hosts.
- **IP addresses:**
  - CIDR ranges (`203.0.113.0/24`, `2001:db8::/32`) and version strings (`firmware 10.2.9.1`) are no longer
    single IPs;
  - IPv4-mapped IPv6 resolves to the IPv4 address;
  - fixed-width zero padding (`192.000.002.033`) is accepted, while ambiguous leading zeros are still rejected.
- **New extraction coverage:**
  - `sha512` kind;
  - hashes wrapped unevenly onto the next line are joined;
  - `_dmarc`-style labels, trailing-dot FQDNs and punycode TLDs are recognised;
  - credentials are stripped from URLs instead of the whole URL (and its domain) being dropped;
  - balanced parentheses are kept in URLs.
- **Search folds case, accents, width and Unicode normal form identically on SQLite and PostgreSQL**. Previously
  `überwachung` and `istanbul` found nothing on SQLite, and an NFC `café` never matched NFD text on either
  database. Watch terms use the same folding.
- **TLP handling:**
  - the API default is now `AMBER` (it was `CLEAR`, less restrictive than the UI);
  - a `TLP:` marking in the title or body raises the label and never lowers it;
  - the event is audited (`document.tlp_raised`), the API returns `tlp_raised_from`, and the UI warns.
- **CRLF and LF copies of a report now de-duplicate** (line endings are normalised at input).
- **Entity explorer:** pivot lists load lazily, 25 at a time. 100 reports sharing 43 indicators went from
  5,196 UI elements, a 1.7 MB page and 3.7 s to 933 elements, 174 KB and 0.56 s. `/api/entities/{id}` is
  paginated (`offset`, `limit`, `document_count`).
- **JavaScript consumers** get `start_offset_utf16`/`end_offset_utf16`. The code-point offsets are off by one
  after astral-plane characters such as emoji.
- **RSS items whose summary was cut** are flagged `truncated`, and the UI says the full report may contain more
  indicators.
- The connector user agent now reports the real version.

### Fixed: found while writing and verifying the runbook
- **Migrations and sign-ins were invisible in the logs.** Uvicorn configures only its own loggers, so
  `insight.*` INFO records were dropped. `serve` and `migrate` now log schema upgrades (`Database schema
  upgraded 0001 -> 0003`) and sign-ins with timestamps.
- **The TLD list would never have been committed.** The `.gitignore` rule `data/` (meant for the runtime data
  directory) also matched `src/insight/data/`. It is now anchored (`/data/`), and a test guarantees that no
  package file is ignored.
- The manual document-deletion procedure (RUNBOOK §9) was tested against a revision chain. The first draft
  violated the one-current-revision index; the published order is verified.
- Test isolation: CLI tests no longer leak logger configuration into later tests (found by mutation testing,
  which runs tests in a different order under pytest 8).

### Documentation
- New: `docs/RUNBOOK.md` (operations), `docs/API.md`, `docs/EXTRACTION.md`, `docs/README.md` (index),
  `docs/adr/` (11 decision records), `CONTRIBUTING.md`, root `SECURITY.md` (vulnerability reporting),
  `NOTICE` (third-party data), pull-request template.
- A documentation gate checks that relative links resolve, every API route is documented, every ADR is indexed,
  and the README states the current version.
- `scripts/update_tlds.py` regenerates the bundled TLD list from the Public Suffix List.

### Extraction quality (benchmark corpus, both reports included)
Overall precision **67.8% → 97.9%**, recall **78.4% → 98.9%**; domain precision **36% → 100%**. The only
remaining miss is a documented limitation: a hash split evenly into two valid lengths (32 + 32) cannot be told
apart from a one-hash-per-line list.

### Fixed: found by the new real-browser gate (all present since 0.1.0)
- **No browser could sign in.** `Referrer-Policy: no-referrer` makes Chromium and Firefox send `Origin: null`
  on same-origin form POSTs, and the Origin check rejected them (HTTP 403). The policy is now `same-origin`;
  the Origin check stays strict and `Origin: null` is still refused.
- `Cache-Control: no-store` was appended to NiceGUI's immutable framework assets, so browsers re-downloaded
  ~1 MB of JavaScript on every page load. Security headers no longer override or duplicate headers the
  application set. Reloads now transfer zero bytes of framework assets and took ~0.4 s in testing
  (previously every load behaved like a cold load: 2-4 s).
- Unsaved note text was discarded whenever the document pane re-rendered (a review click, or a source sync
  finishing in the background). Drafts are now kept per document until saved.

### Decision 1: schema migrations (Alembic)
- Migrations ship inside the package and run at start-up. `insight migrate` runs them explicitly.
- 0.1.0 databases are detected, stamped at the baseline (which reproduces the 0.1.0 schema exactly on SQLite
  and PostgreSQL) and upgraded. Every committed release database is upgraded in CI.
- Datetime-column conversion is deliberately deferred to the PostgreSQL milestone: SQLAlchemy's
  `DateTime(timezone=True)` silently drops UTC offsets on SQLite (verified).

### Decision 2: sign-in throttling
- The hard lockout after 10 failures/minute is replaced by serialised password checks with a 1 s delay per
  failure, a 30/minute backstop, and logging of failures (never the password).

### Decision 3: performance
- Document lists compute entity counts with one grouped query (was one query per row).
- Ingest loads and creates entities in batches (was two round trips per mention). PostgreSQL ingest is 2.4×
  faster, SQLite 1.6×; found by the new performance-budget gate.

### Decisions 4 and 5: UI split and one query layer
- `ui.py` (one ~600-line function) is now the `insight.ui` package, one module per panel, with typed state.
- All SQL lives in `services.py`; the API and UI share it, and an architecture test enforces this.
- Search is the same everywhere: literal, case-insensitive, over title, body **and source name** (the API
  previously ignored source names and was case-sensitive on PostgreSQL).

### Decision 6: revisions instead of duplicates
- Synced items carry `(source_key, external_id)`. A publisher edit creates a new revision that supersedes
  the old one (one current revision per item, enforced by a partial unique index); a revert reactivates the
  earlier revision. Bodies are never edited. Existing duplicates are linked during the migration.
- API: `include_superseded` on `/api/documents`; `is_current` in summaries; `source_key`, `external_id`,
  `supersedes_id`, `revisions` in document details; `observations_unreviewed` in `/api/stats`.
- UI: superseded banner with a link to the current revision, revision history, "Include superseded" switch.

### Decision 7: container and supply chain
- Multi-stage image, hash-pinned build backend, no build isolation, non-root user, read-only root filesystem
  (Compose `read_only: true`), NiceGUI storage on the data volume, resource limits.
- `insight backup FILE`: consistent online SQLite backup with integrity check.

### Upgrade notes
- API clients that relied on the old `tlp` default (`CLEAR`) must now send `tlp` explicitly. Resubmitting such
  a document without `tlp` creates a new AMBER document instead of de-duplicating.
- Documents ingested before 0.2.0 keep their `regex-v1` observations; only new documents use `regex-v2`.
  Re-ingesting changed feed items creates new revisions automatically.
- Migration `0003` folds the text of every stored document once. Allow a few seconds per 10,000 documents.

### Synthetic full-length report (pipeline dry run)
- Added `tests/corpus/reports/notional-intrusion-report.md` with ground truth, plus tests at every layer (unit on
  both databases, API, NiceGUI, real browser) and in the extraction benchmark. Defects it found are tracked as
  strict-xfail tests (see docs/TESTING.md, "known-defects register").
- Pipeline fixes found by the dry run: the extraction gate now fingerprints its corpus and reports "corpus
  changed" instead of false regressions; per-test `max_examples` made the nightly 5,000-example property run
  silently use 300 (removed, with a guard test); `pip-audit` exited 0 with nothing audited and wrote an empty SBOM
  when its service was unreachable (now `--strict`, plus a non-empty-SBOM check).

### CI/CD
- Five tiers (pre-commit, CI, nightly, milestone gate, release). See docs/CI_CD.md.
- New gates: lock/pyproject drift, workflow schema and zizmor, gitleaks, Trivy, licence policy, PostgreSQL
  suite, extraction-quality benchmark, performance budget, backup/restore drill, Playwright, OWASP ZAP,
  mutation testing, live contract tests, cosign signing, SBOM and provenance attestations.
- Mutation testing (86% of 1,305 mutants killed) found and closed seven test gaps.

## 0.1.0 – code-review revision

### Fixed: build and install
- `nicegui>=4.0,<5` could not be satisfied (NiceGUI 4 does not exist), so the package could not be
  installed. It is now `nicegui>=3.18,<4`.
- `requirements.lock` pinned five versions that do not exist on PyPI (`nicegui 4.0.0`,
  `fastapi 0.162.5`, `python-socketio 5.18.1`, `annotated-doc 0.0.6`, `certifi 2026.10.23`). This broke
  the Docker build, CI and the README quick start. The lock files are now generated by `uv pip compile`
  with hashes and split into runtime (`requirements.lock`) and dev (`requirements-dev.lock`).
- `insight serve` ignored `./.env` for non-editable installs: bare `load_dotenv()` searches from the
  module's own directory. It now loads `.env` from the working directory, as documented.

### Fixed: security
- Login/logout CSRF check: the literal token `missing` matched the fallback default when the session had
  no token. That allowed CSRF-less login with the correct password, and a wrong password crashed with
  `KeyError` (HTTP 500). The check now fails closed.
- Any request header containing a non-UTF-8 byte (valid HTTP `obs-text`) caused a 500 on every route.
  Headers are now decoded as latin-1, per ASGI.

### Fixed: correctness
- IPv4 addresses at the end of a sentence (`… 192.0.2.8.`) or with a port (`192.0.2.8:443`) were not
  extracted.
- The local part of e-mail addresses (`first.last@…`) was extracted as a domain.
- Extraction patterns are ASCII-only, so Unicode digits and look-alike letters no longer match.
- The 2,000-mention limit raised at exactly 2,000 (off-by-one relative to its "exceeds" message).
- `import_kev` raised `AttributeError`/`TypeError` instead of `ValueError` for malformed payloads.
- A non-JSON or oversized provider response was reported as HTTP 422 (client error); it is now 502.
- Invalid enrichment requests consumed the 6.5 s throttle window.
- The redirect-refusal message in `download()` was unreachable because `raise_for_status()` ran first.
- UI notes were audited as `note.create` while the API used `note.add`; both now use `note.add`.
- `insight init` crashed with a traceback when `.env` existed; it now prints a message and exits 1.
- `sqlite://` (in-memory) databases were empty in every thread but the first.

### Changed
- Source-sync and enrichment database work runs in a worker thread, so the NiceGUI event loop is not blocked.
- Document detail fetches KEV context with a single join (was one query per observation). Ingest caches
  entity lookups within a document.
- Full type hints (`mypy --strict` clean), expanded ruff ruleset, `ruff format`, single-sourced version,
  `py.typed`, `insight --version`.
- Docker image: Python 3.13, runtime-only dependencies, `--require-hashes`.
- CI: lint/format/type-check/audit job plus a test matrix on Python 3.11–3.14 with a coverage gate.
