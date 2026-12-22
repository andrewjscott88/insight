# Architecture and design decisions

## Local modular monolith

Browser → NiceGUI Python page callbacks / FastAPI API → **services** → SQLAlchemy → SQLite or PostgreSQL.

The `insight.services` package is the only query and command layer. Neither front end (`web/` for the JSON API, `ui/` for the workspace) builds SQL or, in the UI's case, imports ORM classes. `tests/unit/test_architecture.py` enforces this, so search semantics, revision handling and auditing cannot drift apart between the API and the UI again.

Explicit source sync → fixed HTTPS connector → bounded parse → document/entity/observation transaction.

The narrower first release trades the research report's React, RabbitMQ/Celery, PostgreSQL and object-storage
fleet for a directly runnable local container. Python owns both backend and GUI. PostgreSQL and OIDC are
supported, while execution stays in one worker with in-memory rate limits and an in-process job runner.

## Standing constraints and destination integrations

The maintainer's no-model and single-worker decisions of 26 November 2026 were reaffirmed on 8 December
2026. Current roadmap work prioritises one analyst without removing existing OIDC, role, MFA or session
controls. Insight calls, embeds and runs no model; deterministic code and stored evidence produce its
briefs, digests and hunt guides. [The no-model boundary](LLM_EXTENSION.md) records that constraint.

[ADR 0058](adr/0058-integration-posture.md) records the approved direction for future SIEM/EDR destination
integrations. They may deliver labelled, expiring indicators and detection content only after explicit
per-destination enablement, with current permission/TLP checks, publisher limits, controlled egress,
attributed audit, dry runs and revocation. The default destination action is detect or alert. Insight
does not run telemetry searches or detection rules. This ADR implements no connector or new API.

Outside agents read through MCP, which gains no write tools. The separately approved R33/R42 scoped REST
hunt-result path remains future work; it does not grant arbitrary agent edits or model-generated products.
The separate ADR for broader hunt and incident support is still pending. ADR 0036's product boundary
continues to apply.

## Repository

- `config.py`: validated environment configuration.
- `models.py`: relational schema (kept in sync with the migrations by a test).
- `migrations/`: Alembic revisions, shipped inside the package and applied automatically at start-up.
- `schemas.py`: bounded validated inputs.
- `extraction.py`: deterministic mention extraction (`regex-v6`: refanging, TLD validation, context rules). See [EXTRACTION.md](EXTRACTION.md).
- `data/tlds.txt`: bundled ICANN TLD list (from the Public Suffix List; see `NOTICE`).
- `services/`: the only SQL layer, one module per domain. `__init__` re-exports every public name, so callers
  write `services.ingest(...)` without knowing the module. `tlp` (levels and visibility, the security core;
  imports nothing from its siblings), `audit`, `common` (text folding, LIKE patterns, timestamps),
  `documents` (ingest, fingerprints, revisions), `search` (search, summaries, the reader view, stats),
  `entities` (pivots), `triage` (review, notes, watch terms), `brief` (the intel brief's facts), `exports`
  (IOC export queries), `sources` (source runs, enrichment cache, fetch state), `jobs` (queue and schedules),
  `access` (MFA, sessions), `api_keys` (scoped credentials and rotation), `api_key_views` (safe key inventory), `users` (people and their roles), and for threat guides ([ADR 0025](adr/0025-threat-guides.md)) `actors` (actors,
  report links, industry decisions), `threat_profiles` (an industry's top ten), `threat_guides` (a guide's
  facts and the sweep list), `rules` (YARA, Sigma, Suricata and Snort as text) and `hunts` (hunt records).
- `industries.py`: the fixed industry list and the reviewed words that map catalog labels and ATT&CK prose to it.
  `threat_library_build.py` builds the threat-group library from ATT&CK and the MISP galaxy (pure);
  `actor_archetypes.py` validates the analyst-edited `data/actor_archetypes.json` and enriches groups by
  exact ATT&CK ID with source-backed operational tags; unmapped IDs stay empty. Labels do not select
  queries or infer activity from local reports. [Editing and limits](ACTOR_ARCHETYPES.md).
  `threat_library.py` loads the bundled `data/actors.json` or the synced full edition; `threat_library_sync.py`
  fetches the pinned releases (`insight threat-library-sync`). `threat_guide.py` and `threat_guide_markdown.py`
  compose a guide and its exports (JSON, Markdown, Navigator layer, sweep CSV/JSON). Pure functions, no SQL.
- `hunt_guide_changes.py`: strict immutable semantic manifests and deterministic four-category diffs.
  `services/hunt_snapshot_sources.py` records complete bounded authorization contributors;
  `hunt_snapshot_access.py` checks current scalar source/relationship visibility;
  `hunt_snapshot_build.py` uses fresh authoritative guide builds and complete typed hunt members,
  including query-free plans. Alias-review contributors remain current-access dependencies even after
  revocation; old v1 manifests are read without rewriting their original facts. `services/hunt_guide_changes.py`
  owns package locks, expected snapshot/hash checks, append-only writes and no-write comparison reads.
  `HuntGuideSnapshot` (`hunt_guide_snapshots`, migration 0038) stores at most 32 captures per package with
  canonical payload integrity and immutable provenance. History labels join package lowering floors.
  `ui/hunt_guide_changes.py` reauthorizes historical operands before each preview/review callback.
  [ADR 0080](adr/0080-saved-guide-comparisons.md) explains retained eligibility versus current access,
  legacy packages and the independent R16 migration-number collision.
- `ioc_export.py`: the cross-report IOC export format (`insight-ioc-v1`): grouping, TLP labelling and defanging. Pure functions, no SQL.
- `connectors.py`: curated feed/KEV/CSAF/NVD/EPSS integration, one source at a time or all in turn (`sync_all`).
  Conditional fetching (`ETag` / `Last-Modified`, then a payload hash) skips unchanged feeds.
- `jobs.py`: the in-process job runner for opt-in scheduled syncs ([ADR 0018](adr/0018-opt-in-scheduled-syncs.md)),
  alert delivery and digest publication. Digests reuse its general-purpose lane; no separate scheduler.
- `alerts.py`: what an alert says under each TLP label, signed webhooks and e-mail ([ADR 0022](adr/0022-alerts.md)); `services/alerts.py` decides when alerts fire and queues them.
  No SQL: the queue, schedules and fetch state are service functions.
- `brief.py`: the intel brief's wording (headline and sections) from facts that `services.brief_data` gathers.
  Pure functions, no SQL, no AI.
- `digest.py`, `digest_editorial.py`, `digest_facts.py`, `digest_types.py`: deterministic daily and weekly stories, dated vulnerability
  context and validated snapshots ([ADR 0047](adr/0047-published-digests.md)). `services/digests.py` reads bounded
  evidence; `services/digest_editions.py` publishes immutable CLEAR snapshots and rechecks source visibility
  on every archive read. `digest_calendar.py` supplies calendar slots, defaulting to midnight UTC, or
  explicit two-hour slots anchored at 00:00 UTC (`refresh_minutes=120`);
  `services/digest_schedules.py` coordinates an enabled calendar with its aligned, already-enabled source
  schedules. Durable collection batches link exact source jobs and enabled EPSS work before publication.
  Daily and weekly editions at the same slot share a collection, freeze its actual completion cutoff and retain a
  separate logical slot for idempotency. Daily and weekly spans stay at 24 hours and seven days, with a
  separate since-last collection count and dated continuing watch. Failed prerequisites keep the previous edition. Publication,
  withdrawal and calendar changes are audited; previews and archive reads never write. Both calendars start
  off. Migration `0034` adds edition, calendar, collection and run tables plus source-job slot identity.
  Migration `0035` adds the refresh interval, defaulting to legacy calendar mode (`0`). Refresh cadence is
  separate from the reporting span: a two-hour refresh still composes a full 24-hour or seven-day window.
  `digest_provenance.py` classifies source roles and groups shared origins without asserting independence.
  `digest_eligibility.py` selects concrete technical articles from bounded stored feed summaries and known
  feed/host pairs. Journalism, commentary and ambiguous items do not drive priorities, themes or optional
  stories. `digest_reporting.py` maps affirmative saved-summary clauses to reviewed behavior labels,
  general implications and local checks. New snapshots use up to five distinct full story cards under
  `technical-stories-v1` ([ADR 0051](adr/0051-technical-digest-stories.md)).
  `digest_weekly.py` separately synthesizes the full eligible weekly set into up to three topics under
  `weekly-synthesis-v1`, with deduplicated evidence, origin breadth and guarded comparisons
  ([ADR 0052](adr/0052-weekly-landscape-synthesis.md)). Its optional typed snapshot field defaults to absent
  for old editions. `ui/digest_weekly.py` presents that synthesis above expandable detail stories.
  Source mix still counts all current reports with TLP contributor checks; older news-context
  snapshots remain immutable. `ui/digest_sources.py` renders that source evidence.
- `apikeys.py`: API key format, generation and hashing (pure functions). `totp.py`: RFC 6238 codes for the sign-in second factor (pure, standard library only). `ratelimit.py`: in-process per-caller token buckets and the API's policies ([ADR 0012](adr/0012-single-api-key-and-rate-limits.md)).
- `web/`: the JSON API and the security boundary. `app.py` holds `create_app`, which only composes: state, middleware, then one `_register_*` function per route group. `boundary.py` is the ASGI boundary (body-size limit, authentication gate, CSRF, rate-limit policies, security headers); `auth.py` holds callers, sessions, API-key checks, the auth dependency and sign-in, and `route_permissions.py` each route's permission; `routes/` has one module per area (`pages`, `documents`, `triage`, `exports`, `entities`, `sources`, `workspace`, `threats`, `hunting`, and others). Shared pieces (`session_checker`, `auth_dependency`, `start_session`, `get_document_or_404`, `ioc_export_query`) are module-level so they can be tested alone (`tests/api/test_app_factory.py`). `main.py` remains as a compatibility module: `insight.main:create_app` still works.
- `ui/`: NiceGUI workspace, one module per panel (`inbox`, `entities`, `watch_terms`, `sources`, `enrichment`, `ingest`, `ioc_export`, `stats`, `brief`, `schedules`; for threat guides `threats`, `threat_guide`, `hunts`, `rules`, `actors`), plus `workspace.py` (typed per-tab state and cross-panel hooks), `page.py` (layout), `reader.py` (the report reader), `theme.py` (light and dark colour tokens), `styles.py` (the style sheet: type scale, reading width, focus outline, phone rules), `typography.py` (real headings, new-tab links), `messages.py` (messages that stay until dismissed), `glossary.py` ("What the words mean"), `appearance.py` (the Light/Dark/System and "Larger text" buttons) and `mobile.py` (phone inbox navigation). Readability rules: [ADR 0017](adr/0017-readability-standard.md).
- `appearance.py`: the theme vocabulary shared by the configuration, the sign-in pages and the workspace (`INSIGHT_THEME`, the per-device `insight_theme` cookie). See [ADR 0016](adr/0016-colour-themes-and-per-device-choice.md).
- `templates/`, `static/app.css`: the sign-in and sign-out pages, in the same themes.
- `demo.py`: synthetic reserved-namespace examples.
- `cli.py`: `init`, `serve`, `migrate`, `backup`, `export-iocs`, `api-key`, `mfa`, and more; `cli_threats.py` holds `threat-library-sync`, `industries`, `threat-profile`, `threat-guide` and `rule-add`.
- `Makefile` (repository): shortcuts for Docker operations, keys, MFA, tests and CI gates (`make help`).
- `scripts/` (repository only): CI/CD gates, benchmarks and release tooling. See `docs/CI_CD.md`.
  `ci_test_batches.py` runs complete backend-specific selections in sequential whole-file processes;
  the recorder and evidence helpers reconcile collection, phases and JUnit against the actual source.
  `ci_test_coverage.py` validates and combines fresh SQLite branch data before the 90% gate
  ([ADR 0074](adr/0074-complete-sqlite-test-batches.md)). These helpers change no application runtime path.
  `measure_hunt_guides.py` runs the offline R01 census; `guide_quality.py` scores documented slots in
  bounded guide JSON under the partial R02 policy ([ADR 0059](adr/0059-partial-guide-quality-score.md)).
  Missing query relevance, verification and freshness earn zero with reasons. This measurement code adds
  no runtime adapter, query execution or quality gate. R17's typed evidence links do not change that
  scoring policy. R21 gates which templates print. R02 still gives no credit for template tiers.
  R04's test-only golden projection records selected query bundles and separately sourced family gaps
  for 13 named cases ([ADR 0061](adr/0061-golden-archetype-baselines.md)). It changes no runtime selection.
  `guide_archetypes.py` groups R01 actor/item coverage counts and R02 macro-means by explicit, overlapping
  static tags, with separate datasets and an unmapped bucket ([ADR 0060](adr/0060-sourced-actor-archetypes.md)).

## Actor name review

`actor_alias_candidates.py` derives a small, reviewed candidate set from exact catalog clauses and references.
`services/actor_aliases.py` owns labelled, audited approval/rejection rows and revision-checked writes;
`services/actors.py` resolves only current, visible approvals into matching names. A candidate's source hash
is its review identity, so a changed source cannot inherit approval. Same-cluster names and partial-overlap
relations remain distinct, and no identities or report links merge. Migration `0037` stores review decisions;
[ADR 0076](adr/0076-reviewed-actor-aliases.md) records the boundary.

## Evidence and deduplication

Bodies remain exact text. Observations keep start/end character offsets and evidence excerpts. Canonical entities allow cross-document lookup; accepting an observation is not a maliciousness verdict. SHA-256 is a content integrity reference, not a signature.

Exact reimports with identical title, body, source, URL and TLP return the existing document. Different sources or handling labels remain separate documents even when their content hashes match. This preserves source histories rather than merging them. Repeated mentions within a document remain distinct evidence spans.

### Source items and revisions

Documents synced from a curated source carry a stable identity, `(source_key, external_id)`: the CVE for KEV, and the link (or `<guid>`/Atom `<id>`) for RSS/Atom. When a publisher changes an item, Insight creates a **new revision**. `supersedes_id` points at the previous one, and a partial unique index allows exactly one `is_current` revision per item. Stored bodies are never edited, because observations store exact character offsets into them. The inbox, search and stats show current revisions by default (`include_superseded=true` shows all). Entity pivots show every revision, marked. If a publisher reverts to an earlier text, that exact revision becomes current again. Manual submissions have no source identity and keep the original exact-duplicate semantics.

NVD/EPSS enrichments are separate provider-labeled JSON payloads with fetch timestamps. KEV context is stored separately from extraction. Analyst notes never overwrite source text.

### Search, TLP policy and large pivots

- **Search** matches a folded copy of each document (`documents.search_text`: NFKD, strip marks and zero-width
  characters, casefold, NFC). Queries are folded the same way, so results are identical on SQLite and
  PostgreSQL and independent of case, accents, width and Unicode normal form
  ([ADR 0008](adr/0008-folded-search-text.md)).
- **TLP**: default AMBER. `services.apply_tlp_policy` raises the label to the most restrictive `TLP:` marking
  in the text and never lowers it. It runs inside `ingest`, so UI, API and connectors behave the same
  ([ADR 0009](adr/0009-tlp-policy.md)).
  `INSIGHT_MAX_TLP` (default `AMBER+STRICT`) then refuses manual submissions whose label is above the limit
  ([ADR 0013](adr/0013-instance-tlp-limit.md)).
- **IOC export** (`services.export_iocs` → `ioc_export.build_export`): one entry per canonical entity with its
  source reports. Reports are selected with the same conditions as the inbox search (`_document_conditions`).
  The file and every IOC carry the most restrictive TLP of their reports, so the export never appears less
  restricted than its sources; unknown labels count as more restrictive than RED. Rejected mentions are left out
  by default. `document_ids` limits an export to chosen reports (included even if superseded). The workspace
  previews counts with `services.ioc_export_counts` (one aggregate query, not audited) and refuses empty or
  over-limit downloads. Only the needed columns are queried (never report bodies), and an export is capped at 100,000
  mentions. The API, the workspace (which downloads through the API) and `insight export-iocs` share this code
  and the `ioc.export` audit event, whose object ID is the `export_id` written into the file. User guide:
  [IOC_EXPORT.md](IOC_EXPORT.md); format: [schemas/insight-ioc-v1.schema.json](schemas/insight-ioc-v1.schema.json).
- **Entity pivots** are paginated in the service layer and loaded lazily in the UI. Page size no longer grows
  with how often indicators recur.
- **Offsets** are code points; the API adds UTF-16 offsets for JavaScript
  ([ADR 0011](adr/0011-offsets-code-points-and-utf16.md)).
- **Logging**: `insight serve` configures the `insight.*` loggers (`insight.auth`, `insight.migrations`) on
  stderr.

## Schema migrations

Alembic owns the schema (revisions: `0001` baseline = 0.1.0, `0002` document revisions, `0003` folded search text and truncation flag, `0004` API keys, `0005` audit actor, per-key TLP limit and MFA). `database()` runs `insight.migrations.upgrade()` on every start. A 0.1.0 database (tables created by `create_all`, no `alembic_version`) is first stamped at the baseline revision `0001`, which reproduces the 0.1.0 schema exactly, then upgraded. `insight migrate` does the same explicitly. SQLite migrations run in batch mode with foreign keys temporarily disabled and a `foreign_key_check` before commit, which is SQLite's documented procedure.

To add a migration: change `models.py`, then run
`INSIGHT_DATABASE_URL=sqlite:///data/dev.db alembic revision --autogenerate --rev-id 0004 -m "..."` (using the repository's `alembic.ini`), review the file, and run the tests. `test_models_match_migrations` fails if the models and migrations disagree; `test_every_revision_is_reversible` checks `downgrade()`.

**Timestamps are ISO-8601 UTC strings in Python, and `timestamptz` on PostgreSQL** ([ADR 0030](adr/0030-postgres-timestamps-and-feed-cursors.md)). Timestamp columns use `models.UtcTimestamp`: on PostgreSQL the database stores, compares and indexes real moments; on SQLite the column stays text, because SQLAlchemy's `DateTime(timezone=True)` **silently drops the UTC offset** there (we verified that `12:00+05:00` is read back as a naive `12:00`). Code writes `models.now()` or `services.stamp(...)` and compares with such strings either way. A new timestamp column should use `UtcTimestamp()`, never `String(40)`.

## API

Read-only agent access lives at `POST /mcp` ([ADR 0039](adr/0039-read-only-mcp.md), [MCP.md](MCP.md)).
`web/routes/mcp.py` handles stateless JSON-RPC, `mcp_transport.py` checks current request metadata/headers,
`mcp.py` owns the fixed catalog and result bounds, and
`services/mcp.py` projects the existing TLP-aware domain reads. The only permission exception is read-key
access to this exact read-only transport POST; scoped credentials also require `mcp` (ADR 0053).
It uses the existing key verifier and audit actor, a separate
rate policy, and no browser-session fallback, SDK, schema migration or external calls.

JSON routes live under `/api`. Each is reachable with the browser session (cookie plus `X-CSRF-Token` on writes;
`/api/session` hands out the token) or a scoped API key (`Authorization: Bearer`, no CSRF). Contracts are not
versioned yet; breaking changes are listed in the CHANGELOG. Usage: [API_GUIDE](API_GUIDE.md); fields:
[API](API.md).

### Request pipeline

Browser policy headers have an outer response wrapper immediately after trusted proxy handling and before
host/session/boundary checks, so early refusals carry the policy too. `csp.py` owns the policy vocabulary;
`csp_nicegui.py` applies nonces to reviewed template source and checks the framework manifest. Static assets
built by `scripts/build_csp_assets.py` supply finite component render functions, browser commands and utility
styles without runtime string compilation. See [ADR 0054](adr/0054-content-security-policy.md).

The exact public diagnostic `POST /csp-report` is a separate bounded write to the existing audit table through
`services/browser_reports.py`. It has no intelligence read, session creation or permission-granting effect.
Every report is marked unverified, sensitive report fields are discarded, and independent per-address/global
budgets limit audit writes. Other routes keep the existing permission matrix and protected-route sweeps.

```
TLS reverse proxy (optional; the container listens on loopback)
 → ProxyHeaders       only from INSIGHT_TRUSTED_PROXIES: real client address and scheme (uvicorn's middleware)
 → BrowserHeaders     fresh CSP nonce, report/enforce policy and browser headers on HTTP responses
 → TrustedHost        Host must be in INSIGHT_ALLOWED_HOSTS
 → Session            signed cookie; the session ID must be stored and unexpired (operator_sessions), and
                      name the operator or a person with a role who is not disabled (users)
 → Boundary           Origin check, 2 MB body limit, security headers (+ HSTS, RateLimit headers)
 → require_auth       one FastAPI dependency on every /api route, in this order:
      1. credential   Bearer key (hash lookup; uniform 401; invalid keys throttled per address)
                      or session (401) + CSRF on writes (403)
      2. authorise    read-only key: GET only; browser-only routes; TLP-limited key: no audit, no enrichment
      3. permission   the scoped key grant (ADR 0053), then the route's permission (method + path template, web/route_permissions.py) against
                      the caller's role; no entry or a lower role → 403 (ADR 0046)
      4. rate limit   token bucket per caller and policy (read / write / ioc-export) → 429 + Retry-After
 → route              opens the transaction with the caller as audit actor and passes its TLP limit
 → services           the only SQL layer; TLP limits become one condition on Document.tlp
```

- **API keys** (`apikeys.py`, `key_scopes.py`, ADR 0053): `insk_<key id>_<secret>`; SHA-256 stored. Many
  independently named, owned and scoped keys can be active. Only the host CLI manages them; Settings has
  an admin-only paged inventory and safe activity view. Source-IP checks use the trusted request peer.
  CLI create/rotate require a new `--token-file`: `credential_output.py` creates an exclusive mode-0600
  file without following symlinks and persists it before the key transaction commits. Command output
  contains only metadata. Incomplete delivery clears its descriptor without unlinking a mutable path;
  a durable token stays available after commit errors, which can mean a lost acknowledgement.
  Rotation overlap defaults to zero and is capped at 24 hours; family revocation ends every overlap token.
  Migration 0036 preserves original legacy access until expiry/revocation/explicitly scoped rotation.
  `mcp` cannot coexist with write scopes on a new or rotated key. Existing browser-only controls remain.
- **Rate limiting** (`ratelimit.py`): in-process token buckets behind one method (`RateLimiter.hit`), with an
  injectable clock; authenticated callers and per-address invalid-key counting use separate limiters so one
  cannot evict the other. Moving to several workers means a shared store (e.g. Redis) behind the same method.
- **TLP enforcement**: the instance limit (`INSIGHT_MAX_TLP`, ADR 0013) is applied in `services.ingest` after
  marking-based raising; a key's limit (ADR 0014) is a `max_tlp` argument on every report query, guarded by an
  architecture test and a leak-sweep test.
- **Audit actor**: `services.set_actor(db, ...)` names the caller on the database session; `services.audit`
  records it on every event, so service signatures did not change.
- **Roles** (`permissions.py`, [ADR 0046](adr/0046-sso-sign-in-and-roles.md)): `viewer`, `analyst` and `admin`,
  and one table of the lowest role each `Permission` needs. The operator is an admin; a key acts as a viewer
  (`read`, `read-feedback`) or an analyst (`read-write`); people get their role in `users`. The API checks each
  route's permission in `require_auth` and refuses routes missing from `web/route_permissions.py`. The
  workspace checks the role in `Workspace.write(permission)` on every callback (`allowed` only spares the
  person an error, `actor` covers lookups and syncs outside a transaction). Architecture tests fail when a
  route has no `require_auth` or no permission, or a workspace action names none. Audit events name a person
  `user:<id>`.
- **Sign-in MFA** defaults on for the built-in password. The host CLI pairs the authenticator before sign-in.
  The database stores an AES-256-GCM ciphertext under a key derived from `INSIGHT_SESSION_SECRET`.
  [ADR 0015](adr/0015-totp-second-factor.md); [secure defaults](adr/0055-secure-defaults.md).

No live connection happens at startup. Sources sync when the operator asks (**Sync now**, **Sync all sources**)
or on opt-in schedules, off by default ([ADR 0018](adr/0018-opt-in-scheduled-syncs.md)): both go through the
`jobs` table, and one in-process runner (`INSIGHT_RUN_JOBS`) works through it, one sync at a time under the same
lock as **Sync now**. A failed scheduled sync is tried again after 5, then 10 minutes, then recorded as failed;
every attempt appears in *Recent sync activity*. Provider lookups (NVD, EPSS) are explicitly requested and
globally throttled for the whole instance.

## Next milestones

1. Validate pilot workflow and extraction quality with real permitted reports.
2. Add migration/versioning, search pagination and robust per-source incremental cursors.
3. Identity-provider accounts and roles are done (1.1.0, ADR 0046); recipient/group handling of TLP is not.
   API work designed but deferred so far: a versioned
   `/api/v1` with deprecation headers, a published OpenAPI contract with response models, RFC 9457 problem
   details, cursor pagination, `202 Accepted` jobs for syncs and large exports, and `Idempotency-Key`.
   Named scoped keys are implemented in ADR 0053. Insight runs as one worker: shared rate limits for
   several workers are not planned.
4. Add asset inventory relevance, investigations and watchlist notifications.
5. Add structured import/export and source-specific licensing/retention controls.
6. Model features remain off the roadmap: Insight calls, embeds and runs no model and writes nothing with
   one ([LLM_EXTENSION.md](LLM_EXTENSION.md), [ADR 0058](adr/0058-integration-posture.md)).

Actor activity is read through `services/actor_timeline.py`, with shared bounded report references in
`actor_reports.py` and explicit, audited campaign associations in `actor_campaigns.py`. The guide, JSON API,
Markdown export and narrow-screen UI share event DTOs. `software_navigator.py` is a pure projection and does
not change direct group techniques or hunt hypotheses. Campaign label raises advance `updated_at` for TAXII.

## Unified Investigate workspace

`ui/investigate.py` composes one Reports reader beside the existing Threat groups, Vulnerabilities,
Indicators and Techniques views ([ADR 0050](adr/0050-unified-investigate-workspace.md)). `ui/inbox.py`
keeps review and evidence actions; its Needs review filter selects only current `new` reports and labels
the bounded number shown. Observation review remains a separate decision. Public visitors and viewers
do not receive the queue control or write actions.

`WorkspaceState` retains the report filters, selected report, per-document note drafts and each explorer's
own state. Navigation records the view that opened Reports, restores it through Back to results, and
retains both `show_inbox()` and the legacy `triage` alias. Existing `/?report=<id>` links open the single
reader directly. The merger adds no route or schema and preserves service-layer TLP filtering, lazy
evidence loading and the separate Start a hunt handoff.

## Guided threat hunt workspace

`hunt_guide_ranking.py` orders exact IDs for all nine kinds by visible report evidence, starter
availability, inverse group frequency and tactic spread. Industry guides use their complete eligible
sector population after visible report tags, with larger exact-method counts first. Its service helper
rechecks the selected
reports' currentness and TLP. The additive `HuntGuide.techniques` projection retains every known
candidate and its inputs. Detailed renders group the top twelve by tactic; a compact report-tag appendix
and reserved text budget preserve overflow evidence. See [ADR 0063](adr/0063-evidence-first-guide-ranking.md).

Pure `hunt_guide_coverage.py` measures the bounded guide separately from its export contract. It reuses
the component-qualified actor selector and credits a method only when its selected query bundle is
present unchanged.
Reference, family and playbook caps have distinct reasons; unavailable provenance and local readiness
stay explicit. The service rebuilds under current TLP limits for each paginated API read. The workspace
rechecks current access, hash and preview age before each list page, clearing old rows on a changed
scope or revision. [ADR 0079](adr/0079-guide-coverage-projection.md). No coverage state is stored.

The opening **Intel Brief** and **Threat Hunt** navigation are a workflow enhancement
([ADR 0041](adr/0041-guided-threat-hunt-workspace.md)), not a new intelligence engine. Requirements remain
in advanced Settings; existing case/product views and hunt packages are composed under Threat Hunt.

`services/hunt_guides.py` and `services/hunt_guide_subjects.py` gather bounded, TLP-filtered subject/evidence
metadata for nine starting kinds. `hunt_guide_industries.py` shares the sector candidate/report selection
with focused briefs and preserves source claims and match reasons. `hunt_guide_plan.py` supplies fixed
planning steps and pinned ATT&CK references; `hunt_guide.py` bounds the service DTO and delegates its
validated projection to pure Markdown/PDF renderers using the existing writer.
Industry guide group order uses source category, newest visible explicit report link, catalog update
and stable ID. The shared bounded scan supplies recency without an extra query. Technique counts include
all eligible sector groups and deduplicate analyst records referring to one catalog ID; other kinds
retain their existing ranking. [ADR 0075](adr/0075-sector-evidence-and-method-prevalence.md).
`hunt_guide_limits.py` supplies one four-line evidence-limits block for all nine kinds and conditional
query setup notes ([ADR 0062](adr/0062-conditional-guide-overview-and-evidence-limits.md)). Shared limits
appear before long evidence lists; distinct selection metadata and query-specific technical limits
remain visible. Supported query blocks, not a template match alone, enable platform advice.
Pure `hunt_guide_context.py` projects already loaded actor/software catalog fields into source-tagged
context with explicit bounds. Actor campaign dates stay with their campaigns; a catalog record update
is never an activity date. Software never inherits related actors' sectors or activity. Services pass
only currently visible sector-decision metadata and include its effective TLP even for exclusions or
rows omitted by the context cap. Private reasons and report bodies never enter that projection
([ADR 0064](adr/0064-sourced-hunt-guide-context.md)).
For actors, pure `hunt_playbooks.py` uses `hunt_template_matching.py` before the 12-technique reference cap.
Exact and immediate parent/sub-technique matches need component/platform witnesses from the bundled
ATT&CK snapshot. Current linked-report matches precede catalog-only matches, then exact matches precede
inference. At most six distinct telemetry families are selected. Typed `TemplateMatch` records retain
actual subject IDs separately from template IDs, with detection IDs, components and source identity.
`hunt_guide_coverage.py` uses the same candidates and selection, counts exact and inferred examples
separately, and still excludes software-only methods. See
[ADR 0082](adr/0082-component-and-telemetry-selection.md). `hunt_template_catalog.py` validates packaged
JSON-subset YAML records, pinned ATT&CK component/platform links, authored Sigma drafts and unevaluated synthetic fixtures.
Closed schemas, bounded reads and exact source hashes fail explicitly before exposing the catalog.
The `hunt_queries.py`, `hunt_query_text.py` and `hunt_query_elastic.py` compatibility projections preserve
all legacy template text and the `GuideQuery` contract; `HuntTemplate` adds component, platform and
telemetry metadata with defaults for older callers. Four platform overrides per
playbook remain literal data; no Sigma conversion, rule evaluation or evidence interpolation occurs.
R19 uses telemetry-family metadata for selection while behavior-family metadata remains descriptive. See the
[authoring contract](HUNT_TEMPLATES.md) and [ADR 0078](adr/0078-data-driven-hunt-templates.md).
Structured `GuideQuery` blocks keep
code separate from escaped/defanged prose. Whole-query bounds, raw Markdown fences and preformatted
Courier PDF blocks preserve syntax; the shared writer's ordinary paragraph behavior stays in place.
Pure `hunt_guide_prose.py` preserves only exact reference URLs and schema identifiers explicitly marked
by fixed guide builders. References also require an exact approved HTTPS host. Additive section metadata
is bounded with its source text; ordinary evidence continues through the unchanged IOC defanger.
Markdown links and code spans and PDF text retain these literal values ([ADR 0072](adr/0072-copyable-guide-references.md)).
The UI shows collapsed platform examples and rechecks current scope and exact query membership on copy.
Saved packages retain typed guide items in their first immutable capture. The package view authorizes
the original dependencies and the comparison view authorizes both operands. Only the editable hypothesis
travels as the STIX description. [ADR 0088](adr/0088-structured-guide-packages.md) describes storage and
compatibility. [ADR 0049](adr/0049-actionable-actor-hunts.md) describes query selection and coverage.
`web/routes/hunt_guides.py` and `ui/threat_hunt.py` share those services. Reads use the stricter instance and
caller ceiling. Hidden and absent subjects look the same; the aggregate label covers contributing evidence
and cap metadata. Explicit links stay distinct from theme matches and never imply attribution.

R22 shares precision and age selection through `services/threat_guides.py`. Current visible document
metadata and at most 200 bodies are read once per sweep, separately from accepted observation offsets.
Pure `guide_indicator_exclusions.py` derives report-local canonical identities and exclusion spans;
explicit negative/reference context cannot affect another report or a lower-TLP reader. A final scalar
metadata check refuses changed sources before guide projection, including exclusion-only sources;
visible excluded verdicts still contribute their labels. Pure `guide_indicator_age.py` exposes ADR 0033's
age factor at UTC-day granularity from report-added dates and source overrides. Activity dates remain
unknown. The selected report, weight and half-life accompany stale retro-hunt-only guidance, without
changing verdict expiry, full confidence scoring or blocklist policy. Guide hashes and new saved
indicator-member digests include these facts. Oversize values point to source reports, and narrative
bounds retain or omit each complete indicator line without altering whole query blocks. Sweep JSON/CSV
adds metadata while preserving existing fields and CSV order; hunt-guide v1 shapes and v2 schema fields
stay unchanged. [ADR 0084](adr/0084-precision-first-guide-indicators.md).

R17's immutable records in `hunt_guide_hunts.py` model hypotheses, requirements, fixed examples, criteria,
pivots, guardrails and six evidence kinds. `hunt_guide_structured.py` projects already selected templates
and visible evidence into these records; it never parses rendered prose to recover facts.
`hunt_guide_schema.py` validates the closed `HuntGuideV2` contract and generates the published JSON Schema.
Cross-field checks enforce local references, selected techniques, unique IDs, label consistency and
shared bounds. Readiness remains `unverified_planning`; examples remain `unverified` and log availability
`not_assessed`.

`hunt_guide_payload.py` defines the two explicit representations. Default version 2 contains typed hunts
and omits their duplicate legacy prose. `hunt_guide_display.py` derives display sections from supplied
typed facts, and `hunt_guide_render.py` renders them without service reads, catalog lookups or side effects.
The authenticated READ schema route returns the contract without an audit write. Version 1 remains
JSON-only for one transition release with its previous nested shapes and its own canonical hash.
`expected_hash` checks the requested representation. Every typed-only change affects version 2 identity
and reviewed-preview checks. The schema artifact, compatibility boundary and semantic validation are
documented in [HUNT_GUIDE_SCHEMA](HUNT_GUIDE_SCHEMA.md) and
[ADR 0077](adr/0077-typed-hunt-guide-contract.md). No migration or dependency is added.

`hunt_guide_sources.py` projects bounded public catalog source metadata; its service sibling computes
current, visible link state and includes contributing report/link labels even beyond the guide's report
cap. `ui/hunt_guide_sources.py` offers an explicit HUNTING action for existing exact-URL imported reports.
It rechecks current permission, catalog identity, report revision and TLP, preserves notes and uses the
existing audited association services. [ADR 0065](adr/0065-catalog-sources-and-explicit-links.md).

Signed-in previews and downloads audit `hunt.guide` with the actor but save no guide, package or finding.
Pure `hunt_guide_identity.py` gives both public guide services a stable subject ID and canonical content
digest after bounding. Edition/build metadata participates in the hash; generation/deadline timestamps
do not. UI downloads rebuild at the current clock, compare the reviewed content, and recheck evidence
after rendering plus current browser scope before delivery. Changed or expired previews send no file and
refresh for review; matching fresh DTOs retain only the preview's creation/deadline metadata. No stored
snapshot can bypass current access. The API offers an `expected_hash` precondition and `no-store` for
every format. [ADR 0073](adr/0073-guide-identity-and-checked-downloads.md) records the change to ADR 0048.
The public workspace can preview and download TLP:CLEAR hunt guides without writes or audit events
([ADR 0048](adr/0048-public-hunt-guide-downloads.md)). Download callbacks rebuild with current access and
the stricter caller/instance limit, then send bounded bytes to that browser. They expose no new route,
server file or cached preview. Signed-in callbacks retain the attributed audit event; the authenticated
API and package permissions are unchanged.
No publisher bodies, summaries or analyst notes are included, and no external request, model call,
telemetry query or rule execution occurs. There is no new dependency or migration. See
[THREAT_HUNT](THREAT_HUNT.md) for bounds, attribution rules and the difference from saved products/packages.

For an actor catalog with no direct technique mappings, pure `hunt_guide_software.py` projects exact
known methods from its direct, loaded software links into separately labelled planning candidates.
The guide starts with the empty-catalog state. Additive `GuideTechnique.software_ids` and source lines
preserve that basis without overwriting report evidence or changing catalog group mappings.
`hunt_playbooks.py` keeps those methods outside query selection; only direct group methods and visible
explicit report tags select existing actor examples. [ADR 0071](adr/0071-software-derived-actor-planning.md).

## Secure startup defaults

`insight serve` passes its actual bind to the factory. A non-loopback or unknown bind requires the existing
hardening checks unless explicitly disabled; that override is logged on every start and shown in Settings.
The CLI converts its `localhost` alias to `127.0.0.1` before the listener and checks receive it; other names
fail closed without name resolution. Only literal loopback addresses qualify for open development access.
The password sign-in defaults to MFA; an SSO-only provider keeps its own second factor. Open development
access requires loopback and is compiled out of the default Docker wheel through `INSIGHT_RELEASE_IMAGE`.
The session-only admin page `/settings/self-check` projects every settings gap with a fixed help link.
It reads no intelligence and writes nothing. [ADR 0055](adr/0055-secure-defaults.md).

`hunt_effort.py` defines bounded immutable author estimates and pure level/time selection. Packaged
templates require difficulty, minute bounds, skills and roles; typed guides keep them in `PlannedHunt`
and include them in canonical identity and saved-hunt semantic members. Generic outlines and earlier
documents remain unrated. The workspace reauthorizes and checks preview identity before filtering
only displayed hunt cards. Shared rendered bounds, complete exports and current-source controls remain
in force. [ADR 0083](adr/0083-authored-hunt-effort.md).
