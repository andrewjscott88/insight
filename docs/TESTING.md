# Test suite design

Offline tests cover Python 3.11–3.15, SQLite and PostgreSQL 16. CI requires at least 90% branch coverage.
Test counts and run times depend on parameters, platforms and dependency versions; use the current CI
results rather than an estimated duration. Separate suites cover real browsers (`tests/e2e`) and real
publishers (`tests/live`). The pipeline's own scripts are tested too.

The PostgreSQL job repeats the concurrent same-slot publication regression 20 times before its normal
suite. Each pass uses fresh test databases. Every concurrent pair must share one snapshot and one
publication audit, whether its actual capture windows match or differ.
The 60-minute job budget includes this stress check and the full existing non-slow suite. The latter
runs in fresh, sequential whole-file processes through `scripts.ci_test_batches`; an exact collection
inventory and phase/JUnit reconciliation require every selected test once, including skipped outcomes.
Collection skips and deselections are recorded separately. An interrupted or incomplete batch cannot
produce an accepted final result. Historical migration fixtures seed the schema under test, rather
than using current ORM columns that did not exist in that revision.

SQLite uses the same whole-file execution mechanism with the complete suite, including slow tests,
inside its 75-minute job budget. Every runtime batch records branch coverage under the
existing configuration. After all identities and phases reconcile, the runner combines only those
fresh coverage files and requires the complete report to reach 90%. Raw batch data and aggregate
reports remain in the artifact; missing or invalid coverage cannot count as a successful run.

To reproduce the PostgreSQL batch runner, use a clean, committed checkout and a new output directory
outside it. The usual `pytest` and `make test-postgres` commands remain available for development:

```sh
INSIGHT_TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost/postgres \
  python -m scripts.ci_test_batches --output /tmp/insight-postgres-batches
```

The runner requires a PostgreSQL test URL, preserves pytest's defaults and uses `not slow`. Its
`--plan-only` option checks collection and planning without executing tests; that result has status
`planned` and provides no acceptance receipt. Existing evidence directories are refused. CI uploads
the complete fresh evidence directory and the separate concurrency-run XML files, even on failure.
The standalone runner does not replace the workflow's 20 concurrency invocations or other required
checks. See [the execution contract](adr/0070-complete-postgres-test-batches.md).

For the complete SQLite gate, leave `INSIGHT_TEST_DATABASE_URL` unset or empty, and use another new
directory outside the clean, committed checkout:

```sh
INSIGHT_TEST_DATABASE_URL= \
  python -m scripts.ci_test_batches --backend sqlite --output /tmp/insight-sqlite-batches
```

SQLite has no marker or keyword filter. The same Python interpreter executes every batch and the final
coverage gate. Partial batches defer their coverage threshold to the final combined report; they cannot
produce accepted results on their own. Session fixtures reset between whole-file groups, while module
and per-test lifecycle checks remain intact. Pytest's cache stays enabled in a separate temporary
directory for each census/runtime process, so generated cache files do not change the checkout's
documentation inventory. Plain `pytest` still supports a single-process development
run. See [ADR 0074](adr/0074-complete-sqlite-test-batches.md) for coverage and artifact requirements.

The weekly newest-allowed-dependencies job has a 75-minute budget for the complete SQLite inventory,
including resolution and installation from `pyproject.toml` with `uv pip compile --extra dev --upgrade`.
It does not reinstall the committed dependency lock. Its `--fresh-dependencies` profile retains the
previous job's `-x` fail-fast option and disables the `randomly` plugin in both collection and runtime
processes; it accepts SQLite only and adds no marker or keyword filter. All slow tests remain selected.
The job now also requires the ordinary SQLite gate's combined 90% branch coverage. A failed or
interrupted batch cannot produce a passing final result, including when `-x` stops within a batch.
The always-uploaded artifact contains the resolved requirements, dependency drift, installed versions
and the complete batch evidence directory. The ordinary SQLite and PostgreSQL invocation policies are
unchanged. This replaces the cancelled monolithic run with bounded process lifetimes and useful
failure evidence; it does not establish a cause for that historical cancellation or a passing future run.

### SQLite publication lock diagnostics

[Issue #196](https://github.com/andrewjscott88/insight/issues/196) records one failed paired digest
publication on Python 3.15.2; a successful retry did not establish its cause. The existing paired race
now retains at most 256 diagnostic events and metadata for eight connections, emitted only if the test
fails. The original failure remains a failure. The test still runs four paired publications per case,
with its existing 10-second barrier, 15-second result deadlines, transaction boundaries and assertions.

The failure section records Python/SQLite/SQLAlchemy versions, Python build/GIL flags, journal mode,
the observed busy timeout and transaction mode, and monotonic per-worker stages around composition,
the barrier, the upsert, and commit/rollback. SQLite failures include their numeric and symbolic codes.
Connection settings are read once per observed connection; the observer never changes them. SQL text,
SQL parameters, exception messages, actor values, database paths and report contents are excluded.
Ordinary observer errors cannot change the publication result; at most 16 fixed phase labels record
these errors without their exception type, message or data. Cancellation exceptions still propagate.
The helper's own privacy, bounded-buffer and exception-preservation tests run on the normal test path.

If this failure recurs, retain the original job/JUnit/batch log and this diagnostic section. Stop repeated
retries. A focused reproduction must use the failing Python build, SQLite library, dependency lock and
coverage configuration, with a fixed attempt limit agreed before starting. Compare worker stages and
transaction state before attributing the lock to a slow writer, cursor/transaction lifecycle or runtime
contention. Do not raise the busy timeout, serialize the writers, or weaken atomicity assertions without
evidence identifying the mechanism. Historical issue #196 remains unresolved by diagnostics alone.

## Principles

R18's [template contract](HUNT_TEMPLATES.md) has separate metadata, Sigma-draft and fixture-declaration
schemas. `tests/unit/test_hunt_template_catalog.py` and `test_hunt_template_sources.py` cover invalid
fields/types/claims, source hashes, pinned ATT&CK relationships, bounded reads, deterministic identities
and preservation of all eight legacy records and 32 query texts. These checks never evaluate Sigma
conditions or synthetic expectations. The clean-wheel CI job also runs
`python scripts/check_hunt_templates.py` from outside the checkout with the installed interpreter,
so missing package resources or stale schemas fail the build. This check reports the eight drafts and
27 unevaluated expectations separately from backend examples; it provides no verification-tier credit.

Actor-playbook checks cover exact evidence selection, four-platform code bounds and preservation, hidden
evidence, current-access copy/download behavior and the public read-only path. Literal query fixtures check
escaping and match boundaries offline; they do not claim a tenant search has run. Inspect exported PDFs
after renderer changes, including every code block, alongside the existing product PDF regressions.

1. **Offline by construction.** An autouse fixture (`_no_network`) makes DNS and outbound TCP fail (loopback is
   allowed for local databases and servers). Only `live` and `e2e` tests are exempt, and they only run when
   explicitly enabled.
2. **Isolated state.** Every test gets a fresh, migrated database, cloned from a per-session template on SQLite
   (file copy for apps, read-only backup into a fresh in-memory engine for services) and on PostgreSQL
   (`CREATE DATABASE … TEMPLATE`). Service clones retain production connection settings and share no state.
   Migration tests still upgrade empty and historical databases directly, including fresh in-memory SQLite.
3. **Both databases.** `INSIGHT_TEST_DATABASE_URL=postgresql+psycopg://…/postgres` runs every database-backed
   test against its own throwaway PostgreSQL database.
4. **Test the real stack.** API tests use the full middleware chain and the real sign-in form. UI tests drive
   the real authenticated app. Browser tests drive the real container.
5. **Fakes at the boundary only.** Only the network (`connectors.download`, or `httpx.MockTransport` plus a fake
   resolver) and occasionally the clock are replaced.
6. **Warnings are errors.** This has caught a SQLAlchemy 2.1 deprecation and leaked SQLite connections on
   Python 3.13+.
7. **Every fixed bug has a named `Regression:` test.** Each was checked by re-introducing the bug and confirming
   that the test fails. Mutation testing (nightly) checks this systematically.

## Layout

| Path | What it protects |
| --- | --- |
| `unit/test_extraction.py` | Per-kind detection, canonicalisation, refanging, context rules (fragments, TLDs, URL paths, CIDR, versions), offsets, limits; Hypothesis invariants for any input |
| `unit/test_extraction_passes.py` | Each extraction pass and predicate in isolation (URL, domain, IP, hash and CVE passes; fragments, file-like names, span containment; the mention limit) |
| `unit/test_extraction_hash_boundaries.py`, `test_extraction_corpus.py`, `test_extraction_intervals.py` | Hash-fragment and labelled-table regressions; exact labels and provenance for all 279 entries; original-39 protection; per-kind 95% Wilson intervals without weakening the gate |
| `unit/test_notional_report.py`, `api/test_notional_report.py` | Both synthetic reports against ground truth, on both databases and over HTTP |
| `unit/test_schemas.py`, `test_config.py` | Validation boundaries; fail-closed configuration (including `INSIGHT_TRUSTED_PROXIES`, `INSIGHT_MAX_TLP`, `INSIGHT_MFA`: typos stop start-up) |
| `unit/test_models.py` | Foreign keys, unique and partial-unique (one current revision) constraints, in-memory DB across threads |
| `unit/test_migrations.py` | Fresh install, models = migrations (`alembic check`), every revision reversible, **every committed release database upgrades** with data preserved and fingerprints still de-duplicating, 0.1.0 duplicates become revisions, PostgreSQL legacy backfill |
| `unit/test_jobs.py` | Scheduled syncs: schedules (off by default, audited, no catch-up burst), one active job per source (also enforced by the database), claiming, retries with back-off, crash recovery, pruning, and the runner driven by a fake clock (waits for a manual sync, survives unknown job kinds) |
| `unit/test_conditional_fetch.py` | Fetching less: `If-None-Match` / `If-Modified-Since`, `304`, unusable validators, unchanged payloads, re-reading after an upgrade, failures never remembered, and both CISA CSAF indexes |
| `unit/test_brief.py`, `unit/test_brief_highlights.py` | Intel brief: findings with conditional next steps and their evidence (known exploitation separate from severity, stated weaknesses only, negations kept, watch matches as possible relevance), the 24-hour receipt count, coverage notes (empty, stale, failed and capped data; only sources in use), and facts gathered (window, TLP visibility, KEV, mentions, watch terms), what counts as new (publication dates, demo left out), the executive summary (order, federal deadlines, plain-language grade of every sentence), sections, vendor spellings, and the contract with the CSAF connector's lines |
| `unit/test_landscape.py`, `unit/test_landscape_data.py` | Threat landscape: rising / new / steady / quieter against the 4 periods before, the share test that stops a busy source from making everything rise, no and partial history, tactics in plain words, demo left out, the most restrictive TLP, KEV growth, a cut-off read; themes (folded words, valid techniques, no match on common advisory wording, plain explanations); the TLP limit on every row read; the Markdown briefing (TLP lines, escaping); plain-language grade of every sentence |
| `unit/test_threat_sources.py`, `api/test_threat_sources_api.py`, `ui/test_sources_switches.py` | Threat-research sources: every source HTTPS on an allowed host, optional sources off and metadata-only, a research feed keeps the excerpt and never `content:encoded`; switches (audited, switching off turns the schedule off), a switched-off source is never contacted or recorded, *Sync all* covers the sources in use, `409` for sync and schedule; reuse rules (report export without text and evidence, IOC export `evidence: null`), the Sources tab |
| `unit/test_alerts.py`, `ui/test_alerts.py` | Alerts: bad destinations refused (http, credentials, several or header-injected e-mail addresses, RED limit), audit without addresses; firing once per target (re-submission, revisions, a new term in a revision), title and text only, quiet demo, KEV only after the first import and batched above 10; titles withheld above each TLP limit and for RED, never report text; signed JSON (HMAC checked), chat escaping, private/link-local addresses, no redirects, retries then failed, e-mail over STARTTLS with the label and no header injection, e-mail not set up; the job runner sends due alerts; settings refuse mistakes; compose and `.env.example` name every setting; the workspace (add, one-time secret, test, remove) |
| `unit/test_lookups.py`, `unit/test_cve_scores.py`, `api/test_connectors_api.py`, `ui/test_sources_switches.py` | CVE lookups ([ADR 0023](adr/0023-automatic-cve-lookups.md)): one throttle per provider on a fake clock (a refused request takes no window, waiting callers queue), the NVD key header and the error that names the setting but never the key; which CVEs are due (CLEAR/GREEN only, rejected mentions and AMBER/RED reports left out, newest first, EPSS stale after 1 day, NVD after 30 and VulnCheck after 7; exact refresh boundaries and daily scored/unscored EPSS jobs); switches off by default and audited; jobs only when switched on, reused while queued, paused an hour after a failure; EPSS batches that cache CVEs without a score; NVD answers kept up to a failure; the job runner running a lookup; cached scores following the TLP limit (a GREEN key cannot learn about an AMBER-only CVE, and still cannot start a lookup); score parsing that never raises on odd answers (Hypothesis), the newest CVSS version and NVD's own score first, rejected and unscored CVEs, EPSS ranks never reading 0% or 100%; the Sources switches and NVD's notice, and the score line in the reader |
| `unit/test_cve_priority.py`, `unit/test_brief_priorities.py`, `api/test_connectors_api.py`, `ui/test_cves_tab.py` | TIP 1.3: each ranking rule and the order within a group, plain reasons and facts per row; what the database gives (reports, sources, newest report, CISA advisory scores, KEV with ransomware use, cached scores), the reader's TLP limit, rejected mentions and the demo left out, the mention limit; the brief's ransomware line present or absent, NVD beating or joining a CSAF score, rejected and missing scores ignored without crashing, the EPSS finding and its caveat, every new sentence plain; `GET /api/cves` and its TLP limit; the tab's order and its link to the report. KEV fields (`unit/test_kev.py`): name, ransomware use, notes and CWEs kept, odd values refused or ignored |
| `unit/test_services.py` | Ingest, revisions (supersede / no-op / revert / rollback safety / source scoping), unified search semantics, **query-count regressions** (list and ingest), stats, entities, analyst actions, golden fingerprint |
| `unit/test_feeds.py`, `test_kev.py`, `test_csaf.py`, `test_download.py`, `test_sync_and_enrichment.py` | Connectors: parsing, identity, validation, SSRF controls, redirects, size limits, error mapping. `test_csaf.py` uses two real CISA advisories from `tests/fixtures/csaf/` |
| `api/test_dev_access.py`, `e2e/test_narrow_content.py`, `e2e/test_executive_brief.py` | Password-free access: off by default, typo-safe, refused with MFA, sessions separate from password sessions and ended when it is turned off, CSRF and API-key rules unchanged, the workspace notice; long feed text on a 320 px phone with larger text; brief evidence opening its report on phone and desktop |
| `unit/test_cli.py` | `init`, `serve` (.env from CWD), `migrate`, `backup`, `api-key` (lifecycle, one active key, TLP limit, usage errors), `mfa` (pairing only after a matching code, idempotent setup, status for every switch/pairing combination, reset, cancel) |
| `unit/test_apikeys.py`, `test_api_key_service.py` | Key format and parsing, hash-only storage, one active key, rotation, revocation, expiry, throttled `last_used_at`, audit events without the secret |
| `unit/test_ratelimit.py` | Token buckets on a fake clock: bursts, continuous refill, separate callers and policies, `RateLimit`/`Retry-After` headers, bounded memory without forgetting partly used buckets, a clock stepping backwards, thread safety |
| `unit/test_totp.py` | RFC 6238 reference vectors, drift window, replay refusal, malformed and non-ASCII codes, provisioning URI |
| `unit/test_tlp_limit.py` | `INSIGHT_MAX_TLP` in `services.ingest`: refusal before anything is stored, markings cannot slip past, content never logged |
| `unit/test_makefile.py` | Every target documented and listed; Docker targets against a recording stand-in for `docker compose`; Python targets against a stand-in virtualenv; `.env` stays `0600`; restore asks first; failed MFA pairing never switches MFA on; `make check` matches CI |
| `unit/test_ioc_export.py` | IOC export: grouping, TLP labelling (never lowered, unknown labels fail safe), defanging (values, titles, evidence, e-mail domains, CIDR ranges, file-like names, words cut at excerpt edges) and its round trip (Hypothesis over IP addresses), filters (including chosen reports and superseded revisions), evidence on/off, preview counts equal to the export, KEV context, auditing, size cap, JSON Schema conformance (closed schema: no undocumented fields), error messages named as the caller typed them, and `insight export-iocs` (no overwrite, `0600`, schema check, unwritable directory and write failures without tracebacks, help text) |
| `unit/test_architecture.py` | Layering: front ends never build SQL; the UI never touches ORM classes; UI modules stay small; **every API call to a report query passes the caller's TLP limit**; panels use theme colours only (no hex values or fixed Tailwind shades); no `hidden sm:block` (Quasar's `!important` `.hidden` hides it at every width) |
| `unit/test_theme.py` | Colour themes and text size: `INSIGHT_THEME` and cookie parsing (Hypothesis: any cookie yields a known theme and text size), cookie attributes, both palettes complete, **WCAG AAA (7:1) and APCA contrast** (formula checked against the reference implementation) of every text colour on every background in both themes, messages, TLP badges and button labels, 3:1 field borders and focus outline, `app.css` identical to the workspace palettes, the type scale (16 px minimum, 1.5 line height, ~70-character lines, no capitals, `rem`), the focus outline, reduced motion, "Larger text", the sign-in card fitting a phone |
| `unit/test_plain_language.py` | Every interface string, collected from the code and templates: **Flesch-Kincaid grade 9 or below** per sentence and about age 12 overall, no all-caps labels, **every abbreviation explained in the glossary**, plain validation messages for every ingest field, messages that stay until dismissed and replace each other |
| `unit/test_docs.py` | Links resolve; required documents exist; every route appears in `API.md` **and has a `curl` command in `API_GUIDE.md`**; every `make` target the docs mention exists |
| `unit/test_scripts.py` | The CI/CD gates themselves (release metadata, pins, licences, forbidden files including backups, exports and API keys, locks, benchmarks, smoke test, backup drill, release fixtures, the committed IOC export example). This includes the **extraction-quality gate**, so it runs on every push. |
| `api/*` | Auth/CSRF/sessions/throttling, middleware (headers, Origin, body limits, caching), documents, entities, sources, schedules and jobs (read by anyone signed in, changed by a browser session only), the job runner starting and stopping with the app, enrichment, IOC export over HTTP (`test_ioc_export.py`: filters, TLP, defanging, evidence, audit, 422s), the IOC export end to end on both synthetic reports (`test_ioc_export_reports.py`: ground truth, TLP policy, nothing live when defanged, rejected victim data kept out when sharing, CLI = API), and the app factory's building blocks in isolation (`test_app_factory.py`: session check, auth dependency, session rotation, one route group on a bare app). API platform: `test_api_keys.py` (every route with read and read-write keys, uniform 401s, CSRF split, rate limits and headers, invalid-key flood without locking out the real key, keys never logged), `test_key_tlp_limit.py` (**a marker planted in an AMBER report must not appear in any API response to a GREEN key**), `test_tlp_limit.py` (TLP:RED refused over HTTP), `test_proxy.py` (sign-in through an HTTPS proxy, forged headers ignored, per-client limits), `test_mfa_login.py` (off by default, codes once only, locked when on without pairing), `test_audit_actor.py` |
| `ui/test_appearance.py` | Light/Dark/System buttons: default System, each switches at once and writes the cookie (with `Secure` behind HTTPS), the cookie and `INSIGHT_THEME` are honoured on the next visit, screen-reader labels and `aria-pressed`, a revoked session cannot change it; on phones, opening a report scrolls the reader into view and **Back to list** returns without losing an unsaved note |
| `ui/test_readability.py` | One `h1` and real section headings, the report reader's `h2`/`h3` structure, named dialogs with headings, the glossary, "Larger text" (default off, switches at once, remembered and applied before the page renders), note errors on the field, new-tab links that say so |
| `ui/test_workspace.py` | NiceGUI simulation of analyst workflows, including revisions, unsaved-note preservation and the **Export IOCs** dialog (count preview, empty downloads refused, download URL and new tab recorded), plus the reader's per-report IOC link, the intel brief (empty state, demo left out, executive summary, links to reports, indicators and searches) and **Sync all sources** (progress, partial failure, busy lock) |
| `ui/test_render_smoke.py` | Fresh-process boot of the whole app |
| `e2e/test_browser.py` | Real Chromium: sign-in, headers and cookie flags, demo, ingest → review → note, search, sign-out revokes other tabs |
| `e2e/test_readability.py` | Real Chromium with **axe-core** (`axe-playwright-python`): **no violations of WCAG 2.0-2.2 A, AA and AAA rules or axe best practices** on every screen (sign-in, inbox, report, every dialog, every tab, sign-out), both themes, desktop and iPhone; painted-colour contrast inside dialogs; rendered typography (16 px minimum, line height 1.5, 80 characters per line at most, no capitals or centred paragraphs); a 3 px focus outline on every control; messages that stay until dismissed; dialog problems explained in the dialog and never covered; "Larger text"; reduced motion; the page language |
| `e2e/test_theme_and_mobile.py` | Real Chromium: System follows the device's light/dark setting; a choice applies at once, survives a reload, reaches the sign-out page and stays on that device; **contrast as rendered** in both themes; desktop tab labels visible; on an iPhone 13, a Pixel 7 and a 320 px screen: nothing wider than the screen (sign-in, every tab, dialogs), 16 px inputs, 40 px+ buttons, reader scrolled into view and **Back to list** |
| `live/test_sources_live.py` | Real publishers' contracts (nightly) |

## Full-length synthetic reports and the known-defects register

`tests/corpus/reports/` holds two realistic synthetic intrusion reports with hand-labelled ground truth. They
run through extraction, the service layer on both databases, the API, the NiceGUI dialog, the real browser
against the container, the extraction benchmark and the performance probes.

| Report | Edge cases |
| --- | --- |
| `notional-intrusion-report.md` (GLASS HARBOR) | Defanged indicators, IPv6, ports, CIDR, upper-case hashes, Cyrillic homoglyph domain, e-mail addresses, PowerShell, file names, versions, German text, astral emoji, embedded HTML, TLP:AMBER |
| `notional-salt-meridian.md` (SALT MERIDIAN) | IPv6 zone IDs and IPv4-mapped/bracketed forms, IPv6 CIDR, zero-padded octets, wrapped hash, SHA-512, zero-width space and NFD accent in domains, `_dmarc`, trailing-dot FQDN, punycode, credential URL, Turkish and Japanese text, TLP:RED |

**Known-defects register.** Defects that are found but not yet fixed are written as `xfail(strict=True)`
tests ([ADR 0010](adr/0010-known-defect-register.md)). Fixing a defect turns its test red until the marker
is removed, so the register cannot drift.

In 0.2.0 the register is **empty**. All eight defects the reports exposed (fabricated or truncated
indicators, defanged and international names, CIDR and version IPs, file-name domains, non-ASCII search on
SQLite, the permissive TLP default, unbounded entity pivots) are fixed and are now ordinary regression tests.
Deliberate limitations are tested as such (for example, an even 32 + 32 hex split stays two hashes).

## What the real-browser gate found

These defects were invisible to every in-process test, and all but the last were already present in 0.1.0:

- **No browser could sign in.** `Referrer-Policy: no-referrer` makes browsers send `Origin: null` on form POSTs,
  which the Origin check rejected.
- **About 1 MB of JavaScript was re-downloaded on every page load**, because `no-store` was appended to immutable
  framework assets.
- **Unsaved note text was lost** whenever the pane re-rendered (a review click, or a sync finishing).
- A test-isolation flaw in my own first E2E draft: it relied on shared demo state.

## Running

Make equivalents: `make test`, `make test-fast`, `make test-cov`, `make test-postgres`, `make test-live`,
`make test-e2e` (against `make up`, started with `INSIGHT_MAX_TLP=RED`).

```sh
pytest                                   # everything offline
pytest tests/unit -q                     # fast inner loop (~15 s)
pytest -m "not ui and not slow"
INSIGHT_TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost/postgres pytest -m "not slow"
HYPOTHESIS_PROFILE=nightly pytest tests/unit/test_extraction.py
INSIGHT_LIVE_TESTS=1 pytest tests/live -m live
INSIGHT_E2E_URL=http://127.0.0.1:8080 INSIGHT_E2E_PASSWORD=… pytest tests/e2e -m e2e
# an installed Chromium/Chrome instead of `playwright install chromium`:
INSIGHT_E2E_CHROMIUM=/usr/bin/chromium INSIGHT_E2E_URL=… INSIGHT_E2E_PASSWORD=… pytest tests/e2e -m e2e
```

## Hunt-guide census (R01)

Run from a development checkout with its dependencies installed:

```sh
python scripts/measure_hunt_guides.py --output guide-census.json
pytest tests/quality -q
```

The command creates two fully migrated SQLite databases in memory: one empty, one seeded by
`tests/quality/fixture_db.py`. It never opens the configured database, uses no synced library and refuses
socket connections and DNS. The seeded fixture has one synthetic report linked explicitly to every bundled
group and software item, reviewed synthetic mentions, technique tags and a synthetic campaign. These links
exercise the saved-evidence paths; they are not real attribution or evidence of activity.

The script enumerates the full bundled catalogs instead of the workspace picker's first 50 choices. The
current ATT&CK 20.1 bundle has 178 actors and 842 software items; the application defines 13 themes and
15 industries. Five samples cover document, CVE, exploit, indicator and campaign guides. That is 2,106
attempts across both databases: 2,101 built guides and five `subject_missing` results for saved subjects
that cannot exist in the empty database. An unexpected missing catalog subject, any missing seeded subject
or another build error fails the command. Catalog counts are discovered, and the JSON reports deltas from
the earlier 178/13/15/842 baseline rather than silently skipping new entries.

JSON format `insight-guide-census-5` contains one row for each database, kind and stable subject ID.
Its default time is fixed at `2026-12-22T12:00:00+00:00`, after the R21 events of 21 December (format 4
used `2026-12-04T12:00:00+00:00`; every other measurement is identical at both times); `--now` accepts another explicit offset and
normalizes it to UTC. Fixture IDs and source dates are stable. Identical source, bundled catalog and time
produce identical JSON across processes. The catalog SHA-256, archetype mapping version/digest and
fixture version identify the inputs.
Timing is printed only on standard error, so it cannot change the JSON. The complete census must finish
within 120 seconds; exceeding that budget fails instead of emitting a partial success.

| Field | Meaning and limits |
| --- | --- |
| `playbooks`, `query_examples` | Sections with printed query blocks, and the count of those blocks. Examples are also counted per language. No query is executed. |
| `techniques` | Available, printed reference and playbook-covered technique IDs. R19 uses the coverage projection for typed guides, including labelled parent planning matches without adding template child IDs to the subject. Available includes the full relevant bundled catalog plus the selected fixture report tags, before display caps; industry denominators include every cited group, not just the five shown. |
| `log_sources` | Unique mapped data components and named log sources available from those techniques, and the exact values printed in **Logs and data to gather**. The guide's explicit parent-technique fallback is included; no environment coverage is inferred. |
| `references` | Available catalog, technique, detection and selected-report URLs, and how many actually appear. Other printed documentation URLs are counted separately as `additional_shown`, so they cannot inflate catalog-reference coverage. |
| `description` | Length of the normalized source description and whether the complete text is printed. A missing source description is `null`, not a successful coverage result. Publisher bodies are not treated as required descriptions. |
| `runnable_hunts_by_tier` | Printed hunts by their current R21 effective tier (`r21_effective_tier`): `printed_hunts` splits into `template_hunts` and `planning_only_hunts` (no template, no query, no tier). Template hunts and their query examples are counted as `silver` or `gold`, with sorted template IDs. `unrated_examples` counts printed examples outside a tiered hunt and must be zero. The census fails if a printed hunt's template has no current silver or gold tier. A tier is not a query run on real data (`queries_executed=false`). |
| `tiers` | Catalog-wide R21 state at census time: each template's metadata, recorded, effective and eligible tier, evidence SHA-256, whether the guide projection prints it, and `hidden_reason` (`bronze`, `stale_evidence`, `evidence_no_longer_supports_tier` or `metadata_not_printable`). Also the event count and effective totals. |
| `tier_summary` | Tier totals per dataset for all built guides and for each of the nine kinds: guides, guides with tiered hunts, printed, template and planning-only hunts, silver and gold hunts and examples. Missing subjects are excluded. |
| `gqs` | `guide-quality-evidence-2` score ([formulas](THREAT_HUNT.md#guide-quality-score-r02)): all six weights with integer numerators and denominators, exact and displayed scores, status, evidence `basis`, missing-credit `reasons` and per-hunt `details` for verification, relevance and freshness. Actionability, context and telemetry are unchanged from version 1. |
| `verification_records` | Per template, the R21 tier as of the census time, the verifying date, the reason for no credit and the number of events dated later (ignored). |
| `archetypes`, `archetype_evidence`, `archetype_status` | Per-row static actor tags, source notes/references and `curated_static`, `unclassified_no_mapping` or `not_applicable` status. All 178 current bundled groups are labeled; non-actor kinds have no actor tags. Labels supply no query provenance. |
| `archetype_summary` | R01 coverage totals by overlapping actor tags, within each dataset. Counts pool actor/technique, actor/log and actor/reference pairs; a shared technique counts once for each actor. Missing subjects stay separate. Zero available items do not imply successful coverage. |
| `quality_summary` | Per-kind and per-archetype macro-averages within each dataset, with separate built/missing counts, exact means and reported mean/extrema. Empty groups have null means. An actor appears once per explicit tag; bucket totals are not additive. Unmapped actors have their own bucket, and non-actors are excluded from archetypes. |
| Missing subject | `status=subject_missing`, `metrics=null`; absence is distinct from a built guide with zero coverage. |

**Compatibility:** version 5 scores `gqs` with `guide-quality-evidence-2` instead of the partial
`guide-quality-documentation-1`, moves the default time to 22 December 2026, and adds
`verification_records`; all coverage measurements are unchanged. Version 4 replaces the `null` silver/gold placeholders (`unverified_pending_r21`) with
R21 counts and adds `tiers` and `tier_summary`; the archetype summary pools the same tier counts. All
other version 3 measurements and the score are unchanged. Version 1 left `gqs.score=null` with `unscored_pending_r02`; version 2 supplies the
numeric partial score and adds `quality_summary`. Version 3 adds R05's sourced tags and pooled coverage
aggregates, replacing version 2's `unclassified_pending_r05` quality bucket with populated overlapping
tags and `unclassified_no_mapping`. Check census `format`, fixture, catalog and mapping version/digests,
and `gqs.policy` before comparing artifacts. Old artifacts are not scored, reclassified or backfilled.
Existing per-guide R01 measurements are unchanged. R21 tiers come only from the verified event log,
never from typed evidence links or offline tests. The [R03 gate](#guide-quality-gate-r03) compares this
command's results with a reviewed baseline. See the
[archetype taxonomy, editing workflow and grouped baseline](ACTOR_ARCHETYPES.md).

R01 supplies the census and its R21 tier counts, R05 supplies static archetype groupings and R02 computes
the Guide Quality Score from the planning sections, typed hunts and R21 evidence.
It does not execute a browser, render every PDF, verify backend syntax, measure live tenant data or replace
TLP/API/browser tests.
Tests compare an independent subprocess run byte for byte with canonical in-process JSON, check all catalog IDs,
exercise uncapped denominators, preserve missing-versus-failure behavior, and verify network and local-data
isolation. Tier tests pin the per-kind totals on both databases. They also check three failure modes. An
AMBER report linked to an actor changes nothing at the census's CLEAR limit, though it would change the
guide if visible. Stale R21 evidence, planted in a fresh process before Insight builds its guide
projection, hides that template from every guide and from the counts. A printed hunt without a current
tier stops the census. Scoring tests cover mixed gold and silver hunts, missing, bronze, stale, future and
mismatched evidence, direct versus inferred relevance, freshness boundaries, planning-only guides,
duplicate resistance, exact aggregation, hidden AMBER evidence and a synthetic 100/100 guide
(`tests/quality/test_guide_quality_evidence.py`).

**Current result (fixed time, 21 December 2026 log):** all eight templates are effective silver, none is
hidden, and none is gold because no review has been recorded. Only actor guides print template hunts.

| Dataset | Actor guides with tiered hunts | Silver hunts | Silver examples | Other eight kinds |
| --- | --- | --- | --- | --- |
| Empty | 129 of 178 | 212 | 848 | 0 tiered hunts; 870 planning-only hunts in 870 guides |
| Seeded | 178 of 178 | 392 | 1,568 | 0 tiered hunts; 875 planning-only hunts in 875 guides |

The empty database also has 49 actor guides with one planning-only hunt each. The full census took about
33 to 36 seconds locally (2 cores) with scoring, against the 120-second budget; timing stays out of the JSON. These tests run with the normal offline suite; there is no new manual mutation job.

## Golden archetype baselines (R04)

Run the named regression cases with the development dependencies installed:

```sh
pytest tests/unit/test_hunt_guide_archetypes.py -q
```

`tests/fixtures/hunt_guide_archetypes.json` keeps two separate records for each case: reviewed desired
hunt-family examples with ATT&CK technique IDs and source URLs, and the actual bounded guide baseline.
The test names include the actor or subject and its fixture archetype labels. A failure identifies the
case whose selection, matched IDs, language bundles, label or fixed timestamp changed. Ordinary prose
and section order are outside this projection, so wording changes do not mask family regressions.

The nine actor cases use exact catalog IDs and an empty database. The ransomware theme and telecom
industry are also empty-database cases. Only the synthetic CVE and document cases seed a report, with
fixed UUIDs, timestamps, technique tags, reserved example URLs and a fixture audit event. No fixture
report is linked to a real actor. The tests reuse R01's bundled-catalog isolation and fully migrated
in-memory SQLite databases; configured databases and synced catalogs are never opened, and sockets
are refused. Builds remain read-only and repeat exactly at the fixed clock.

The reviewed ATT&CK 20.1 baseline after R19 is (11 December 2026):

| Case | Current selected template families, in order | Representative unrepresented targets |
| --- | --- | --- |
| FIN7 | execution, persistence | remote access; ransomware impact |
| Scattered Spider | execution | identity authentication; cloud account control; remote access |
| Akira | execution | remote access; data staging; ransomware impact |
| APT29 | execution, persistence | cloud account control; cloud token access |
| Volt Typhoon | execution | network pivoting; credential access |
| Salt Typhoon | persistence (parent inference) | network device control; traffic collection; identity access |
| Sandworm | execution | destructive impact; credential access; industrial control |
| TEMP.Veles | none | industrial safety |
| LAPSUS$ | none | identity authentication; cloud account control; data theft and destruction |
| Ransomware theme | none | ransomware impact |
| Telecommunications industry | none | network device control; traffic collection; identity access |
| Synthetic CVE | none | public-facing exploitation |
| Synthetic document | none | endpoint execution; credential access |

There are **9 current playbooks and 36 unrated platform examples** across these cases. All nine playbooks come
from templates that are currently silver under R21. "Unrated" describes the stored R04 examples.
The R02 census separately checks R21 evidence against the printed queries. Neither runs queries.
Of **32 desired
case-family expectations, 29 have no matching example technique**. The remaining three have at least one
representative exact technique with an example; this does not establish complete family coverage,
effective detection, silver/gold status or relevance to a deployment. The fixture records individual
missing techniques even within those three expectations. ICS expectations cite the reviewed public source;
they do not insert campaign or software methods into the bundled enterprise actor relationships.

R19 intentionally replaces behavior-family deduplication with one playbook per telemetry family.
The fixture preserves every desired-family target and now records typed exact/parent match witnesses.
The [R19 decision](adr/0082-component-and-telemetry-selection.md) records the changed selections and
reduced example counts; these are a selection-policy tradeoff, not a quality improvement claim.

### Coverage classes and failures (ADR 0092)

Each expectation row in a snapshot is derived from the printed hunts alone:

| Status | Meaning |
| --- | --- |
| `represented` | Every example technique is matched exactly by a printed template |
| `partial` | Some techniques match exactly, or any is printed only through a parent or sub-technique inference |
| `missing` | No example technique is printed |

Exact, inferred and missing techniques are listed separately; an inferred match never counts as exact.
Every missing technique has a reason. `verified_template_not_selected` names a template that is silver or
gold today but was not selected, because R19 keeps one hunt per telemetry family. `no_verified_template`
names the expectation's roadmap items. Bronze templates are planning only, so they never count.

Each golden test first checks for losses against the reviewed snapshot: a lost template (even when another
replaces it), a lost exact technique, a status downgrade or a removed expectation. The message names the
case, kind, reference, archetypes, family, template, techniques and the observed result. Then the whole
snapshot must still be equal, so an improvement or a new order also fails until a reviewer adopts it.

**Adopting a change.** Review the evidence (the new verified template, its R21 events and the changed
selection). Then edit that case's `baseline` by hand: `selected_playbooks` first, then the coverage rows
exactly as `family_coverage` derives them. A consistency test checks that rows match their selection. If
the R03 golden templates change too, update `tests/quality/baseline.json` as
[the gate section](#guide-quality-gate-r03) says. Never regenerate snapshots wholesale. Tiers are not in the
snapshot: a silver-to-gold promotion needs no fixture edit. The manifest's `acceptance` becomes `complete`
only when every expectation is represented.

Print the per-archetype summary (printed templates with current tiers, family status, unselected templates
and the roadmap items still needed). Output is deterministic:

```sh
python scripts/golden_coverage.py            # Markdown, from the reviewed snapshots
python scripts/golden_coverage.py --measure  # rebuild the snapshots first, offline
python scripts/golden_coverage.py --json
```

| Status (24 December 2026) | Expectations |
| --- | --- |
| Represented | 2 (FIN7 and APT29 endpoint execution) |
| Partial | 1 (Volt Typhoon endpoint execution: T1059.001 exact; T1047's `wmi-child-process` not selected) |
| Missing | 29 |

Of 53 missing techniques, 6 have a verified template that was not selected (Akira T1560.001; Volt Typhoon
T1047 and T1003.001; Sandworm T1003.001; the synthetic document's T1059.001 and T1003.001, whose saved
subject selects no templates yet). The other 47 need new families: R23 for 8 expectations, R24 7, R26 7,
R29 5, R25 3, R27 1 and R28 1. Synthetic cases for these rules are in `tests/quality/test_golden_coverage.py`.

**R04 remains incomplete.** The snapshots preserve the baseline while R23–R29 add the absent families.
R21 checks the templates available today. A passing snapshot cannot establish coverage of missing families.
Fixture archetype labels name review cases; R05 owns runtime catalog classification. The synthetic
subjects make no claim about a real CVE, intrusion or actor. See
[ADR 0061](adr/0061-golden-archetype-baselines.md) for this boundary.

Review changed snapshots against the actual guide and source evidence. Update desired families and
missing-coverage records deliberately when capabilities improve; never delete a hard case or record a
missing family as implemented just to pass the test. There is no automatic snapshot rewrite command.

## Guide-quality gate (R03)

`scripts/guide_quality_gate.py` stops hunt-guide quality from silently getting worse
([ADR 0090](adr/0090-guide-quality-regression-gate.md)). The CI job **Guide quality regression gate
(baseline)** runs once on Python 3.13. The milestone gate reuses this job from `ci.yml`. To check
determinism, CI compares two live measurements from independent processes byte for byte. It then checks
the results against `tests/quality/baseline.json` and reviews changes to that file against the base commit.
CI never writes the baseline.

```sh
python scripts/guide_quality_gate.py check                        # measure and compare (about 40 s)
python scripts/guide_quality_gate.py measure --output gate.json   # current metrics only
python scripts/guide_quality_gate.py check --measurements gate.json
```

**What it measures.** One run of the census (format 5, fixed clock `2026-12-22T12:00:00+00:00`, offline,
CLEAR, inside the 120-second budget) and the 13 R04 golden fixtures, built exactly as their tests build
them. Scores, tiers and hunt selection come from the census, `guide_quality_evidence` and `guide_tiers`; the
gate computes none of them. Empty and seeded databases are kept separate.

| Metric (per database) | Definition | Fails when |
| --- | --- | --- |
| `runnable_group_share` | Built actor (ATT&CK group) guides with at least one printed hunt whose template is currently silver or gold, over all built actor guides | the exact share is lower |
| `gold_share` | Printed template hunts whose current effective tier is gold, over all printed template hunts, all nine kinds pooled. Planning-only hunts have no template, query or tier and are in neither count. `0/0` means nothing to measure. | the exact share is lower |
| `gqs_mean.<kind>` (9 kinds) | Exact mean `guide-quality-evidence-2` score of built guides of that kind, compared before display rounding; `not_built` when the kind has no built guide (missing subjects are never a zero) | it drops by more than 1/2, or a measured kind becomes `not_built` |
| `golden_templates` (13 fixtures) | The sorted set of template IDs each golden fixture prints | any previously printed template is absent, even if another replaces it |

Only effective tiers count. A gold-eligible template remains silver until a reviewer records approval.
Adding silver hunts lowers a non-zero gold share. A mean GQS drop of exactly 0.5 passes, while a drop of
0.5001 fails. A failure names the metric, the database
and kind or fixture, the previous and current exact values, and the difference, for example
`FAIL empty.gqs_mean.actor [empty / actor]: … previous=49215/712 (=69.1222) current=48858/712 (=68.6208)
difference=-357/712 (=0.5014)`. Missing, corrupt or incompatible baselines or measurements fail with exit
code 2 (`FAIL gate data`). Incompatible means a different format, census format, clock, scoring policy,
golden format, tolerance, metric set or fixture count.

**Initial baseline.** The 21 December 2026 event log rated all eight templates silver.

| Metric | Empty | Synthetic seeded |
| --- | --- | --- |
| Groups with a silver or gold hunt | 129/178 | 178/178 |
| Gold share | 0/212 | 0/392 |
| Actor mean GQS (fail below) | 49215/712 ≈ 69.1222 (48859/712 ≈ 68.6222) | 90 (89.5) |
| Software, theme, industry (fail below) | 15 (14.5) each | 15 (14.5) each |
| Document, CVE, exploit, indicator, campaign | `not_built` | 15 (14.5) each |
| Golden fixtures | 13; 9 printed templates in 7 fixtures | (goldens use their own database) |

The goldens print `encoded-powershell` and `run-key` for FIN7 and APT29, `encoded-powershell` for
Scattered Spider, Akira, Volt Typhoon and Sandworm, and `password-filter` for Salt Typhoon. The other six
print none.

**Raising the baseline.** Improvements and added golden templates pass without a baseline edit. To
protect the gain, run `python scripts/guide_quality_gate.py propose --output /tmp/proposed.json` and copy
each improved metric or fixture into `tests/quality/baseline.json` as a one-line change.

**Lowering the baseline.** Every decrease, even within the live GQS tolerance, needs a new decision.
Preserve all prior `reductions` entries and append one per lowered metric. For example, a fall from 129
to 128 runnable groups out of 178 would need an entry like this.

```json
{"metric":"empty.runnable_group_share","from":"129/178","to":"128/178","adr":"docs/adr/NNNN-slug.md"}
```

Copy the exact old and new strings into `from` and `to`. For a lost or replaced template, use
`golden:<fixture>` with the full fixture name and both complete, sorted arrays of template IDs. In the same
pull request, add a line to the cited numbered ADR naming the metric and explaining the reduction. An
earlier decision cannot be reused. Even with an ADR, the gate rejects missing metrics and any change to
the fixed `1/2` tolerance.

**Checking a change.** Set `BASE_SHA` to the full commit SHA of the base revision.

```sh
python scripts/guide_quality_gate.py baseline-change --base-commit "$BASE_SHA"
python scripts/guide_quality_gate.py baseline-change --base OLD.json
```

The first command checks the base tree and compares ADR text. Only a confirmed Git tree predating the
baseline can omit the file. The second compares local files and cannot verify which ADR lines are new.
A census, clock or policy change needs a reviewed update to the compatibility fields. The P3 coverage
and quality targets remain separate roadmap goals.

## Writing tests

- Fixtures: `client`, `authed`, `make_document(**overrides)`, `login(client)`, `session_factory`/`db`,
  `database_url`, `empty_database_url`, `count_queries(engine)`.
- Fake a provider with `monkeypatch.setattr(connectors, 'download', fake)`. For the fetcher itself, pass
  `transport=httpx.MockTransport(...)` and patch `socket.getaddrinfo`.
- NiceGUI 3 runs `refresh()` in the background. Wait with `await user.should_see(...)` (which polls) before
  `user.find(...)`, and scope ambiguous finds with `with user.scope(marker='document-list')`.
- Browser tests must create their own data (e.g. a uniquely titled document). The server under test is
  long-lived.
- When you fix a bug, add a test that says `Regression:` and describes the old behaviour.

### Catalog source reference coverage (R10)

`metrics.catalog_references` adds per-guide `available` and `shown` counts of actor citation
associations, excluding primary profiles. A citation counts as shown only when its complete bounded
Catalog sources row is printed; its URL appearing elsewhere does not count. Sum actor rows separately
for each census dataset: both empty and synthetic seeded data show **528 / 528**. This counts an
association once per actor, so it is distinct from 508 unique URLs across the catalog.

The source regressions exercise every bundled citation, missing publication metadata, current report
and link visibility, associations beyond the report cap, explicit linking and all export surfaces.
They also verify stale sessions/roles/revisions, changed instance ceilings, preservation of notes and
labels, attributed audit and public/viewer read-only behavior. Combined budget regressions use 12,000
context characters, 10,000 catalog-source characters, the full report-tagged technique catalog and 16
unchanged query examples. They check complete source rows, protected limits, Markdown/PDF output and
idempotent size notices at both 16 and 24 source sections, without raising any caps. Lookalike notice
sections remain ordinary content. Run the focused group with:

```sh
pytest tests/unit/test_hunt_guide_sources.py tests/api/test_hunt_guide_sources_api.py \
  tests/ui/test_hunt_guide_sources_ui.py tests/unit/test_hunt_guide_budget.py \
  tests/quality/test_guide_census.py
```

The full repository checks still apply. Printing citations does not satisfy R21 verification or
R02's missing query-provenance requirements. [Source contract](HUNT_GUIDE_SOURCES.md).

## Reviewed actor alias candidates (R16)

`test_actor_alias_candidates.py` checks the exact reviewed catalog recipes, seven-candidate coverage,
explicit same-cluster/partial-overlap relations, changed source IDs, unsafe references and unchanged raw
catalog aliases. `test_actor_alias_decisions.py` exercises pending/approved/rejected matching, audit
idempotency, stale source and revision rejection, distinct groups sharing a name, propagated sharing
labels and two-writer insert/update races on either supported backend.

API tests pass through authentication, scope/role checks, CSRF, strict payload validation and the central
GREEN-key hidden-data sweep. The workspace test approves and rejects a sourced overlap name. The migration
and release-fixture suites include the new `0037` table.

The migration suite also upgrades existing alias reviews through guide-snapshot migration `0038` and
rolls it back to `0037`, checking that the review rows, packages and package items remain unchanged.
Rolling back to `0036` removes alias reviews as documented; upgrading again creates empty review tables
without inventing approvals or historical guide captures. The release fixture populates both tables.

```sh
pytest tests/unit/test_actor_alias_candidates.py tests/unit/test_actor_alias_decisions.py \
  tests/api/test_actor_alias_candidates_api.py tests/ui/test_actor_alias_candidates_ui.py
```

Run the same service tests against PostgreSQL with `INSIGHT_TEST_DATABASE_URL` set as described above.
Source or snapshot checks alone do not replace the required installed application and database gates.
