# CI/CD pipeline

Insight is self-hosted, so **"CD" here means publishing, not deploying**. A release produces a signed, scanned,
attested container image (GHCR) and wheel that operators pull. Nothing is pushed to a server. Since 1.1.0 every
release gate signs people in through a containerised Keycloak ("Sign-in through Keycloak" below); staging against your own
identity provider is an operator step (RUNBOOK, "Staging against your identity provider").

```
 Tier 0  pre-commit (local)   .pre-commit-config.yaml           every commit / push
 Tier 1  CI                   .github/workflows/ci.yml          every push & PR - blocks merge
 Tier 2  Nightly              .github/workflows/nightly.yml     03:17 UTC daily, 04:41 Sunday - advisory
 Tier 3  Milestone gate       .github/workflows/milestone-gate.yml   inside every release; optional dry run
 Tier 4  Release              .github/workflows/release.yml     tag vX.Y.Z - gate, human approval, publishes
         + codeql.yml (SAST), lock-refresh.yml (weekly dependency PR), dependabot.yml (monthly: actions, base image)
```

Every gate is a script in `scripts/` with tests under `tests/unit/`. A gate that silently
passes is worse than no gate, so the pipeline's own logic is tested like the product.

## Tier 0 - pre-commit

```sh
pre-commit install --hook-type pre-commit --hook-type pre-push
```

| Stage | Hooks |
| --- | --- |
| commit | forbidden files/secrets (`.env`, databases, keys, credentials, `backups/` and `exports/`, Insight API keys `insk_…`), ruff check + format, mypy --strict, workflow schema + zizmor (when workflows change) |
| push | lock files match `pyproject.toml`, unit tests |

All hooks call the tools pinned in `requirements-dev.lock`, so local results match CI.

Local equivalents from the Makefile: `make check` (Tier 1's quality job; a test keeps its commands identical to
`ci.yml`), `make test-cov`, `make test-postgres`, `make package`, and `make ci` for all Tier 1 jobs that need no
Docker. Milestone-gate pieces: `make benchmark`, `make drill`, `make test-e2e`; release checks:
`make release-check TAG=vX.Y.Z`.

## Tier 1 - CI (blocks merge)

| Job | What it proves |
| --- | --- |
| `quality` | ruff, format, mypy --strict over `src`, `tests`, `scripts`; `pip check`; **lock files match pyproject** (the 0.1.0 root cause); forbidden files; workflow schema; **zizmor** workflow security audit; pinning report |
| `test` (3.11, 3.14 and 3.15, the image's version; all five in the milestone gate) | Complete SQLite suite in reconciled whole-file batches, including slow tests; combined **branch coverage ≥ 90%** |
| `test-postgres` | The full non-slow suite against PostgreSQL 16 (throwaway database per test), with exact test-identity reconciliation across sequential file batches |
| `security` | `pip-audit` on the runtime lock (OSV); gitleaks over the full git history |
| `sigma-conversion` | With the separate hash-locked pySigma toolchain, two fresh conversions of every hunt template draft are byte-identical and equal the committed `hunt_templates/generated/` files ([ADR 0086](adr/0086-build-time-sigma-conversion.md)) |
| `hunt-tiers` | The hunt template event log only extends the base branch's copy, its hash chain and typed events are valid, and every template's tier matches current verification evidence ([ADR 0087](adr/0087-hunt-verification-tiers.md)) |
| `guide-quality` | One census and the 13 R04 goldens, measured twice in independent processes (identical bytes), compared with `tests/quality/baseline.json`; baseline reductions against the base branch need an ADR entry ([ADR 0090](adr/0090-guide-quality-regression-gate.md), [gate](TESTING.md#guide-quality-gate-r03)) |
| `package` | Wheel built exactly like the image; clean install from the runtime lock; `insight migrate` upgrades the oldest release fixture; runtime **licence policy** |
| `container` | `docker build`; **Trivy** (CRITICAL/HIGH, fixed only); run with `--read-only --cap-drop ALL`; `scripts/smoke.py` (health, headers, auth, forged CSRF, demo, render) |

Make these **required status checks** on `main`: `Lint, types, locks, workflow security`,
`Tests (Python 3.11, SQLite)`, `Tests (Python 3.14, SQLite)`, `Tests (Python 3.15, SQLite)` (the image's version),
`Tests (Python 3.13, PostgreSQL 16)`, `Dependency audit and secret scan`,
`Wheel build, clean install, licences`, `Sigma conversions reproduce (pinned pySigma)`,
`Hunt template tiers verify (append-only log)`, `Guide quality regression gate (baseline)` and
`Container build, scan, read-only smoke test`.

### PostgreSQL test execution

The PostgreSQL job has a 60-minute budget ([ADR 0085](adr/0085-test-job-budgets.md)) and the 20 separate concurrent-publication regression
invocations. Its full-suite step uses `python -m scripts.ci_test_batches` with the existing `not slow`
marker expression and pytest configuration. It collects the complete inventory once, then runs whole
files in their original order in fresh, sequential pytest processes. Planning targets 12 files or
300 selected tests per batch; a larger file stays intact, and skipped or fully deselected files share
a nonempty batch. No test is assigned by a name substring, estimated count or previous run's result.

The runner checks each batch's selected and deselected identities and collection skips against that
inventory. Every selected test must have a complete passing or permitted skipped phase sequence and
the same identified JUnit result. Duplicate, missing, unknown, failed or unfinished results fail the
job. Collection errors, changed source, a nonzero process exit and stale evidence also fail. The
actual checkout commit and tree bind the evidence, including when Actions checks out a PR merge
commit. This process-lifetime change keeps database isolation and fixture cleanup intact.

The always-uploaded `test-results-postgres` artifact includes the fresh `postgres-batches/` directory:
the source-bound manifest, collection record, batch plans, logs, raw phase events, per-batch XML and
receipts, combined `junit-postgres.xml`, and the final result. The existing 20 race XML files remain
separate. A missing final successful result is not an accepted gate; partial artifacts support
diagnosis only. `--plan-only` emits a plan without running tests and is never used by CI.

Browser, security, packaging and milestone performance gates are unchanged. See
[ADR 0070](adr/0070-complete-postgres-test-batches.md) and [test commands](TESTING.md).

### SQLite test execution and coverage

The SQLite jobs use `python -m scripts.ci_test_batches --backend sqlite` with a new output directory.
They retain the complete test selection, including slow tests, the same Python matrix and check names,
and the 75-minute job budget. SQLite requires `INSIGHT_TEST_DATABASE_URL` to be absent or empty. The
PostgreSQL default and its `not slow` policy stay separate; SQLite accepts no marker or keyword filter.

The same source-bound inventory, whole-file partitioning and phase/JUnit reconciliation require every
selected node once. Each runtime batch also records fresh branch coverage under the existing
`pyproject.toml` configuration. A partial batch is not a coverage gate: its raw data must be readable,
bound to that batch's receipt and included in the final combination. The runner accepts the complete
run only after all batches reconcile and the combined source/branch report reaches at least 90%.
The gate retains pytest-cov's existing precision/rounding policy and includes untouched source files.
Missing, changed, invalid or incompatible coverage data fail the run, as does an incomplete or cancelled
test process. Coverage from another attempt, Python version or source tree is never reused.

Every census and runtime invocation keeps pytest's cache plugin enabled in its own temporary directory
outside the checkout. Generated cache Markdown cannot enter the documentation census between batches.
Coverage validation closes its read-only data handles even when a malformed file is rejected.

The always-uploaded `test-results-<Python>` artifact retains the entire fresh `sqlite-batches/` directory,
including inventory, plans, logs, phase events, batch XML and receipts, raw batch coverage, aggregate
`junit.xml`, `coverage.xml`, coverage reports and the final result. A timeout or missing accepted result
remains a failed gate even if some tests or coverage artifacts completed. Session-scoped fixtures are
created again per batch; files are never split. This changes process lifetime, not test selection or
the coverage threshold. [ADR 0074](adr/0074-complete-sqlite-test-batches.md) records the tradeoff.

## Tier 2 - nightly (advisory)

The weekly newest-allowed-dependencies job retains its upgraded dependency resolution and full default
test inventory, including slow tests. It uses the complete SQLite batch runner with a 75-minute job
budget and combined 90% branch coverage gate. Its SQLite-only `--fresh-dependencies`
profile preserves fail-fast behavior and disables `randomly`; ordinary CI runner calls are unchanged.
Resolved requirements, installed versions, dependency drift and all batch evidence are retained even
on failure. No incomplete inventory or partial coverage report can pass this job. See
[the execution details](TESTING.md).

Pull requests test the oldest supported Python, 3.14 and the image's 3.15; the versions in between run here every
night, and in
the milestone gate. The two slow jobs run weekly, on Sunday (review G1). **Run workflow** on *Nightly* runs
everything at once.

| Job | When | Why |
| --- | --- | --- |
| Live contract tests (`tests/live`, `INSIGHT_LIVE_TESTS=1`) | Daily | The only network-enabled tests. Real CISA/SANS/NCSC feeds and EPSS/NVD must still download, parse and validate. Catches moved URLs and format changes early. |
| Property tests, 5,000 examples (`HYPOTHESIS_PROFILE=nightly`) | Daily | Deeper search for extraction edge cases |
| Tests on Python 3.12 and 3.13 | Daily | Pull requests test 3.11, 3.14 and 3.15 only |
| Mutation testing (mutmut on extraction, connectors, services) | Weekly | Finds assertions that are missing. Every run so far has found real gaps (0.2.0: the wrapped-hash join, URL-host boundaries, fragment checks), which are now tested. Fails below the ratchet in `nightly.yml` (`MUTATION_SCORE_MIN`). Raise it as the score improves; never lower it. |
| Newest allowed dependencies | Weekly | Early warning of breaking upgrades within the declared ranges |
| Trivy re-scan of the latest released image | Daily | New CVEs in already shipped images |

Any failed or cancelled job opens (or comments on) a "Nightly pipeline failure" issue, including a job that
reaches its time limit. The Python 3.12 and 3.13 jobs allow 40 minutes for setup, the full suite and cleanup.

The daily scan requires a successful latest-release lookup and a stable `vX.Y.Z` tag. A failed lookup
or malformed tag fails the job. The scan checks the corresponding image without the leading `v`.

Mutation testing uses eight workers. Each job has 240 minutes, including up to 220 minutes for the
mutation command. The remaining time covers installation, inventory capture and upload.
`scripts/mutation_ci.py` divides the configured source modules among the workers by source size.
Each worker keeps the same instrumentation and test
configuration and runs its module selectors. Adding a module under a configured source directory includes
it automatically. Every worker uploads the full mutant inventory, including work assigned to other workers.
The separate score job requires all eight artifacts and matching inventories, then uses each module's
results from its assigned worker. Missing, unfinished or unrecognised results fail the gate. The **global
86% minimum is unchanged**; surviving mutants, mutants with no tests and timeouts stay in the denominator.
Passing the workflow tooling checks does not establish that the next complete mutation run will pass.

> mutmut 3.8 is not yet compatible with pytest 9, so the mutation job installs `pytest<9` in its own
> environment without installing the project (see `[tool.mutmut]` in `pyproject.toml`).

## Tier 3 - milestone gate (blocks the release)

The release workflow runs it on every final tag before publishing can be approved (`workflow_call`). It also
runs on its own as a dry run: on demand, or for an optional `vX.Y.Z-rc.N` tag. Re-runs **all of Tier 1** on
every supported Python (`workflow_call`), then:

| Job | Gate |
| --- | --- |
| Release metadata | Tag = `__version__`, `CHANGELOG.md` section, `VALIDATION.md` updated |
| Extraction quality | Labelled corpus (`tests/corpus/extraction.json`): no kind may lose > 1 point of precision or recall vs `benchmarks/extraction-baseline.json` |
| Performance budget | 1,000-document ingest, search p95, detail p95, list query count, on SQLite (`benchmarks/performance-budget.json`) **and** PostgreSQL (`benchmarks/performance-budget-postgres.json`, tighter since issue #11) |
| Backup/restore drill | Online `insight backup` from a running server, restore into a second server, verify data |
| Browser E2E (Playwright) | Real Chromium against the read-only container: sign-in, security headers, demo, ingest → review → note, search, sign-out revokes other tabs |
| OWASP ZAP baseline | Signed-in passive scan of the container; fails on FAIL-level alerts |
| Sign-in through Keycloak (TIP 3.4d) | Keycloak 26 (pinned by digest, test realm `tests/e2e/sso/realm.json` with fresh secrets per run), the container and a Caddy TLS proxy on one Docker network, both names signed by a throwaway CA that Insight trusts only for the provider (`INSIGHT_OIDC_CA_FILE`). Chromium signs in through Keycloak's form as a newcomer (waits), a viewer, an analyst and an admin, roles from Keycloak groups; checks what the workspace offers each and the API matrix from the browser with the session's CSRF token; the cookie is `Secure`, `HttpOnly`, `SameSite=Strict`. Then **ZAP's active scan as the analyst**; fails on high-risk alerts, lists the rest in the summary |
| Licences + SBOM | Runtime licence policy; CycloneDX SBOM artifact |

Reports are attached to the run summary and as artifacts (90 days).

The authenticated active scan also writes `zap-pii-provenance.json` for recorded PII alerts (10062).
A read-only packaged-scan hook inspects each alert's original response before ZAP exits; it never refetches
the page. The diagnostic identifies a candidate numeric tail in the pinned NiceGUI bootstrap's UUID only
when every matching occurrence lies in that field. Other occurrences remain separate, and unsupported or
missing context stays unknown. It emits fixed context labels and counts, without response text, credentials,
URLs, evidence values or their hashes. Processing is limited to ten recorded alerts, one million response
characters each, 128 occurrences and a ten-second history-read budget. These bounds do not claim coverage
of every response: ZAP also caps recorded passive findings. Missing or partial diagnostics provide no
clearance. All alerts, high-risk failures, authentication checks and browser-header gates remain unchanged.

The baseline scan uses the Automation Framework rather than the packaged active-scan hook. Supplying
`--hook` to the baseline would switch engines, so `scripts/zap_baseline_provenance.py` invokes the pinned
baseline entrypoint with the existing arguments and wraps only its plan generator. It verifies that the
original environment and all scan, summary and report jobs survive an exact structured comparison, then
appends two jobs to load and run a standalone read-only observer. The original entrypoint still determines
the scan exit code. The executed plan and SHA-256 identities of the installed baseline/helper source are
retained in `zap.yaml` and `zap-baseline-observer-compatibility.json` for review.

`scripts/zap_pii_af.js` selects recorded rule-10062 instances from the unchanged JSON report and reads
their exact alert/message history. It sends at most ten bounded responses to the existing Python
classifier over a private Unix socket inside the throwaway container. The socket directory is mode 0700
and its endpoint mode 0600. No extra HTTP request, request headers, response file, command argument or
raw diagnostic log carries those responses. The bridge applies a ten-second deadline after connection;
its only saved output is the fixed classification/counter schema `zap-pii-af-provenance-v1`. Missing
history remains unknown and fails the separate availability gate. Explicit response/record limits keep
unknown/truncated outcomes; those outcomes are not a clearance or a false-positive finding.

The pinned image contains ZAP 2.17. The observer follows that version's
[exact alert lookup](https://github.com/zaproxy/zaproxy/blob/v2.17.0/zap/src/main/java/org/zaproxy/zap/extension/alert/AlertAPI.java):
`Model.getSingleton().getDb().getTableAlert().read(id)` followed by `Alert(RecordAlert)`, which resolves
the record's original history ID. It checks the returned alert ID, rule ID and evidence before reading
that history. `ExtensionAlert.getAlert(int)` is a newer 2.18 interface and is not available in this image.
An in-memory Java-interface regression executes the observer JavaScript against the 2.17 contract,
including missing/mismatched records and the ten-record limit; it neither enumerates history nor opens
a socket. It complements the required pinned-image probe, which still verifies actual GraalJS and
transport behavior.

Before the signed-in baseline, the same pinned image must scan a synthetic loopback page containing a
known test UUID tail that satisfies rule 10062's number pattern and Luhn checksum. That container has no
network access beyond loopback and uses `-silent` only for this compatibility test. It must retain AF,
report rule 10062, and classify the exact original fixture
response. The real authenticated baseline retains its previous add-on update policy, rules, reports,
arguments and failure policy. Its own capture must then pass the separate availability check. Both
checks are required; an unavailable observer cannot quietly count as a scan with no PII findings.

The new diagnostics cannot recover a response that an earlier scan did not retain. Historical findings
in issues #191 and #210 remain unclassified unless their original context becomes available. A later
clean scan, or a recognized synthetic UUID in the compatibility test, does not classify those findings.

### Milestone-specific gates to add when each milestone starts

| Milestone | Gate to add |
| --- | --- |
| M1 Pilot & extraction quality | Grow `tests/corpus/extraction.json` with real, permitted reports; ratchet the baseline up as the extractor improves (defanged indicators are the known gap) |
| M2 PostgreSQL, cursors | Datetime-column migration (see ARCHITECTURE.md); cursor-resume tests with fake feeds; tighten the PostgreSQL performance budget |
| M3 Identity provider & groups | Done (TIP 3.4d): the "Sign-in through Keycloak" job above; staging steps in `docs/RUNBOOK.md` |
| M4 Notifications | Delivery tests against a fake SMTP/webhook sink |
| M5 Structured export | `stix2-validator` on every export; import/export round-trip; retention/licence rule tests |

## Tier 4 - release (publishes)

Final tags `vX.Y.Z` only. See `docs/RELEASING.md` for the step-by-step procedure.

1. **verify**: release metadata and upgrade fixture; `check_pins.py --strict` (every base and workflow image by digest,
   every action by commit SHA).
2. **gate**: the whole milestone gate (Tier 3) on this commit, in the same run. Until 0.6.0 the gate ran on a
   release-candidate tag and the release only checked that it had passed, which cost one more tag and one
   more round trip per release (review G1).
3. **publish**: runs in the protected `release` environment, which **requires a human approval**. Builds
   wheel and image; pushes to GHCR with BuildKit SBOM and `provenance: mode=max`; **cosign keyless
   signature**; GitHub build-provenance attestations for image and wheel; GitHub Release with the changelog
   section, wheel, runtime lock and validation report.
4. **post-release**: `cosign verify` against this repository's workflow identity; pull **by digest**,
   run read-only, smoke test.

### Release rehearsal

CI never runs the release workflow, so `release-rehearsal.yml` runs on every pull request that touches
`release.yml`, the `Dockerfile`, the rehearsal or `scripts/check_release_actions.py` (and on demand). With the
release's exact action versions, it builds the wheel and the image with its SBOM and `provenance: mode=max`,
pushes to a throwaway registry on the runner, signs and verifies with a cosign key made for that run (no
transparency log), checks that the same cosign verifies the last published release, then pulls by digest and
smoke-tests the read-only container. `scripts/check_release_actions.py` fails the rehearsal if `release.yml`
passes an input that a pinned action does not declare, if the rehearsal runs a different version than the
release, or if the release gains an action nobody has classified. Only the keyless signature and the
provenance attestations wait for a real release, because they publish; post-release verifies the signature.

Operators verify an image with cosign v3 or later:

```sh
cosign verify ghcr.io/<org>/insight@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/<org>/insight/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Dependency updates

- **Python**: `lock-refresh.yml` runs `python scripts/lock.py --upgrade` weekly and opens a PR. It keeps all
  four hash-pinned locks consistent (`requirements.lock` runtime, `-dev`, `-e2e`, `-build`).
- **Actions and base image**: Dependabot, monthly, one batched pull request each. Dependabot security updates, when switched on in the repository
  settings, do not wait for the schedule.
- By hand: edit `pyproject.toml`, run `python scripts/lock.py`, commit both. CI fails if you forget.

## Permissions and secrets

- Every workflow defaults to `contents: read`; jobs add only what they need (`packages: write`,
  `id-token: write`, `attestations: write`, `issues: write`, `security-events: write`).
- `actions/checkout` never persists credentials.
- No long-lived signing keys: cosign and attestations use GitHub OIDC (the release rehearsal signs with a
  key it makes and throws away in the same run).
- Untrusted values (tag names, run URLs) reach shell scripts only through `env:`, never inline `${{ }}`
  (zizmor enforces this).
- Only the nightly live job and the E2E/DAST job use the network during tests.

## Inputs needed before the first release

| # | Input | Why / how |
| --- | --- | --- |
| 1 | **Repository layout**: `insight/` must be the git repository root | GitHub only reads `.github/` at the root. |
| 2 | ~~**Pin actions to commit SHAs and the base image to a digest**~~ | Done for 0.5.0: every `uses:` is pinned to a commit SHA with its tag in a comment, both `FROM` lines carry the base image's index digest (now `python:3.15-slim`), and `.github/zizmor.yml` enforces `hash-pin`. Dependabot keeps the SHAs and digest current. Since code review L7, the third-party images workflows start with `docker run` (gitleaks, ZAP, the rehearsal's registry, and since TIP 3.4d Keycloak and Caddy) are pinned by digest too, with the tag in a comment, and `scripts/check_pins.py` fails on any that is not. Dependabot does not see images inside `run:` steps: refresh one by reading the `Digest: sha256:…` line a run's `docker pull` prints (or `docker buildx imagetools inspect IMAGE:TAG`) and replacing it. `trivy-action` moved from the deleted `0.28.0` tag to `v0.36.0` (the old tags were removed after the March 2026 tag-hijack incident, GHSA-69fq-xp46-6x23). |
| 3 | **Confirm action and tool versions** | Written against `checkout@v7`, `setup-python@v7`, `upload-artifact@v4`, `docker/*@v4/v6/v7`, `cosign-installer@v4`, `attest-build-provenance@v4`, `codeql-action@v4`, `trivy-action@0.28.0`, `gitleaks v8.18.4`, `uv 0.13.7`. Pinning (2) also confirms these exist. |
| 4 | **Branch protection** on `main` | Required checks listed under Tier 1; require PR review; block force-push. |
| 5 | **`release` environment** with required reviewers | Settings → Environments. Publishing waits for a named approver. |
| 6 | **GHCR visibility** | Private by default; decide who may pull. |
| 7 | **`LOCK_REFRESH_TOKEN`** (optional) | PRs opened with `GITHUB_TOKEN` do not trigger CI. A fine-grained PAT or GitHub App token fixes that. Also enable "Allow GitHub Actions to create pull requests". |
| 8 | **CodeQL availability** | Free on public repositories; private ones need GitHub Advanced Security. Otherwise delete `codeql.yml` (ruff's bandit rules and zizmor still run). |
| 9 | ~~Next version number~~ | Done: **0.2.0** is prepared (version, changelog, validation report, upgrade fixture). Next step: tag `v0.2.0-rc.1` once 1-6 are in place. |
