# 0074: Complete SQLite test batches with combined branch coverage

Status: Accepted, 10 December 2026. Extends the execution mechanism in ADR 0070 to SQLite.

## Context

During R14/R15 validation, complete SQLite jobs reached their existing 45-minute budget on unchanged
source that passed other required jobs. A repeated Python 3.14 run also timed out. The failed run's UI
phase was broadly slower across workspace, appearance, digest and hunt tests; its seven guide-budget
cases completed in seconds. One cancelled Python 3.11 run had already reported all tests passing and
93.46% coverage, but its job did not finish. None of these cancellations establishes acceptance.

The PostgreSQL runner already limits process lifetime through sequential whole-file batches and proves
the complete selected inventory. Retaining a single SQLite pytest process is no longer a reliable
complementary check within its job budget. This decision explicitly supersedes that part of
[ADR 0070](0070-complete-postgres-test-batches.md); its PostgreSQL selection, budget and race checks remain.

## Decision

- Add an explicit SQLite backend to the shared runner. PostgreSQL remains its default and retains the
  exact `not slow` expression. SQLite requires an absent or empty test-database URL and no marker or
  keyword filter, so every existing slow test remains selected.
- Keep the Python matrix, required check names, 45-minute job limit, locked dependencies, test assertions
  and coverage configuration. Keep PostgreSQL's 35-minute limit and 20 publication-race repetitions,
  and all browser, security, packaging and performance gates.
- Collect a fresh full-repository inventory and run sequential whole-file groups with the existing
  12-file/300-node planning targets. Oversized files stay intact. Every selected node, collection skip,
  setup/call/teardown phase, JUnit result and process exit must reconcile. Missing, duplicate, unknown,
  failed or unfinished results reject the run.
- Bind each batch to the clean actual checkout commit/tree, helper/configuration inputs, runtime and
  source inventory. Keep fresh evidence outside the checkout; refuse existing output and prior results.
  Actions may test a synthetic merge commit, whose actual identity must be recorded accurately.
  Each census and runtime session also owns an external pytest cache. Keep the cache plugin enabled;
  its generated README must not change the documentation-test inventory inside the checkout.
- Collect fresh branch coverage per runtime batch using the bound `pyproject.toml`. Give every batch
  a distinct non-hidden data filename and retain it in the evidence artifact. A partial batch defers
  the threshold; it is never an accepted full-suite result.
- Validate every required raw coverage file before combining it. An unreadable input, statement-only
  data or an altered receipt cannot be treated as an ignorable warning. Combine only the explicit
  successful inputs from this run, retaining those inputs. Preserve the configured source denominator,
  branch measurement and exclusions; never average percentages or combine only a passing subset.
  Close raw-data handles on every validation path, including malformed-file errors; retain the suite's
  warnings-as-errors policy and unchanged corruption rejection.
- Enforce the same final 90% coverage requirement with pytest-cov's existing precision/rounding policy.
  Valid empty branch measurements still contribute no executed lines; untouched source files remain
  in the combined denominator. Write aggregate JUnit, XML, coverage
  reports and source-bound evidence before the final result can say `accepted: true`. An interrupted
  process or cancelled workflow still fails even if individual test summaries were complete.
- Upload the whole evidence directory with `if: always()` under the existing Python artifact name and
  90-day retention. Diagnostic `--plan-only` records no test or coverage acceptance and is not used in CI.

## Consequences and validation

Session-scoped fixtures, including database templates, are recreated per batch. Function and module
lifecycles remain inside whole files. This intentionally stops claiming that one pytest process can
run the complete suite without accumulated state; ordinary `pytest` remains available for that
development check. It adds process startup work, so actual full CI must establish the runtime outcome.
No shorter duration is assumed from the plan alone.

Focused regressions cover complete SQLite selection, slow and skipped files, oversized modules,
fixture lifecycle, nested pytest isolation, source/selector changes, coverage combination and the 90%
gate. Missing, corrupt, changed or incompatible coverage and stale/partial evidence must be rejected.
Fresh full SQLite and PostgreSQL jobs, the complete Milestone gate and explicit CodeQL acceptance on
the published source remain mandatory before merge. No application schema, route or dependency changes.
