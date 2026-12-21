# 0085: Test job budgets of 75 minutes (SQLite) and 60 minutes (PostgreSQL)

Status: Accepted, 21 December 2026. Supersedes the budget clauses of [ADR 0070](0070-complete-postgres-test-batches.md)
and [ADR 0074](0074-complete-sqlite-test-batches.md); everything else in them stands.

## Context

ADR 0070 kept the PostgreSQL job at 35 minutes and ADR 0074 kept the complete SQLite jobs at 45 minutes, so
that a slower suite would be noticed. The suite now sits at those limits on unchanged, passing code:

- The v1.2.0 release gate (run 49416074492, 14 December 2026) was cancelled when Tests (Python 3.12,
  SQLite) reached 45 minutes during the last of 37 batches with no failing test. Python 3.11 finished in
  43m43s and PostgreSQL in 34m42s. Publishing was skipped, so the nightly kept re-scanning the 1.1.0 image.
- The R22 pull request (#222) was cancelled at exactly 35 minutes (PostgreSQL) and 45 minutes (SQLite).

Runtime varies by runner more than by code: the same SQLite job took 27 minutes in the nightly. A budget that
a slow runner can exceed cancels releases and blocks reviews without saying anything about the code.

## Decision

- Set `timeout-minutes` to 75 for the SQLite test matrix and 60 for the PostgreSQL job in `ci.yml`. These are
  the jobs reused by the milestone gate and the release workflow.
- Keep everything else: the complete selections, batch reconciliation, coverage gate, Python matrix, check
  names and the 20 publication-race repetitions.
- `test_workflow_keeps_sqlite_coverage_races_and_timeouts` pins the new values, so any later change is a
  deliberate decision with its own ADR.

## Consequences

- A suite that slows by up to about 30 minutes no longer fails a job by itself. Job durations stay visible in
  every run, and a job near 75 or 60 minutes is the signal to speed the suite up or split it.
- A hung test now costs up to 75 minutes of runner time before cancellation instead of 45.
