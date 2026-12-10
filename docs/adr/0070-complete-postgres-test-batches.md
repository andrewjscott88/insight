# 0070: Complete PostgreSQL test inventory with sequential file batches

Status: Accepted, 10 December 2026. Repairs the full-suite execution bottleneck observed during R10 validation.

SQLite's later execution change is recorded in [ADR 0074](0074-complete-sqlite-test-batches.md).
That decision supersedes the single-process SQLite comparison below; this ADR's PostgreSQL policy remains.

## Context

The PostgreSQL job's 35-minute budget includes setup, 20 separate publication-race invocations, the
complete non-slow suite and cleanup. During R10 validation, one Milestone attempt completed pytest,
upload and the recorded cleanup steps, but its overall conclusion was canceled near 35 minutes. The
logs do not establish that cancellation's exact mechanism. An unchanged retry was canceled at 96%
without a complete result. The same head passed the separate CI PostgreSQL job. Neither canceled
result establishes acceptance.

Read-only measurements of unchanged UI cases found repeated full garbage collection and NiceGUI's
process-wide Uvicorn-discovery scan among the lifecycle costs. The collections reclaimed objects;
removing cleanup or replacing unsupported framework internals has no demonstrated safety basis.
The full SQLite suite and its 90% coverage gate remain useful independent checks of one-process
execution. Increasing deadlines or discarding tests would not resolve the completeness requirement.

## Decision

Change only the PostgreSQL full-suite execution step to finite, sequential whole-file pytest batches.
Retain its 35-minute job limit, PostgreSQL 16 service and database URL, all 20 existing race invocations,
the exact `not slow` marker expression, default pytest configuration and fixture behavior. Keep all
SQLite, browser, security, packaging and milestone performance gates unchanged.

Collect the full repository once with an observational plugin. Record the discovered, selected and
deselected node identities, collected modules and collection-skip identities and reasons. Require
selection and deselection to partition discovery without duplicates or collection errors. Build
batches in the original file order, targeting at most 12 files or 300 selected nodes. Preserve a
larger module intact; attach skipped and entirely deselected modules to a nonempty batch. Never
partition within a test file or omit a file because its selected count is zero.

Each fresh subprocess retains the same environment and pytest selection policy. A CLI-only recorder
option avoids activating the observer accidentally in pytest subprocesses started by tests. An
explicit node-ID property binds each runtime JUnit case, including parameter values containing
`::`. Reconcile actual collection with the planned identities, then require complete successful or
permitted skipped setup/call/teardown sequences, matching JUnit outcomes and reasons, and successful
process and recorded-session exits. Missing, duplicate, unknown, failed or unfinished results fail
the runner. Unsupported expected-failure results require review rather than silently passing.

Use a new evidence directory outside the checkout. Refuse pre-existing output and stale successful
records. Keep temporary test state in a separate owned directory; retain failed-run evidence. Bind
the manifest and completed result to the actual clean checkout commit, tree and input hashes, and
check source identity again before accepting completion. Actions may test a synthetic PR merge
commit; record that actual identity rather than falsely labelling it the branch head.

Upload collection records, batch plans, logs, raw phase events, XML and receipts with the final result
and combined `junit-postgres.xml`, even if the job fails. The 20 race XML files remain separate. No
automatic retry, previous-run reuse, count-only pass or partial acceptance is allowed. `--plan-only`
is a developer diagnostic with status `planned`; it runs no tests, provides no acceptance receipt
and never appears in the workflow gate.

## Consequences and validation

Process lifetime is bounded by the planned file groups, so test collection and lifecycle state do
not accumulate across the full suite. Per-session database templates are created again for each
batch, preserving per-test isolation at the cost of repeated setup. There is no guaranteed runtime
claim: the unchanged 35-minute job budget and complete required workflows decide acceptance.

Focused tests cover selection partitioning, skipped and deselected modules, oversized files,
parameter identities, missing and duplicate results, failed or incomplete phases, skip reasons,
JUnit totals, stale evidence, changed source and subprocess failures. Real repository collection
checks exercise the actual inventory. Local protocol samples do not establish PostgreSQL or full
suite acceptance; fresh CI, Milestone and explicit CodeQL results on the published commit remain
mandatory before merge.
