# 0066: Gate measured guide documentation and existing examples

- Status: Accepted
- Date: 2026-12-09
- Roadmap: partial R03 ([#158](https://github.com/andrewjscott88/insight/issues/158))

## Context

R03 asks for regression checks on verified runnable coverage, gold share, the mean Guide Quality Score
for each kind and named golden hunts. Current guides have no structured query verification. The R01
census leaves silver and gold unavailable, and R02's documentation policy can earn only 55 of 100
points. Replacing unavailable values with zero, or treating a printed example as a verified hunt,
would make the gate appear complete without supporting evidence.

## Decision

Add an explicitly partial gate for the measurements that exist. It runs the real offline census,
then builds the 13 named golden cases through the production guide service and projects their actual
selected templates, matched technique IDs and complete language bundles. It executes no query and
uses only bundled catalogs and synthetic, in-memory SQLite databases. Existing isolation, fixed time
and the census's 120-second budget remain in force.

The baseline pins the census format, scoring policy, fixture, clock and input digests. Both datasets
must retain every expected subject exactly once, all nine kinds and their expected build states.
The five saved subjects are missing only in the empty database. Every other unexpected missing,
failed, duplicated or omitted row fails. Subject identity digests detect replacements even when
counts remain unchanged. A missing subject stays outside the mean; a built zero-score guide stays in it.

Recompute each dataset/kind mean from exact per-guide fractions. Do not trust aggregate summary
fields. Validate the six original weights, component and total arithmetic, and the explicit
unavailable provenance and tier states. Reject malformed fractions, boolean counts, missing fields,
non-finite numbers and duplicate JSON fields. A mean decline **greater than 0.5** fails; exactly 0.5
is permitted. Improvements in another kind do not compensate. Printed actor-playbook share also
cannot fall, but is labelled **unrated** and never substitutes for verified runnable coverage.

Each golden case remains present, including cases with no example. Every existing template must keep
its matched technique IDs and language bundle. Additions are allowed by this gate; the existing full
golden-snapshot tests still require their separate deliberate review. No prior golden fixture is
rewritten, no missing family is removed and no verification tier is inferred.

The result is `available_checks_passed_acceptance_partial` or `failed`. Every report lists the
unavailable verified runnable share, gold share and full GQS. R03 remains unchecked and open until
R21 and the complete query-provenance policy provide those missing acceptance measurements.

The initial snapshot includes R13's software-backed planning leads. Its measured empty actor
playbook share is **128/178** and its exact documentation mean is **3895/89**. TEMP.Veles retains the
existing `lsass-dump-command` template, exact `T1003.001` match and all four query languages. The
separate golden fixture still records missing ICS methods `T0843.003` and `T1692.001` and the desired
family gap. This initial gate baseline preserves those additions without claiming that the ICS gap
or any verification requirement has been met.

## Baseline changes

`tests/quality/baseline.json` has one line per dataset/kind mean, so a raised floor can be reviewed
as a narrow change. The command emits measured evidence and never rewrites that baseline. A reviewer
must inspect the result and the reason for any deliberate update.

CI supplies the exact pull-request base SHA, merge-group base SHA or previous main commit from event
metadata. The quality checkout fetches history, and the script reads the old baseline from that Git
object without a network request. An absent old baseline is reported as initialization, not as an
already reviewed comparison. Local and tag/manual runs without a supplied base clearly report that
baseline-edit comparison was not checked; normal metric checks still run.

The comparison of proposed and accepted baselines allows **no** decline tolerance. Even a 0.1-point
baseline decrease, a lost golden item, or changed input digests/populations needs a concrete ADR note.
The proposed baseline's `change` object must name the accepted file's SHA-256 and a new or changed
regular file under `docs/adr/`. That note must include both the accepted baseline digest and the
proposed snapshot digest, explain the affected checks and the reason, and be linked in the PR.
CI verifies the path, change and digest binding. It reports that human review is still required;
it cannot establish that a maintainer agreed with the explanation. Missing, stale or unbound notes fail.
An incompatible scoring policy or format fails rather than being compared as the same measurement;
a future policy needs a deliberate versioned migration of the gate.

## CI and limits

The existing blocking `quality` job runs the gate and retains its Markdown report and JSON snapshot
for 90 days. Milestone inherits it through the existing reusable CI workflow. `make check` runs the
same metric gate. No existing test, threshold, scanner, timeout, dependency, permission or release
requirement is relaxed. Unit regressions cover incomplete/tampered input, exact boundary arithmetic,
losses hidden by averages, unavailable values promoted to zero, and real-Git baseline edit cases.

This adds no runtime feature, API, database migration, external call, model text or manual mutation
run. Offline checks remain separate from query verification, live deployment acceptance and the
required PostgreSQL, browser and security gates.
