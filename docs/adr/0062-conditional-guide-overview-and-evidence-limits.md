# 0062: Conditional hunt setup and one evidence-limits block

Status: Accepted, 9 December 2026.

## Context

[R07](https://github.com/andrewjscott88/insight/issues/139) asks for useful, concise hunt-guide openings.
The actor overview described four query languages even when no playbook matched. General cautions about
attribution, local activity and execution were repeated in the overview, each playbook's evidence basis,
planning steps, the workspace's query panels and a final block of five or more lines. This made the
actual evidence and the limits of individual examples harder to find.

Reducing repetition must preserve the distinction between source facts and local findings, current
report revisions and attack dates, reviewed indicators and harmful verdicts, and catalog history and
attribution. TLP, publisher reuse, log coverage, permission and safe-handling requirements still apply.

## Decision

Use a pure `hunt_guide_limits.py` helper for all nine guide kinds. The existing **Gaps and limits**
section appears once, immediately after **Why this hunt matters**, with four logical lines:

1. What the selected intelligence supports, including the kind's specific evidence boundary.
2. What it does not establish about attacks, attribution or safety.
3. What has not run; guides with query blocks also state that the examples have not been verified
   against the reader's systems.
4. The current-report sharing boundary, omitted publisher/private text, TLP and source reuse terms.

These are four JSON `lines` entries, rendered as four bullets in Markdown and four paragraphs in the
workspace/PDF. Text still wraps to fit the reader's screen or page. This is a presentation bound, not a
claim that every possible restriction fits on four physical screen lines.

Keep distinct selection facts in **Evidence selection**: indicator eligibility and unknown verdicts,
the pinned ATT&CK edition and missing checks, the meaning of actor record dates, and the existing
sector windows, ordering and scan/report caps. Keep precise per-playbook **Limits**, benign causes,
telemetry requirements and safe handling beside the examples. In particular, decoding never authorizes
executing a payload, packet pivots still depend on capture/retention, and host state is not a record of
past activity. Consolidation removes repeated general cautions, not these technical constraints.

Generate platform setup notes from supported query blocks, using the same validation and section/query
bounds as the renderer. A matched template without a supported query does not enable setup prose.
Only a printable Security Onion example enables its follow-up workflow; only printable Elastic or
Security Onion examples enable the corresponding language/field references. A zero-query PDF omits the
query-syntax note. Ordinary evidence metadata remains escaped or defanged as before; no text filter
rewrites a publisher title or turns source prose into a query.

The early position keeps the shared evidence-limits block ahead of potentially large report lists.
The DTO retains its existing fields and **Gaps and limits** title, so the partial R02 context slot is
unchanged. This change grants no query verification tier or score credit and does not change matching,
ranking, query bytes, query execution, source collection, permissions, labels or audit behavior.

## Compatibility and validation

Generated section order and wording change. Consumers must select sections by title rather than fixed
positions. Existing saved package text is not rewritten; rebuilding a guide uses the new wording.
There is no database migration, new route, external request, model call or dependency.

Regressions cover empty and seeded databases across every bundled subject and all nine guide kinds,
sparse catalog and analyst actors, absent/invalid/overflow examples, conditional single-platform setup,
and retention of the one four-line block with long evidence. API JSON/Markdown/PDF and the workspace
exercise the same behavior. Existing visibility, label, publisher-text, query-integrity, package and
audit tests remain applicable. The full census and partial scoring policy must retain their coverage
and missing-provenance semantics.
