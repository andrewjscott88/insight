# Digest and investigation review guide

This guide maps the accumulated digest, hunt-guide and investigation changes for a code reviewer.
Start with [AGENTS.md](../AGENTS.md), [CONTRIBUTING.md](../CONTRIBUTING.md) and the
[architecture](ARCHITECTURE.md). The pull request records the exact review commit and check results.
Review the complete branch together: the topic commits share the workspace, service exports and tests.
They are review boundaries, not separate release candidates.

## Review order

| Area | Start here | Main questions |
| --- | --- | --- |
| Digest evidence and wording | `src/insight/digest.py`, `digest_facts.py`, `digest_eligibility.py`, `digest_reporting.py`, `digest_types.py` | Does every claim follow from eligible saved evidence? Are publisher dates, collection dates and continuing context kept distinct? |
| Weekly landscape | `src/insight/digest_weekly.py`, `src/insight/ui/digest_weekly.py` | Does the overview use the full eligible week, beyond the selected detail cards? Are sparse evidence and incomplete comparisons explicit? |
| Publication and collection | `src/insight/services/digest_editions.py`, `digest_collection.py`, `digest_enrichment.py`, `digest_schedules.py`, `src/insight/digest_calendar.py` | Can failure, retries, a restart or a settings change publish incomplete or stale work? Are publication and audit writes atomic? |
| Hunt guides and exports | `src/insight/services/hunt_guides.py`, `src/insight/hunt_playbooks.py`, `hunt_guide.py`, `pdf_writer.py`, `src/insight/ui/threat_hunt.py`, `hunt_guide_view.py` | Do preview, copy and download recheck the current caller and evidence? Do all exports retain complete static queries? |
| Investigation workspace | `src/insight/ui/investigate.py`, `page.py`, `workspace.py`, `inbox.py`, `techniques.py` | Are report links, filters, unsaved notes, origin navigation and role limits preserved? |
| Schema and compatibility | `src/insight/models.py`, migrations `0034` and `0035`, `scripts/make_release_fixture.py` | Do upgrades preserve existing data and defaults? Does downgrade refuse to reinterpret unsupported two-hour schedules? |
| User guidance | [Executive brief](EXECUTIVE_BRIEF.md), [Threat Hunt](THREAT_HUNT.md), [runbook](RUNBOOK.md), [changelog](../CHANGELOG.md) | Do the documents describe the final behavior and its limits? |

The design records are [published digests](adr/0047-published-digests.md),
[public guide downloads](adr/0048-public-hunt-guide-downloads.md),
[actor playbooks](adr/0049-actionable-actor-hunts.md),
[unified Investigate](adr/0050-unified-investigate-workspace.md) and
[technical digest stories](adr/0051-technical-digest-stories.md), followed by the
[separate weekly synthesis](adr/0052-weekly-landscape-synthesis.md).

The weekly fix is a distinct review topic. Daily retains a specific 24-hour lead. New weekly snapshots
use `weekly-synthesis-v1` with an optional `weekly_synthesis` field, a full-week overview and up to three
topics. Selected report stories remain available as detail. Review the overview's counts and references
against the full eligible input, not only the visible examples; every unshown contributor must still be
covered by the snapshot's access checks. Each eligible report has at most one primary synthesis topic.
The weekly synthesis replaces the older weekly theme panel; its comparison note describes the actual
available baseline, rather than showing only a generic method note. Earlier snapshots keep their original
presentation.

## Security and correctness checks

- Every contributor affects the digest's visibility, including count and baseline evidence. Archive reads
  recheck current source visibility; hidden, deleted, withdrawn or corrupt editions must not leak content.
  Public reads do not write audit records, collect feeds or call outside services.
- Daily and weekly reporting spans remain 24 hours and seven days. Refresh frequency is separate from
  those spans. Publication waits for the exact source jobs and enabled enrichment prerequisites attached
  to its collection. Failed or invalidated work keeps the previous edition.
- Concurrent publication must handle both unique indexes. Same-slot requests share the original snapshot
  and one audit; a different slot cannot borrow an identical actual window. Caller rollback must remove
  both the edition and its audit. The PostgreSQL job repeats the two-publisher regression before its suite.
- New source-aware editions distinguish publisher role from verification. Journalism, commentary and
  ambiguous summaries do not establish technical findings. Origin groups do not prove independence.
  Unknown publication dates remain unknown; EPSS is a dated forecast, not observed exploitation.
- Old snapshots retain their saved content and policy. Additive DTO defaults must parse prior editions;
  a new composer must not rewrite an archive while reading it.
- Weekly comparison requires a complete prior equal window, sufficient history, comparable publishers,
  multiple conservative origin groups and healthy collection. A recurring topic means repeated reporting,
  not a shared campaign or independent confirmation. No headline is rotated just to differ from Daily.
- Hunt examples are static text. They never interpolate report contents or run against a tool. Query
  syntax and whitespace survive Markdown and PDF output; an oversized query is omitted whole with a
  notice. Clipboard and download callbacks rebuild current evidence and recheck access.
- Public guide downloads are the narrow TLP:CLEAR exception documented in ADR 0048. Saved packages and
  API calls retain their existing permissions. A revoked session or lower instance limit must not expose
  the previously displayed guide.
- **Needs review** means current reports with status `new`. Accepting an extracted value does not review
  its report. Public visitors and viewers receive the read-only report list.

Authentication, TLP and publication changes need a second reviewer. Report a concrete trigger, expected
behavior and affected file for each finding; add a focused regression before changing behavior.

## Validation and limits

Use the pinned development dependencies and the commands in [TESTING.md](TESTING.md). Useful focused
groups include `tests/unit/test_digest*`, `tests/ui/test_digest*`, the hunt playbook/query/download tests,
`tests/ui/test_investigate_navigation.py`, `tests/ui/test_technique_public_scope.py` and the migration tests.
For the weekly fix, start with `tests/unit/test_digest_weekly.py` and
`tests/ui/test_weekly_digest_ui.py`: shared daily/weekly lead, whole-week contributors, duplicate coverage,
incomplete baselines, source exclusions, TLP changes, old archives and public evidence links.
The architecture, documentation and plain-language tests cover shared boundaries and user-facing copy.

Before approval, run the normal Ruff, format, strict mypy and full pytest checks, including PostgreSQL 16.
CI and the Milestone gate also cover packaging, browser behavior, security checks and upgrade fixtures.
Use the PR's exact head SHA when checking results; a passing earlier commit is not proof for a later one.
Record skips, unavailable environments and failures as limits, rather than treating them as passes.
CodeQL must report no new alerts in changed code. Mutation testing stays on its weekly schedule.

This guide contains no deployment receipt, private database, credentials or operational configuration.
Example queries are tested as rendering and selection contracts; those checks do not prove that they
will run unchanged against every organization's schema, data source or tool version.
