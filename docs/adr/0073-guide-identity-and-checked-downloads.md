# ADR 0073: Guide identity and checked preview downloads

Status: Accepted

## Context

R15 requires a stable guide identity and a download that agrees with the reviewed preview. ADR 0048
requires every download to rebuild under current access and evidence. Keeping old guide bytes would
allow a removed report, expired indicator or revoked session to outlive those controls.

## Decision

- Every public guide service finalizes the bounded DTO with a deterministic subject `id`,
  `schema_version`, `content_hash`, `build_commit`, `attack_release` and `valid_until`. The subject ID
  is a UUID derived from kind and canonical reference; the content hash identifies its revision.
- SHA-256 covers canonical UTF-8 JSON of every bounded content field, including techniques, queries,
  catalog-source link state and TLP, plus schema/build/catalog edition. Only the ID, hash itself,
  generation time and review deadline are excluded. Rebuilding unchanged inputs at a later clock time
  therefore retains the content hash. It is an integrity reference, not an authenticity signature.
- The review window ends one hour after generation. This is a maximum time to review again, not a
  guarantee that evidence remains current for an hour. Current evidence and access are checked on
  every download, and during a long render before delivery.
- Workspace downloads rebuild using the current clock. They never rebuild with the preview's old
  timestamp and never serialize cached preview sections. If content matches and the preview is still
  within its review window, only its creation/deadline metadata is retained on the fresh DTO. This
  narrowly amends ADR 0048 so unchanged files preserve the preview version and its original dates.
- A content mismatch or ended review window sends no file. The current authorized guide replaces the
  preview and a warning names changed fixed categories. Removed names, report IDs, indicators and
  source text never appear in the warning. The reader reviews the new preview and clicks again.
- After asynchronous work, the callback rechecks the current focus, session/public mode, actor and
  stricter caller/instance ceiling. A queued click for an invalidated preview cannot download a newer
  focus. Changed access invalidates the preview. No reusable token or server-side snapshot is added.
- The existing authenticated API accepts an optional 64-character lowercase `expected_hash`. After
  current subject visibility checks, a mismatch returns `409` with the current visible hash. Missing
  and hidden subjects still return the same `404`; malformed hashes return `422`. Successful JSON and
  file responses use `no-store` and `X-Insight-Guide-Hash`. The semantic hash is not a strong HTTP ETag
  because formats and generation metadata can produce different bytes for the same content revision.
- Official wheel and image builds stamp the actual source commit through `scripts/stamp_build.py`.
  The stamp accepts only a full lowercase Git commit ID or explicit `unknown`; runtime environment
  variables cannot change it. Unstamped development installs report `unknown` rather than guessing a
  revision. Docker uses its existing `REVISION` argument in both build and image metadata.

## Consequences and validation

No new route, database table, migration, dependency, external request, model call or query execution is
introduced. Public previews and downloads still write nothing. Signed-in previews, refreshed previews
and successful downloads retain current actor attribution. Saving a hunt package continues to rebuild
its own current draft; this change does not freeze or publish a package.

Tests cover stable semantic hashes and literal file bytes, content/TLP/source/build changes, ended
review windows, API preconditions, hidden subjects, public zero-write behavior, current-clock reads,
and evidence, focus or access changes during rendering. Rich historical comparisons and persistent
versions remain R40; the typed v2 schema remains R17.
