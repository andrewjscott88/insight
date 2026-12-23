# ADR 0049: Evidence-backed actor hunt playbooks and portable query examples

Status: Accepted

For new saved packages, [ADR 0089](0089-structured-guide-packages.md) supersedes the decision to
omit query code. Its read-only items retain the exact typed queries.

## Context

Actor guides listed techniques and general planning advice, but did not give analysts concrete checks
to carry into their own hunting tools. Taking only the first twelve sorted technique IDs also hid useful
methods. A useful guide needs a small, explained choice of hunts and examples that retain their syntax
when copied or downloaded.

## Decision

- Select up to four reviewed Windows playbooks, one per behavior family. Consider all exact direct actor
  technique IDs in the pinned library and tags on current, visible, explicitly linked reports before the
  reference-list cap. Report-backed matches come first, then fixed priority and a stable key. No parent,
  software, campaign, named-only or trend inference supplies missing actor methods. Do not fill empty slots.
- Each playbook states its hypothesis, exact evidence basis, prerequisites, numbered steps, benign causes,
  triage, limits and primary sources. Catalog history is not recent activity. A matching behavior is not
  attribution. Reviewed templates are original, deterministic guidance; no runtime model writes content.
- Supply static Microsoft Defender Kusto KQL, Splunk SPL, Elastic EQL and Security Onion Hunt examples.
  Keep the languages distinct. Elastic examples assume ECS fields; Security Onion examples target the
  2.4 Hunt interface and require the relevant ingested endpoint events. Network-only sensors cannot answer
  endpoint questions. A separate conditional workflow explains alert, network, packet and host pivots.
- Never interpolate report text, actor names or indicators into query code. Never execute searches or
  rules. Document field, log, time and result-limit requirements. Offline checks do not establish that
  queries work against an operator's installed integrations.
- Add `queries: [{title, language, text}]` to each guide section, defaulting to an empty array. Accept four
  supported language identifiers, at most four queries in each of four sections (sixteen total). Each
  query is printable ASCII plus line feeds, at most 2,500 characters, 40 lines and 100 columns. Reject an
  invalid query as a whole with a notice; do not truncate or rewrite executable text.
- Show platform examples in collapsed sections, with Copy query. Rebuild under current caller/instance
  limits and require exact query membership before copying. Markdown uses fenced, unchanged code; PDF
  uses bounded preformatted monospaced blocks and text extraction metadata. Untrusted prose remains escaped
  and network indicators defanged. Query text is reviewed code, not feed-derived prose.
- Preserve current subject/evidence/cap-metadata TLP rules and direct public CLEAR file downloads.
  Public reads do not audit. Authenticated guide/download audit behavior stays in place. Saved package
  hypotheses retain bounded prose and selected methods, with a notice directing users to full guide
  exports for query code; a 10,000-character hypothesis must not silently truncate a query.

## Consequences and checks

No route, schema, dependency, external connection or detection engine is added. The initial catalog has
eight Windows checks, not complete coverage of ATT&CK or every platform feature. Unsupported methods
remain visible as coverage gaps. Query maintenance follows the official product schemas and source links.

Tests cover whole-catalog selection, distinct actor plans, report promotion, hidden/superseded evidence,
strict labels, bounded exports, exact code text, PDF pagination, current-access copy/download checks and
public read-only behavior. Offline pattern tests check escaping and known positive/negative cases;
operator validation against actual telemetry is still required. See [Threat Hunt](../THREAT_HUNT.md).
