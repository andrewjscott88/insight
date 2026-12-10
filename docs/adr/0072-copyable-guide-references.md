# 0072: Copyable reference URLs and schema identifiers in hunt-guide exports

Status: Accepted

## Context

R14 (#142) requires usable public references and exact schema names in downloaded hunt guides. The old
renderer sent all prose through `defang_text` and escaped every Markdown character. It rewrote official
technique URLs and field names such as `process.command_line`. A global domain exception would also make
report evidence on those hosts live, weakening the existing handling rule.

## Decision

Keep the generic IOC defanger unchanged. Append `reference_urls` and `code_identifiers` to `GuideSection`,
both optional tuples defaulting to empty. Only guide builders mark their known reference fields and
reviewed static schema names. Shared planning marks the selected technique and detection source URLs;
actor playbooks mark their fixed vendor sources, group source and field names. The R10 catalog-source
section supplies its structured source URLs under the same host policy. An occurrence in arbitrary
report prose never creates an annotation.

The pure `hunt_guide_prose` formatter validates reference URLs against exact HTTPS hosts: MITRE ATT&CK,
CISA, Microsoft Learn and Security Blog, Google Cloud, Palo Alto Unit 42, Cisco Talos, Splunk documentation,
Elastic documentation and Security Onion documentation.
No subdomain wildcard applies. URLs with credentials, explicit ports, whitespace, non-ASCII characters,
backslashes or markup delimiters are refused. Reference annotations are a display policy, not an egress
allowlist or an assertion that everything on a named host is safe.

Identifiers are bounded ASCII schema names with letters, digits, underscores and dotted components.
Whole URL tokens are consumed before identifiers are considered. A marked field inside an untrusted
HTTP or other scheme URL, an e-mail domain, or a longer identifier does not receive an exception.
Identifier boundaries require known ASCII delimiters; a following dot is sentence punctuation only
before whitespace or the end of the line. Numeric, encoded, combining and other Unicode continuations
stay together for the defanger.
Plain text between the exact approved tokens uses the existing defanger and Markdown escaping.
References become Markdown autolinks; identifiers become code spans with unchanged literal contents.
PDF retains those same values as plain text. Query blocks are unchanged.

Each section keeps at most 64 annotations of each kind, from the first 64 supplied candidates. References
are at most 1,200 characters and identifiers at most 120. Only complete tokens found in the section's
retained lines survive bounds. These additive arrays are also present in JSON; they do not add new guide
content beyond the existing text. Titles and summaries remain ordinary untrusted prose.

## Consequences and verification

- Existing readers of `title`, `lines` and `queries` continue to work. No migration, new route, dependency,
  outbound connection, permission change or telemetry execution is needed.
- Unknown reference hosts stay defanged until a reviewed code change extends the exact list. A legitimate
  URL quoted as evidence also stays defanged. This conservative distinction is intentional.
- Tests parse exported Markdown with the already locked CommonMark parser and compare actual link targets
  and inline code contents. PDF extraction checks reference/evidence separation and labels. Host-confusion,
  nested-URL, partial-identifier, malicious-markup and truncation cases exercise the boundary.
- API and workspace tests inspect real download responses; existing query exports still preserve every
  example exactly. Full repository CI, Milestone gate and CodeQL must pass before merge.
