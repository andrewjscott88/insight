# 0068: Copyable guide references and literal identifiers

- Status: Accepted
- Date: 2026-12-09
- Scope: R14 ([#142](https://github.com/andrewjscott88/insight/issues/142))

## Context

Hunt downloads applied indicator defanging to every prose line. Official technique and vendor URLs
therefore became `hxxps` links with altered hosts, and field names such as `process.name` became domain
indicators. Markdown also escaped inline code delimiters and their contents, adding visible backslashes
to copied identifiers. Reviewed query blocks already preserve their exact bytes and must keep doing so.

A hostname exception applied to all prose would also exempt an indicator on that host. A source title
or description must not be able to label itself as trusted reference text.

## Decision

Keep the global IOC formatter unchanged. Add a guide-export-only renderer that recognizes generated
source positions: exact catalog source records; structured ranked-technique references; matched catalog
detection references; the final generated report/analyst-sector citation field; and authored query
documentation or explicit catalog software/group references. Only the URL span receives an exception.
Surrounding titles, descriptions, report labels and arbitrary evidence keep normal defanging.
Ambiguous report lines containing multiple source URL field labels receive no reference exception;
the renderer does not guess whether an inner label belongs to a title, publisher or the stored URL.

Document guides also recognize their complete `Source reference: <URL>` line in **Why this hunt matters**.
Industry guides put each displayed claim URL in a separate `Target mapping reference: <URL>` line in
**Groups known to target this sector**, with group and source labels kept as prose. The whole remainder
must be one approved URL; semicolons or nested labels cannot create another source field. Source URLs
are normalized only for whitespace, never processed as Markdown prose or silently clipped at 250
characters. Shared guide bounds add the complete shortening marker when needed. The five-group and
three-citation-per-group caps, selected claim order and full contributor-label aggregation remain.

Bounding adds a complete, visible ` [text shortened]` suffix within each clipped line's budget. Such
lines receive neither source nor authored-identifier exceptions, including after the service and
exporter both apply bounds. If the remainder cannot fit original text plus the whole notice, the line
is omitted; a fragment of at most one notice-length can remain unused. The 40,000-character hard cap,
protected source/evidence rows, whole query bytes and repeated-bound idempotence stay in force. The
combined maximum fixture now uses 39,996 characters because its last four characters cannot fit the
notice; its former exact-fill assertion intentionally changes to test this tightly bounded remainder.

The reference URL must use HTTP or HTTPS, an exact reviewed ASCII host and the corresponding default
port or no explicit port. Credentials, Unicode or percent-encoded hosts, suffix lookalikes, backslashes,
malformed URLs, trailing-dot hosts and other ports do not qualify. No network resolution or request
occurs. Host approval concerns copyable reference formatting; it does not verify the content or safety
of every path, redirect, publication date or query on that website.

The finite host set is `REFERENCE_HOSTS` in `hunt_guide_render.py`. It covers ATT&CK, CISA and the explicit
publisher/documentation hosts listed in [the guide source policy](../HUNT_GUIDE_SOURCES.md#copyable-references).
It has no suffix wildcard. Shared archives/hosting, news sites and unlisted publishers remain defanged,
including `web.archive.org`, `github.com`, `medium.com` and `storage.googleapis.com`. Future additions
require a reviewed change; this feature does not grant an egress permission or fetch a source.

Markdown renders eligible references as literal inline code, so copying the rendered URL retains its
original dots, underscores, query fields and fragment. Existing inline code uses a delimiter longer
than every embedded backtick run and does not backslash-escape its content. HTML metacharacters remain
literal code text. Arbitrary code spans still defang network indicators; backticks are no exemption.
The renderer also checks the complete reconstructed visible line. If formatting boundaries would hide
an indicator from separate token checks, the whole line renders as safely defanged plain text instead.

Technical identifiers get a narrowly separate rule: only an exact, complete line of the reviewed
static template instructions or Security Onion workflow can identify literal field names. Those lines
are recognized in the expected query/workflow section and render field identifiers as code. Catalog or
report prose cannot acquire that role by containing a matching token or prefix. PDF uses the same text
decisions, preserving approved reference/field text while retaining evidence defanging.

## Boundaries and validation

No DTO, JSON shape, service selection, query bytes, handling label, permission, source-link write,
network path, dependency or migration changes. Previews remain plain text; actual downloads use the
shared renderer after bounds and current-access checks. Shortened lines expose their notice in the
existing section text, including JSON and preview. Sector source fields are separate section lines.
The global indicator/product exporters are unchanged. No telemetry search, rule execution or model
content is introduced.

Regressions first fail on the prior renderer, then check real Markdown parser output and PDF text.
Cases cover source/title separation, exact authorities, credentials, malformed/spoofed/shared hosts,
literal underscores, dotted fields, brackets, HTML characters, embedded backticks and code-span IOCs,
including indicators split across adjacent formatting spans. Real authenticated API and workspace
downloads preserve reference text, static query bytes and current TLP filtering. Inspect exported PDF
pages, including every query block, alongside existing PDF tests.
Boundary regressions also cover nested source labels inside an accepted report URL, both global and
per-line clipping at a false title citation, tiny unused remainders and clipped authored-line lookalikes.
Document and industry cases check whole-URL fields, hostile label fragments, long URLs, citation caps
and label aggregation from groups omitted by the display cap.
