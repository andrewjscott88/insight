# ADR 0056: Explicit hash continuations and an attributed extraction corpus

Status: Accepted

## Context

RM-07 extends ADR 0007's precision-first rule. The original 39-entry corpus exposed one SHA-256 miss and
two false MD5 values in the SALT MERIDIAN report. Its hash spans a Markdown table row labelled
`SHA-256 (wrapped)` and a following row with an empty type cell. A bare pair of 32-digit lines is ambiguous,
but that explicit table structure is evidence of one hash. ASCII regular-expression word boundaries also
accepted complete-looking MD5 pieces next to invisible or non-ASCII word characters in a longer token.

The small corpus did not support a broad accuracy claim. Expansion needs verifiable reuse terms and labels
written independently of the extractor, including negative cases. Related excerpts and constructed variants
must not be described as independent reports.

## Decision

### Hash boundaries

`regex-v6` applies the existing Unicode fragment predicate to standalone and line-wrapped hash candidates.
It drops a candidate attached to a non-ASCII word character, combining mark or supported invisible character.
It does not strip an uncertain separator and guess a hash, or emit independent shorter pieces.

A bounded Markdown grammar recognizes a hash label (`MD5`, `SHA-1`, `SHA-256` or `SHA-512`) followed by
`(wrapped)`, one hex cell, a bounded note cell, and the next row's empty type cell followed by its hex cell.
The joined length must agree with the declared algorithm. A malformed declared digest is masked from the
shorter-hash pass. Ordinary unlabelled MD5 lists and table records remain independent. Plain uneven line wraps
keep their existing treatment.

The evidence span includes the original table delimiters and note. The same bounded raw-span grammar in
canonicalisation guarantees `canonical(kind, text[start:end]) == value`. No offsets are reconstructed from
normalised text. Existing observations retain their old extractor version and evidence; only new ingestion
and revisions use `regex-v6`. There is no migration or automatic rewrite of stored observations.

### Corpus and reuse

The corpus has 279 entries: the original 39, 125 new published excerpts, and 115 explicitly constructed
format/adversarial fixtures. These are entries, not 279 reports. Every entry has `source`, `licence` and
`labelling-notes`; the `cohort` field keeps the original set identifiable.

- NCSC metadata and indicator excerpts come from seven malware-analysis PDFs. The NCSC malware-report
  directory explicitly licenses its reports, rules and STIX under OGL v3.0 except stated third-party material.
  Each selected excerpt identifies its report and page. Crown attribution and the licence link are retained.
  Logos, illustrations, third-party quoted prose and material with unclear terms are excluded.
- The new CISA excerpts are only hash metadata in CISA-authored CHIRP YARA rules, pinned to commit
  `ae532f6b86f007bac82ca40bab25a48dbf64b3ce`, whose repository licence is CC0-1.0. No rule runs.
- The three original CISA/FBI advisory snippets retain their government authorship, source/page and
  U.S. federal-work reuse basis under 17 U.S.C. 105.
- Original Insight fixtures retain the project's MIT licence. They use reserved names/addresses and make
  no claim to be verbatim advisories. No source with unconfirmed reuse terms is added.

Kinds in published metadata provide independent hash labels; standard complete lengths are checked before
inclusion. Other labels are explicit expected pairs, not output captured from the extractor. Defanging,
Markdown tables, PDF text layers, split hashes, versions, non-English context and negative syntax cases are
covered. Empty label lists are intentional negatives.

### Measurement and gate

The benchmark keeps its existing distinct `(kind, value)` decision count per entry, rounded scores,
corpus-content fingerprint and one-percentage-point regression tolerance. The new baseline is recorded only
after checking the unchanged original 39 independently: both precision and recall become 100% on that set.
All 279 entries also have exact-label tests, so adding easy fixtures cannot hide a future error in an old one.

The CLI and CI reports add TP/FP/FN counts and two-sided 95% Wilson score intervals, using only the Python
standard library. Precision uses `TP / (TP + FP)`; recall uses `TP / (TP + FN)`. A zero denominator retains
the historical gate score of 1.0 but displays no interval. The baseline schema and pass/fail rule are unchanged.

Intervals describe these labelled indicator decisions. Shared sources and related constructed variants are
correlated; the intervals are not population estimates for unseen reports. Small samples remain visibly
uncertain: SHA-512 has only four decisions and a much wider interval. Later corpus work should add independent
reports and more balanced samples before making general performance claims.

## Conservative choices and consequences

Ambiguous interrupted hashes are dropped, and only explicit labelled table continuations are joined. This
can miss unsupported layouts but does not fabricate an indicator. Sources without confirmed terms are left
out. The original corpus and all per-kind regression checks remain; no tolerance is increased. No new
dependency, service read, route, permission, table, worker, model call or multi-user feature is added.

## References

- [Corpus sources and labelling notes](../../tests/corpus/README.md)
- [NCSC malware reports and explicit reuse terms](https://www.ncsc.gov.uk/section/keep-up-to-date/malware-analysis-reports)
- [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/)
- [CISA CHIRP CC0 licence at the pinned revision](https://github.com/cisagov/CHIRP/blob/ae532f6b86f007bac82ca40bab25a48dbf64b3ce/LICENSE)
- [17 U.S.C. 105](https://www.copyright.gov/title17/92chap1.html#105)
- [NIST: confidence limits for a binomial proportion](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)
