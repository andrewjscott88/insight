# ADR 0052: A separate weekly threat-landscape synthesis

Status: Accepted

## Context

Daily and weekly digests had different time windows but shared the same lead-selection algorithm. When
one recent technical article ranked first in both windows, both headlines and summaries repeated it.
The weekly product needs to explain the broader reporting picture while retaining specific source links.

## Decision

Daily editions retain the specific 24-hour lead and `technical-stories-v1` policy. New weekly editions use
`weekly-synthesis-v1` and synthesize the full eligible seven-day set through the pure `digest_weekly.py`
module. The headline, overview and review question come from that synthesis, not from the first detail
story. The same subject can appear in both cadences when supported; headlines are never rotated just to
make them different.

An optional, defaulted `Digest.weekly_synthesis` holds up to three bounded topics, a method note and a
comparison note. Each topic records its distinct report count, publisher-family count, conservative
origin count, reporting breadth, supported comparison, fixed explanatory text, practical check and up to
five example report references. Every counted contributor, including unshown reports and baseline
evidence, remains part of the digest's TLP boundary.

Topic membership comes from affirmative, reviewed technical-summary rules and supported structured facts.
Titles alone, speculative methods, negations and journalism cannot establish a technical behavior.
Matching report titles or links are deduplicated; shared publishers are grouped conservatively. A topic
may be labelled recurring only when at least two grouped origins support it. This describes repeated
reporting, not repeated attacks, independent confirmation or a common campaign. Sparse evidence produces
limited-evidence wording rather than invented patterns.

Week-to-week direction requires a complete prior equal window, adequate history and comparable publisher
coverage, with multiple origins and healthy collection checks. The first eligible timestamp is checked
directly so rounded history cannot turn a partial week into a full baseline. When these conditions fail,
the digest explains the gap and makes no directional claim. Even a supported change describes the
collected reporting, not global attack frequency. Missing publication dates remain explicit; collection
dates are never presented as incident dates. KEV exploitation facts and dated EPSS forecasts remain
separate context. Each report has one primary topic in the weekly synthesis. New weekly editions omit
the older theme-comparison panel, so its looser baseline rules cannot contradict the guarded synthesis.

The weekly page presents the synthesis and local checks first. Full selected-report stories remain in an
expandable section below; sources and collection health remain accessible. Daily presentation stays
unchanged. All wording is deterministic and reviewed: no runtime language model, new outbound access,
dependency, detection execution or schema change is introduced.

## Compatibility and validation

Earlier snapshots default the new field to `None` and retain their original saved view. Reading an
archive never rewrites or reclassifies it. New publication uses the existing immutable-edition service;
refresh frequency and collection prerequisites remain unchanged. Public previews and reads create no
audit events or other writes, and each linked report rechecks access when opened.

Regression tests cover shared daily/weekly leads, full-week contributions beyond selected detail cards,
sparse evidence, duplicate coverage, source exclusions, negation, incomplete and mismatched baselines,
input order, bounded DTOs, TLP changes, immutable archives and the weekly UI's evidence links. The
[review guide](../REVIEW_GUIDE.md) maps this feature and the related workspace changes for independent review.
