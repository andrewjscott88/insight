# ADR 0084: Precision-first guide indicators and daily report-age guidance

Status: Accepted

## Context

R22 applies ADR 0007's preference for a missed indicator over a wrong one to generated hunt guides.
The shared actor sweep already required accepted observations and removed warning-listed values,
benign verdicts and expired verdicts. It did not distinguish an accepted mention in a publisher's
explicit unrelated-IP list from a positive indicator. Common vendor URL paths also remained eligible
under the deliberately narrower blocklist warning policy. Neither issue should become an instruction
to search for a value merely because its text was extracted correctly.

ADR 0033 defines report age decay and source overrides. The report model stores when a report was
added; it does not store publisher-observed activity dates. The existing sweep fields `first_seen`
and `last_seen` mean report ingestion, not activity or local telemetry observations. R15 hashes guide
content and R40 compares saved semantic members, so adding a live age factor also needs a stable clock
and an explicit historical comparison policy.

## Decision

### Current, visible, accepted contributions

Keep `services.threat_guides.sweep_list` as the common selector for actor sweeps and hunt guides.
Treat caller `ReportRef` objects as selection hints. Reload scalar report metadata, currentness and
TLP before using it, preserving any stricter association label on the original reference. Both the
source and accepted-observation queries require current, visible documents. A source that has become
hidden or superseded contributes nothing to the sweep.

Load each of at most 200 selected report bodies once, separately from the observation query. Derive
canonical exclusion identities and original-offset spans once per report. Accepted observations then
use their saved offsets and canonical identities without joining or rereading whole bodies per row.
Source bodies and exclusion prose never enter the guide. The existing 5,000-row sweep and hunt guide's
20-report/100-indicator limits remain.

Guide assembly performs a final scalar check of its bounded report references. If source metadata
changed, a source disappeared, or its current TLP is stricter than the reference, refuse the build
with the existing missing-source behavior. Hunt reports must also remain current. This conservative
refusal prevents an exclusion-only report from leaving a stale, lower guide/report label when no
indicator survives to carry its current TLP. Existing actor guides may still list historical linked
reports, while those historical reports contribute no current sweep observations. No caller lists
or unrelated ORM objects are mutated. Visible verdicts that exclude rows still contribute to both
guide labels, even when they leave an empty sweep.

### Explicit source exclusions and reference values

The deterministic grammar recognises reference sections (`References`, `Sources`, `Further reading`
and `Reference links`) and explicit negative indicator headings such as `Unrelated IPs`,
`Excluded IP addresses`, and structurally marked `IP addresses not associated with this campaign`.
Negative list introductions such as `The following IP addresses are not related to this activity`
start the same scope. Markdown headings and colon headings mark section boundaries. Common plain
positive headings, including `Indicators of compromise`, also end an exclusion section. Inline
negative clauses without a list introduction cover their line only. Blank lines and multiline lists
retain the active section. This is a bounded grammar, not general understanding of publisher prose.

Every matching occurrence in a report contributes source context, even when that particular
observation is unreviewed or rejected. An explicit negative occurrence removes that canonical value's
entire contribution from the same report; accepting another occurrence cannot restore it. An
independent positive report can still supply the value. Hidden report text is never loaded, so a
private exclusion cannot alter a lower-TLP guide.

Guide-specific host checks supplement the existing warning flags. Domains and URL hosts are excluded
when they are documentation/reserved/common-benign values, fixed guide reference hosts, or the report's
own source host or its subdomain. Parsing uses actual hostnames, not URL user information or ambiguous
suffix matches. Malformed or hostless URLs fail closed. The shared extraction and blocklist URL policy
are unchanged; a blocklist may still judge a precise vendor path under its existing rules.

### Honest dates and a stable age factor

Preserve the existing `first_seen`/`last_seen` values and label them **dates added** in prose. The activity
window is explicitly **unknown**. Add `date_basis: report_added` and null `observed_first_seen` and
`observed_last_seen` to sweep metadata. Neither source publication time nor local telemetry time is
inferred. Existing sightings and the full confidence calculation are separate.

For each retained visible report, compute `age_days` from UTC calendar dates, clamped to zero for a
future added date. Its age weight is `0.5 ** (age_days / half_life_days)`. Reuse ADR 0033 defaults: IPs
30 days, URLs 60 days, domains 90 days; file hashes do not decay. A source's stored half-life overrides
the default only for an ageing kind. Query source ratings only for names of visible contributing
reports. Source reliability grades and report credibility are not part of this factor.

Use the strongest report weight, then fewer age days, then the stable report ID to break ties.
The chosen report's ID and half-life stay with the result. Round the exposed factor to six decimal
places. `age_as_of` is the UTC date, so an unchanged guide is stable within a day and changes when the
next day's age facts differ. This does not change the continuous-time confidence score in ADR 0033.

At one half-life or older (`age_days >= half_life_days`), mark an otherwise eligible indicator
`stale: true`, `recommended_use: retro_hunt_only`, and print **Retro-hunt only; check past logs.**
Younger values say **Review before use.** Invalid/missing added dates have no age credit and are
retro-only. Hashes with valid dates retain weight 1 and no age-based stale flag, even when their source
has an override. Neither state proves harmfulness, recent activity, attribution or local availability.
Existing benign/expiry exclusions remain: the actor sweep keeps explicit-expiry-only semantics,
and the hunt builder also applies the existing verdict default lifetimes. R22 does not resurrect an
expired verdict as a retro-hunt recommendation.

### Complete guidance, compatibility and history

Each hunt indicator line includes its accepted review state, verdict, report-added window, unknown
activity window, age factor, half-life, chosen report and its age, evaluation day, use guidance and
report IDs. If an exact value
cannot fit with this context inside 1,200 characters, print an explicit source-report placeholder
instead of a misleading value fragment. The separate sweep export retains the exact value. The
40,000-character narrative bound keeps or omits indicator lines whole; the existing size notice marks
omission. The selection-cap notice appears first and says size limits may show fewer complete rows.
Query blocks retain their existing independent whole-query bounds and coverage rules.
Old in-memory `SweepEntry` values with no age object are explicitly unassessed.

Hunt-guide version 1 keeps its previous top-level and nested field shapes; version 2 gets updated
indicator prose without new schema fields. Existing version 2 input defaults remain valid.
The separate `insight-sweep-v1` projection, also nested in the actor threat guide, gains additive
metadata. Its existing fields retain their meanings, and CSV keeps its first nine columns in order,
appending `age_as_of`, `age_days`, `half_life_days`, `age_weight`, `age_report_id`, `stale`,
`recommended_use`, `date_basis`, `observed_first_seen` and `observed_last_seen`. Null values are empty
CSV cells. Clients should select columns by header and tolerate additive JSON keys.

Freshness prose participates in current guide hashes, while complete structured sweep facts feed
new R40 indicator member digests. An age or source-policy change can therefore add and remove the same
member ID with different digests. Earlier captures remain immutable with their original digest
projection; the first comparison against a new capture can reflect this richer representation.
Preview expiry remains one hour and independent of a content change. Daily quantization removes
second-by-second age churn without permitting a changed or expired preview to authorize a download.

## Validation and boundaries

Regressions cover accepted-only selection, documentation IPs including `203.0.113.77`, domain/URL
reference hosts, negative-list spellings and section boundaries, repeated contradictory mentions,
unreviewed/rejected source context, hidden sources and overrides, current metadata/TLP/supersession,
exact half-life boundaries, strongest-support ties, hash non-decay, unknown dates, source overrides,
same-day identity, daily/hash preconditions, saved diffs and immutable captures. API checks use real
middleware for JSON/Markdown/PDF, the additive sweep exports and version 1 shapes. Workspace checks
show date/age guidance and refuse downloads after the daily transition. Long-value and near-budget
regressions retain complete warnings, fixed query text and actual coverage counts.

No dependency, route, permission, database migration, model call, external request, telemetry search,
rule execution, validation tier or attribution claim is introduced. Arbitrary natural-language
exclusions and unstored activity windows remain unsupported and are not guessed. Existing full CI,
milestone, SQLite/PostgreSQL, architecture and security gates remain required before merge.
