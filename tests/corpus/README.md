# Extraction corpus, phase 1

`extraction.json` contains **279 labelled entries**, including two full synthetic reports. This is a regression
corpus, not a random sample of the threat-reporting landscape. An entry may be one metadata row, one syntax
case, or a full report. Related entries share sources and formats; 279 entries do not mean 279 independent
reports. Extracting an indicator does not label it malicious.

## Composition

| Set | Entries | Purpose |
| --- | ---: | --- |
| Original corpus | 39 | The original 36 synthetic fixtures (including two reports) and three CISA/FBI snippets |
| New published excerpts | 125 | 116 NCSC PDF metadata/indicator excerpts and nine CISA-authored CHIRP hash lines |
| New constructed cases | 115 | Reserved infrastructure, defanging, table/line wrapping, invalid tokens, versions and non-English context |

The original set remains identifiable as `cohort: original-39`. Both its previous defects have direct
regression entries and tests. All ten existing indicator kinds appear. Negative entries deliberately have
`expected: []`; they check that the extractor does not invent an indicator.

## Provenance and licences

Every entry has these fields:

| Field | Meaning |
| --- | --- |
| `source` | Author, URL and source type; published excerpts also identify a page or pinned file/line |
| `licence` | Licence identifier, its URL, attribution and the explicit reuse basis where needed |
| `labelling-notes` | Why the expected pairs are correct, including transformations and exclusions |
| `cohort` | `original-39`, `published` or `constructed`; the last is never presented as quoted research |

### NCSC: OGL v3.0

The [NCSC malware-analysis report directory](https://www.ncsc.gov.uk/section/keep-up-to-date/malware-analysis-reports)
expressly covers reports, detection rules and STIX under the
[Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/),
except where stated otherwise. We checked the directory's reuse statement and each selected report's
Crown-copyright attribution. The corpus copies only NCSC's hash metadata and three indicator strings, not
logos, third-party illustrations, vendor prose or attribution claims. Terms were checked on 8 December 2026.

**Contains public sector information licensed under the Open Government Licence v3.0. Source: UK National
Cyber Security Centre, Crown copyright.** Individual entries identify the source and page.

| Report | Source |
| --- | --- |
| UMBRELLA STAND | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/ncsc-mar-umbrella_stand.pdf) |
| DAMASCENED PEACOCK | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/ncsc-mar-damascened-peacock.pdf) |
| Pygmy Goat | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/ncsc-mar-pygmy-goat.pdf) |
| Infamous Chisel | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/NCSC-MAR-Infamous-Chisel.pdf) |
| COLDSTEEL | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/NCSC-MAR-Cold-Steel.pdf) |
| Busy Buzzard | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/NCSC-MAR-Busy-Buzzard.pdf) |
| Cyclops Blink | [PDF](https://www.ncsc.gov.uk/sites/default/files/documents/NCSC-MAR-Cyclops-Blink.pdf) |

The inputs preserve the selected PDF text-layer row, including its algorithm label. The expected algorithm
comes from that label, and its complete hexadecimal length is checked independently. Duplicate identical
excerpts are omitted. Metadata excerpts are hash-heavy; that is a limitation, not evidence that all report
formats are covered. PDF binary parsing is tested separately by the existing sandboxed-import suite.

### CISA: CC0 and retained government excerpts

The new CISA entries are hash lines from `cisa_teardrop.yaml` and `cisa_solarfire.yaml` in
[CHIRP at revision ae532f6](https://github.com/cisagov/CHIRP/tree/ae532f6b86f007bac82ca40bab25a48dbf64b3ce).
The files identify CISA Code & Media Analysis as their author. The repository has an explicit
[CC0-1.0 licence](https://github.com/cisagov/CHIRP/blob/ae532f6b86f007bac82ca40bab25a48dbf64b3ce/LICENSE).
Only metadata strings are copied. No YARA rule is evaluated or included as executable content.

The three original excerpts identify CISA/FBI as government authors and retain their advisory/page links.
Their reuse basis is [17 U.S.C. 105](https://www.copyright.gov/title17/92chap1.html#105), which excludes U.S.
federal government works from U.S. copyright protection. The selection does not extend that claim to all
content on government websites or to quoted third-party material.

### Original fixtures: MIT

Constructed fixtures and the two notional reports are original Insight test material under the repository's
[MIT licence](../../LICENSE). They test complete syntax and reserved infrastructure. Their expected pairs
were written independently; corpus assembly does not call the extractor to invent its own ground truth.
No vendor, CERT-EU or other source with unconfirmed reuse terms has been added.

## Reading the measurements

Run `python scripts/benchmark_extraction.py`. It prints per-kind precision, recall, TP/FP/FN counts and 95%
Wilson score intervals, and compares them with the committed baseline. A correctly found value counts once
per kind and entry, even if it occurs several times in that entry. Precision divides correct findings by all
findings; recall divides correct findings by all expected values. A kind with no observations has no interval.

On this fixed corpus, `regex-v6` finds all 323 expected decisions with no false positives. That gives 100%
observed precision/recall, with an overall 95% Wilson interval of 98.8%–100%. Each kind has its own interval:
SHA-512 has only four decisions, so its interval is 51.0%–100%. Related excerpts and format variants are not
independent samples; these intervals describe this corpus and do not establish accuracy on unseen reports.

The original 39 entries also score 100% precision/recall after the fixes. They are tested separately to avoid
diluting their failures by adding easy cases. Every entry now has an exact-label test, alongside the unchanged
one-percentage-point benchmark gate and corpus fingerprint check. Changing an input or expected label still
requires a deliberate reviewed baseline update. `benchmarks/extraction-report.md` is the committed report.

## Adding an entry

1. Confirm reuse terms at the primary source; leave uncertain sources out. Record the source, licence and
   required attribution. For adapted fixtures, explain the transformation and keep them marked constructed.
2. Write expected `(kind, canonical value)` pairs from the source and documented extraction contract, without
   copying the extractor's output. Include negative cases, and retain exact original evidence.
3. Add a `Regression:` test for a defect. Run the corpus tests and benchmark before changing the baseline.
4. Review every new miss or false positive, then update the baseline only for an intentional reviewed change.
