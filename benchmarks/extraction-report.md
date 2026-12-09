## Extraction quality

| kind | TP | FP | FN | precision | 95% interval | recall | 95% interval |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| cidr | 10 | 0 | 0 | 100.0% | 72.2%–100.0% | 100.0% | 72.2%–100.0% |
| cve | 16 | 0 | 0 | 100.0% | 80.6%–100.0% | 100.0% | 80.6%–100.0% |
| domain | 55 | 0 | 0 | 100.0% | 93.5%–100.0% | 100.0% | 93.5%–100.0% |
| email | 17 | 0 | 0 | 100.0% | 81.6%–100.0% | 100.0% | 81.6%–100.0% |
| ip | 40 | 0 | 0 | 100.0% | 91.2%–100.0% | 100.0% | 91.2%–100.0% |
| md5 | 51 | 0 | 0 | 100.0% | 93.0%–100.0% | 100.0% | 93.0%–100.0% |
| sha1 | 46 | 0 | 0 | 100.0% | 92.3%–100.0% | 100.0% | 92.3%–100.0% |
| sha256 | 49 | 0 | 0 | 100.0% | 92.7%–100.0% | 100.0% | 92.7%–100.0% |
| sha512 | 4 | 0 | 0 | 100.0% | 51.0%–100.0% | 100.0% | 51.0%–100.0% |
| url | 35 | 0 | 0 | 100.0% | 90.1%–100.0% | 100.0% | 90.1%–100.0% |
| overall | 323 | 0 | 0 | 100.0% | 98.8%–100.0% | 100.0% | 98.8%–100.0% |

TP = correctly found; FP = false positives; FN = missed. Intervals are two-sided 95% Wilson score intervals over indicator decisions (precision: TP + FP; recall: TP + FN).
Related excerpts and constructed variants are not independent reports. These descriptive intervals are not a claim about performance on unseen reports. A zero denominator retains the existing gate score of 100%, but has no interval.

**Regressions:** none

<details><summary>Missed indicators</summary>


</details>
<details><summary>False positives</summary>


</details>