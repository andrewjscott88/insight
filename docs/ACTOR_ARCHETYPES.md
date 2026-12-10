# Actor archetypes as sourced data (R05)

Insight ships a reviewed, non-exhaustive mapping for all **178** groups in its bundled ATT&CK 20.1
catalog. Each stable group ID has **one to three** operational tags, with an evidence note and a
section-specific public reference for each tag. The mapping supplies the R01 coverage buckets and
partial R02 documentation-score buckets. It does not select playbooks, attribute local activity,
verify a query or supply missing query provenance.

The editable source is [actor_archetypes.json](../src/insight/data/actor_archetypes.json).
Its schema is `insight-actor-archetypes-1`, and its initial editorial version is
`actor-archetypes-1`, reviewed on 2026-12-09. The file identifies the pinned upstream ATT&CK source
and the exact bundled `actors.json` digest. These are **Insight's editorial labels**, not native
MITRE classifications. A reference records why a label was assigned; it is not a guarantee that
public reporting is complete or correct. Source qualifications such as *suspected*, *assessed* and
*may be financially motivated* remain qualifications.

## What the tags mean

Tags describe supported operational patterns and may overlap. A missing tag does not show that an
actor lacks that capability. Group names, presumed nationality, report keywords and shared aliases
do not supply a tag. Overlapping actor names do not cause labels to move between ATT&CK IDs.

| Tag | Evidence needed | Current groups |
| --- | --- | ---: |
| `ecrime` | Source-reported cybercriminal operations, financial theft, fraud, paid criminal access, resale, resource theft or extortion. Ransomware alone does not establish a financial motive. | 49 |
| `ransomware` | Reported operation or deployment of ransomware. This does not establish profit, successful encryption or query verification. | 18 |
| `identity-cloud` | Account/identity takeover, credential-led collection, or abuse of cloud control planes or workloads as an operational focus. Identity and cloud are alternatives; incidental password use is insufficient. | 10 |
| `endpoint-apt` | Source-described espionage, targeted surveillance, APT activity or an explicit military/intelligence link, plus documented host activity. The tag retains source uncertainty and makes no new attribution claim. | 66 |
| `endpoint-intrusion` | Direct host execution, persistence, collection or implant evidence, without assigning an APT, state or espionage motive. It is an explicit sourced tag, never an automatic fallback. | 51 |
| `edge-network` | Compromise or manipulation of network appliances, edge infrastructure, hypervisors or DNS infrastructure. A telecom victim or a VPN login alone is insufficient. | 7 |
| `ics` | Manipulation of industrial control/safety systems or use of purpose-built ICS malware. An industrial sector or a possible future OT objective alone is insufficient. | 2 |
| `hacktivist` | Publicly declared political or ideological disruption/leaking operations. This does not establish independent activist identity or exclude a state nexus. | 1 |
| `mobile` | Reported mobile-device implant or malware operations. SIM swapping, targeting a carrier or a software family's Android port alone is insufficient. | 4 |

This is an explicit nine-tag extension of issue #160's original eight-tag taxonomy. The original
eight tags do not justify assigning an APT motive to every host intrusion. `endpoint-intrusion`
supplies that narrower operational category. For example, Moafee's entry cites
its ATT&CK relationship to PoisonIvy, and NEODYMIUM's cites Wingbird. Neither receives an APT label
by inference from its name or another group's reputation. See the individual references in the data
and [ADR 0060](adr/0060-sourced-actor-archetypes.md).

## Reviewed distinctions

| Group | Tags | Source and reason |
| --- | --- | --- |
| FIN7 (`G0046`) | `ecrime`, `ransomware` | [ATT&CK](https://attack.mitre.org/groups/G0046/) describes financial motivation, point-of-sale malware and later ransomware operations. |
| Scattered Spider (`G1015`) | `ecrime`, `identity-cloud` | [CISA and partners, AA23-320A](https://www.cisa.gov/sites/default/files/2025-07/aa23-320a-scattered-spider_1.pdf) documents extortion, help-desk resets, MFA changes and SSO takeover. The tags are non-exhaustive. |
| Akira (`G1024`) | `ecrime`, `ransomware` | [ATT&CK](https://attack.mitre.org/groups/G1024/) describes double extortion and ransomware operations. |
| APT29 (`G0016`) | `endpoint-apt`, `identity-cloud` | [ATT&CK](https://attack.mitre.org/groups/G0016/) supplies the intelligence-service context, host activity and direct cloud/account procedures. |
| Volt Typhoon (`G1017`) | `edge-network` | [CISA and partners, AA24-038A](https://www.cisa.gov/sites/default/files/2024-03/aa24-038a_csa_prc_state_sponsored_actors_compromise_us_critical_infrastructure_3.pdf) documents network-appliance exploitation and compromised routers. The tag does not turn an intended OT objective into an ICS procedure. |
| Salt Typhoon (`G1045`) | `edge-network` | [ATT&CK](https://attack.mitre.org/groups/G1045/) describes network-infrastructure and edge-device compromise. |
| Sandworm (`G0034`) | `ics` | [ATT&CK](https://attack.mitre.org/groups/G0034/) records campaigns against Ukrainian electrical control systems. This reference does not import campaign techniques into the actor's direct enterprise technique set. |
| TEMP.Veles (`G0088`) | `ics` | [ATT&CK](https://attack.mitre.org/groups/G0088/) describes TRITON use against industrial safety systems. Its bundled direct enterprise technique count remains zero. |
| LAPSUS$ (`G1004`) | `ecrime`, `identity-cloud` | [Microsoft's DEV-0537 investigation](https://www.microsoft.com/en-us/security/blog/2022/03/22/dev-0537-criminal-actor-targeting-organizations-for-data-exfiltration-and-destruction/) documents credential-led extortion and cloud-tenant takeover. Extortion without ransomware does not earn a ransomware tag. |

## How labels reach the library

`actor_archetypes.py` reads the packaged JSON once and validates its structure. `threat_library.py`
adds the corresponding immutable label records to each `Group.archetypes`, using the **exact ATT&CK
ID only**. Both bundled and synced full-library editions use this supplemental mapping. A synced
library never overrides packaged labels: known IDs retain the mapping's separately dated source
evidence, and new IDs stay unclassified until a reviewed mapping update. Editing a
group's display name, alias, report text, inline JSON fields or description cannot classify it.

New or unmapped IDs have an empty label tuple. The census places those actor rows in
`unclassified_no_mapping`; it never assigns an inferred endpoint or other fallback. All current
178 bundled groups are mapped, so that bucket currently contains zero actors. Non-actor guide kinds
have no actor tags and are explicitly excluded from archetype summaries.

The file contains public catalog facts and references. Loading it makes no network request. References
are not treated as connector destinations. There is no application route, database migration, new
runtime configuration, report scan or query execution in this feature. Existing TLP reads and guide
selection stay unchanged. Library reload clears the mapping cache as well as the library cache.

## Census contract and aggregation

Run the complete offline census after installing the development dependencies:

```sh
python scripts/measure_hunt_guides.py --output guide-census.json
```

`insight-guide-census-3` adds each row's `archetypes`, `archetype_evidence` and `archetype_status`, plus
the mapping version, digest, source metadata and taxonomy under `catalog.archetypes`.
`archetype_status` is `curated_static`, `unclassified_no_mapping` or `not_applicable`.

The two aggregate views answer different questions:

| View | Weighting and denominator |
| --- | --- |
| `archetype_summary.by_dataset.*.by_archetype` | R01 totals for built actor guides: playbooks, examples, languages and available/shown/covered **actor-item pairs**. A technique shared by two actors counts as two actor-technique pairs. The IDs in `actor_ids` make membership reviewable. Missing subjects count separately and add no measurements. |
| `quality_summary.by_dataset.*.by_archetype` | Equal weight per built actor guide in the bucket, using the existing partial R02 policy. Means are macro-averages of guide scores, not weighted by technique or query counts. Missing subjects never become zero-score guides; no built guides means null means and extrema. |

Both views keep empty and synthetic seeded databases separate. Each actor appears once per explicit
tag; the initial mapping has **208 memberships across 178 actors**. Bucket totals are therefore
**not additive**. Use the per-kind actor totals for the population size. Do not divide by all 178
actors when interpreting a particular tag's mean or coverage. An available count of zero does not
produce a successful coverage percentage; coverage ratios require a nonzero denominator.

The score policy stays `guide-quality-documentation-1`, with weights 30/20/15/15/10/10. Relevance,
verification and freshness still earn zero with unavailable-evidence reasons. The attainable maximum
remains **55/100**. A source-backed actor label does not establish that a particular query applies,
has been tested or is fresh. Silver/gold counts remain null and no query is run. **R02 remains
incomplete** for structured query provenance; R03's quality threshold is separate.

### Worked grouped baseline

These values were computed with `guide-census-fixture-1`, `actor-archetypes-1`, the bundled ATT&CK
20.1 catalog and fixed time `2026-12-04T12:00:00+00:00`. They describe the current synthetic census,
not live tenant coverage or threat-actor prevalence. The grouped values were rechecked after R09 context,
R10 catalog-source display and R13's explicitly software-derived planning leads for groups with no direct
techniques. Available actor-technique pairs include the methods supplied by that fallback; covered pairs
have an exact match in a printed playbook. Those counts do not turn software capabilities into direct
group evidence or establish query verification. The 178 actors and 208 overlapping tag memberships are
unchanged.

| Tag | Actors | Empty: actors with playbooks | Empty: covered / available actor-technique pairs | Empty: mean partial score |
| --- | ---: | ---: | ---: | ---: |
| `ecrime` | 49 | 34 | 74 / 1468 | 42.7551 |
| `ransomware` | 18 | 16 | 33 / 587 | 50.5555 |
| `identity-cloud` | 10 | 4 | 6 / 361 | 31 |
| `endpoint-apt` | 66 | 56 | 132 / 2223 | 48.9393 |
| `endpoint-intrusion` | 51 | 32 | 59 / 939 | 40.098 |
| `edge-network` | 7 | 6 | 14 / 310 | 49.2857 |
| `ics` | 2 | 2 | 4 / 101 | 55 |
| `hacktivist` | 1 | 0 | 0 / 12 | 15 |
| `mobile` | 4 | 3 | 5 / 60 | 45 |

The empty ICS bucket now averages 55 documentation points because TEMP.Veles gains the existing
software-derived Windows starter alongside Sandworm's examples. Its industrial-safety family gap and
missing ICS techniques remain; this score does not measure coverage of the operations named by the tag.

The seeded fixture deliberately attaches the same synthetic report's methods to every actor. It makes
all 178 seeded actor guides earn 55 documentation points, including the small ICS and mobile buckets.
That is a property of the synthetic fixture and the presence-based policy, not proof that their queries
cover ICS, mobile or every labeled operation. The FIN7, Salt Typhoon and telecom
examples in [THREAT_HUNT.md](THREAT_HUNT.md#worked-census-examples) retain their uncapped coverage
denominators. Telecommunications is an industry subject and does not inherit actor tags.

**Compatibility:** version 2 used `unclassified_pending_r05` for all actor quality results. Version 3
replaces that placeholder with reviewed overlapping tags and the explicit unmapped bucket, and adds
the R01 grouped measurements. Existing per-guide R01 measurements and GQS calculations are unchanged.
Compare census format, fixture, catalog digest, mapping version/digest and score policy before comparing
artifacts. Old artifacts are not reclassified or backfilled.

## Editing and reviewing the data

1. Edit the static JSON in a reviewed repository change. Use the current ATT&CK group ID; the `name`
   field helps human review but is never a matching key. Read the cited group description/procedure or
   original investigation before assigning a tag. Preserve any uncertainty in that source.
2. Add one to three distinct tags defined in `taxonomy`. Each label needs a short evidence note and at
   least one HTTPS reference with a specific section. Keep the label narrow when evidence is limited.
   If no defined tag fits the supported facts, propose a defined operational tag instead of inferring a
   motive or copying labels from a similarly named group.
3. `techniques` and `software` are optional, bounded direct relationship witnesses. They must exist on
   that exact group in the bundled snapshot. A campaign technique or a tool's full capability list must
   not be promoted to a direct actor relationship. These witnesses do not change guide selection.
4. Update the editorial version, review date and relevant source digests when changing assignments or
   meanings. Review the diff, affected examples and overlap counts. A review date is a curation date;
   it is not a query-verification date or last-known actor activity.
5. Run the curation, aggregation and library tests, then the full census. Rebuild/install the reviewed
   package and restart to use changed packaged data. Threat-library sync does not overwrite this file.

```sh
python -m pytest tests/unit/test_actor_archetypes.py tests/unit/test_threat_library.py \
  tests/quality/test_guide_archetypes.py tests/quality/test_guide_quality.py \
  tests/quality/test_guide_census.py
```

Validation rejects duplicate group IDs, repeated/undefined tags, more than three tags, missing citations,
invalid evidence IDs, malformed source digests and duplicate JSON keys. Tests cover every bundled group
and direct witness, verify meaningful counterexamples, check immutable exact-ID enrichment, and exercise
overlapping counts, unmapped groups, absent subjects and separate datasets. They cannot establish the
truth of external reporting; source review remains an editorial responsibility.
