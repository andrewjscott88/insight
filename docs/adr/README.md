# Architecture decision records

Short records of significant decisions: context, decision, consequences. New decisions get the next number;
superseded ones are marked, never deleted.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-alembic-migrations.md) | Alembic owns the schema; datetime columns deferred | Accepted |
| [0002](0002-login-delay-not-lockout.md) | Sign-in throttling by delay, not lockout | Accepted |
| [0003](0003-single-query-layer-and-ui-panels.md) | One query layer; UI split into panel modules | Accepted |
| [0004](0004-revisions-for-synced-items.md) | Publisher edits become revisions, never edits or duplicates | Accepted |
| [0005](0005-container-and-supply-chain.md) | Hardened container and hash-pinned supply chain | Accepted |
| [0006](0006-five-tier-pipeline.md) | Five-tier CI/CD; CD means publishing | Accepted |
| [0007](0007-extraction-precision-first.md) | Extraction: a wrong indicator is worse than a missed one | Accepted |
| [0008](0008-folded-search-text.md) | Search on a folded copy of the text | Accepted |
| [0009](0009-tlp-policy.md) | TLP: default AMBER; markings can only raise the label | Accepted |
| [0010](0010-known-defect-register.md) | Known defects as strict expected-failure tests | Accepted |
| [0011](0011-offsets-code-points-and-utf16.md) | Evidence offsets: code points, plus UTF-16 for JavaScript | Accepted |
| [0012](0012-single-api-key-and-rate-limits.md) | One API key, managed from the CLI; per-caller rate limits | Accepted; refined by 0053 |
| [0013](0013-instance-tlp-limit.md) | An instance TLP limit; TLP:RED refused by default | Accepted |
| [0014](0014-per-key-tlp-limit.md) | A TLP limit per API key, enforced in the service layer | Accepted |
| [0015](0015-totp-second-factor.md) | TOTP second factor for the operator, managed from the CLI | Accepted |
| [0016](0016-colour-themes-and-per-device-choice.md) | Light and dark themes from one set of tokens; per-device choice | Accepted |
| [0017](0017-readability-standard.md) | Readability: WCAG 2.2 AA, its reading-related AAA criteria and dyslexia guidance | Accepted |
| [0018](0018-opt-in-scheduled-syncs.md) | Opt-in scheduled syncs with an in-process job runner | Accepted |
| [0019](0019-attack-techniques.md) | MITRE ATT&CK techniques on reports, from the text and from analysts | Accepted |
| [0020](0020-threat-landscape.md) | A threat landscape counted from the reports, compared with the weeks before | Accepted |
| [0021](0021-threat-research-sources.md) | Threat-research sources, switched on by the operator, with per-publisher reuse rules | Accepted |
| [0022](0022-alerts.md) | Alerts on watch-term matches and new KEV entries, sent by the job runner | Accepted |
| [0023](0023-automatic-cve-lookups.md) | Automatic NVD and EPSS lookups, with one throttle per provider | Accepted |
| [0024](0024-prioritised-cves.md) | A prioritised CVE view, and a brief that uses KEV ransomware use, NVD CVSS and EPSS | Accepted |
| [0025](0025-threat-guides.md) | Industry threat profiles and actor threat guides from a sourced, pinned threat-group library | Accepted |
| [0026](0026-taxii-server.md) | A read-only TAXII 2.1 server over the STIX export, with stable objects | Accepted |
| [0027](0027-ranked-search-and-link-graph.md) | Ranked search and a link graph from what Insight already records | Accepted |
| [0028](0028-exploit-availability.md) | Exploit-availability context from reports and VulnCheck KEV, metadata only | Accepted |
| [0029](0029-cases.md) | Lightweight case management | Accepted |
| [0030](0030-postgres-timestamps-and-feed-cursors.md) | Native PostgreSQL timestamps and resumable OTX syncs | Accepted |
| [0031](0031-shodan.md) | Optional Shodan exposure context for reviewed IPs | Accepted |
| [0032](0032-intelligence-requirements.md) | Intelligence requirements and requests for information | Accepted |
| [0033](0033-confidence-and-source-reliability.md) | Confidence, source reliability and report credibility | Accepted |
| [0034](0034-hunt-packages.md) | Hunt packages over TAXII | Accepted |
| [0035](0035-sightings.md) | Sightings from hunt tools | Accepted; refined by 0053 |
| [0036](0036-intelligence-products.md) | Finished intelligence products | Accepted |
| [0037](0037-infrastructure-pivots.md) | Approved infrastructure pivots | Accepted |
| [0038](0038-adversary-library.md) | Adversary library imports | Accepted |
| [0039](0039-read-only-mcp.md) | Read-only MCP with API keys and per-key TLP ceilings | Accepted |
| [0040](0040-operator-defined-sources.md) | Operator-defined sources, handling labels and publisher reuse | Accepted |
| [0041](0041-guided-threat-hunt-workspace.md) | Plain-English intel brief and bounded, read-only threat hunt guides | Accepted |
| [0042](0042-mobile-and-ics-attack-catalogs.md) | Mobile and industrial-control ATT&CK catalogs | Accepted |
| [0043](0043-censys-platform-enrichment.md) | Approved private Censys Platform host context | Accepted |
| [0044](0044-sector-intel-briefs.md) | Sector-focused Intel Brief and a 30-day workspace default | Accepted |
| [0045](0045-sector-threat-hunt-guides.md) | Sector and industry hunt guides, downloads and draft packages | Accepted |
| [0046](0046-sso-sign-in-and-roles.md) | SSO sign-in, users and three fixed roles (TIP 3.4) | Accepted |
| [0047](0047-published-digests.md) | Daily and weekly public digest editions with opt-in calendars | Accepted |
| [0048](0048-public-hunt-guide-downloads.md) | PDF and Markdown downloads for every visible hunt guide | Accepted |
| [0049](0049-actionable-actor-hunts.md) | Evidence-backed actor playbooks and four-platform query examples | Accepted |
| [0050](0050-unified-investigate-workspace.md) | One Investigate workspace for report review and evidence exploration | Accepted |
| [0051](0051-technical-digest-stories.md) | Complete technical findings and local checks in digest stories | Accepted |
| [0052](0052-weekly-landscape-synthesis.md) | Separate synthesis of the full week's technical reporting | Accepted |
| [0053](0053-scoped-api-keys.md) | Named scoped keys, source restrictions and bounded rotation overlap | Accepted |
| [0054](0054-content-security-policy.md) | Strict browser policy with reviewed NiceGUI assets | Accepted |
| [0055](0055-secure-defaults.md) | Secure defaults for the listener and built-in sign-in | Accepted |
| [0056](0056-extraction-corpus-and-hash-boundaries.md) | Explicit hash continuations, licensed extraction fixtures and 95% intervals | Accepted |
| [0058](0058-integration-posture.md) | Opt-in destination delivery, read-only MCP and the no-model, single-worker constraints | Accepted |
| [0059](0059-partial-guide-quality-score.md) | Partial guide documentation score with fixed weights and explicit missing provenance | Accepted |
| [0060](0060-sourced-actor-archetypes.md) | Static, sourced actor archetypes and overlapping census aggregates | Accepted |
| [0061](0061-golden-archetype-baselines.md) | Named golden baselines with desired family gaps and no inferred query verification | Accepted |
| [0062](0062-conditional-guide-overview-and-evidence-limits.md) | Conditional hunt setup and one shared evidence-limits block | Accepted |
| [0063](0063-evidence-first-guide-ranking.md) | Evidence-first technique ranking and full JSON provenance for every guide kind | Accepted |
| [0064](0064-sourced-hunt-guide-context.md) | Source-tagged catalog context with explicit dates, bounds and current sector corrections | Accepted |
| [0065](0065-catalog-sources-and-explicit-links.md) | Catalog source metadata and guarded links to imported reports | Accepted |
| [0070](0070-complete-postgres-test-batches.md) | Complete PostgreSQL test inventory with sequential file batches and reconciled evidence | Accepted |
| [0071](0071-software-derived-actor-planning.md) | Explicit empty actor catalogs and software-derived planning without extra query evidence | Accepted |
| [0072](0072-copyable-guide-references.md) | Explicit copyable references and identifiers in hunt-guide exports | Accepted |
| [0073](0073-guide-identity-and-checked-downloads.md) | Stable guide identity and current-access checks before preview-matched downloads | Accepted |
| [0074](0074-complete-sqlite-test-batches.md) | Complete SQLite file batches with reconciled branch coverage | Accepted |
| [0075](0075-sector-evidence-and-method-prevalence.md) | Sector group evidence order and technique prevalence across every eligible group | Accepted |
| [0076](0076-reviewed-actor-aliases.md) | Source-bound alias candidates with explicit relations, review and TLP-aware matching | Accepted |
| [0077](0077-typed-hunt-guide-contract.md) | Typed hunt guide documents, pure renders and representation-specific compatibility hashes | Accepted |
| [0078](0078-data-driven-hunt-templates.md) | Closed data-driven hunt templates with source drafts and unevaluated fixtures | Accepted |
| [0079](0079-guide-coverage-projection.md) | Current-guide coverage, exact query provenance and paged cap reasons | Accepted |
| [0080](0080-saved-guide-comparisons.md) | Explicit saved-guide captures and currently authorized comparisons | Accepted |
| [0081](0081-nicegui-json-security-backport.md) | Narrow NiceGUI JSON security backport with verified package provenance | Accepted |
| [0082](0082-component-and-telemetry-selection.md) | Pinned component witnesses and explicit parent inference with one playbook per telemetry family | Accepted |
| [0083](0083-authored-hunt-effort.md) | Authored effort estimates with stable display filters and current-access checks | Accepted |
| [0084](0084-precision-first-guide-indicators.md) | Report-local source exclusions and honest, daily report-age guidance for accepted guide indicators | Accepted |
| [0085](0085-test-job-budgets.md) | Test job budgets of 75 minutes (SQLite) and 60 minutes (PostgreSQL) | Accepted |
| [0086](0086-build-time-sigma-conversion.md) | Build-time Sigma conversion with pinned pySigma backends; overrides stay reviewed exceptions | Accepted |
| [0087](0087-hunt-verification-tiers.md) | Evidence-bound bronze, silver and gold hunt tiers with an append-only event log | Accepted |
| [0088](0088-evidence-guide-quality-score.md) | Evidence-based Guide Quality Score: query-bound R21 verification, structured relevance and dated freshness | Accepted |
| [0089](0089-structured-guide-packages.md) | Immutable saved hunt items and field comparisons in guide-backed packages | Accepted |
| [0090](0090-guide-quality-regression-gate.md) | CI regression gate on hunt-guide quality: exact shares, per-kind GQS means and golden template identity against a reviewed baseline | Accepted |
| [0091](0091-telemetry-inventory.md) | Environment inventories for hunt planning, with metadata only and package-level access rules | Accepted |
| [0092](0092-golden-coverage-classification.md) | Golden archetype coverage: represented, partial or missing per expectation, regression-first snapshot checks and derived acceptance | Accepted |
