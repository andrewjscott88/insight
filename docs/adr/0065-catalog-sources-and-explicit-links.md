# 0065: Catalog sources and explicit links to imported reports

Status: Accepted, 9 December 2026. Implements R10 after the R09 catalog-context dependency.

## Context

The actor catalog already contains 528 citation associations, but hunt guides print none of those
citations as source entries. Reports used contains only selected imported reports. Presenting a public
catalog citation as an analyst-linked report would imply an import or decision that never happened.
The catalog also lacks structured publisher and publication-date fields for its bundled citations.

## Decision

Add a separate Catalog sources section after Reports used and an additive `catalog_sources` DTO array.
Print primary actor/software profiles plus the actor's original citations. Retain citation names as
display titles. Show explicit publisher/date metadata when supplied and explicit unknowns otherwise;
never infer it from names, hostnames, campaign dates or catalog modification dates. Accept optional
publisher strings and canonical ISO publication dates without changing legacy catalog requirements.

Source IDs identify a profile or a local, subject-scoped reference index. Source confirmation must
revalidate the exact index and URL against the current catalog. Both displayed metadata and link state
come from shared helpers; the UI, Markdown, PDF and JSON preserve the same facts.

Allow a HUNTING-authorized analyst to select an already imported current report with exactly the same
source URL. Recheck authorization and the current reader/instance TLP ceiling on opening and confirmation;
use the attributed `Workspace.write(HUNTING)` transaction. Lock the current report, then call the
existing actor/software link service with note preservation. Existing link labels can rise but cannot
fall. Existing hidden associations are unavailable, and a failed confirmation changes nothing. Record
the existing association audit when changed and a `hunt.source.link` confirmation event in the same
transaction. No new route, fetch, import, attribution inference, model call or telemetry query is added.

Compute visible link state independently of the guide's latest-20 report cap. Both report and link must
be current/visible as applicable. A hidden association looks unlinked; no private count or report ID is
exposed through that marker. Every visible association contributing to the marker contributes its
effective TLP even if its report is not selected. A custom actor keeps its own association namespace.

Bound the list to 25 entries and 10,000 source-line characters, with field and URL validation and an
explicit omission notice. Reserve source lines within the guide's existing overall prose budget.
All 528 bundled actor citations fit. Add a dedicated census count of actor citation associations to
make the 528/528 claim directly reproducible without confusing it with unique URLs or primary profiles.

## Consequences and validation

Readers can distinguish public background from the team's imported evidence. Unknown publisher/date
metadata stays visible and can be improved by a later curated catalog update. Link markers describe
the reader's view, not unrestricted global state. A source imported under a different URL must be
reviewed and linked through the existing general workflow; this feature does not canonicalize or fetch it.

Tests cover every bundled citation, shared exports, hidden reports and links, labels beyond the guide
report cap, custom actor namespaces, metadata bounds, invalid URLs, exact current report selection,
note preservation, idempotent associations, attributed audits, public/viewer controls, revoked sessions,
role changes and changed instance ceilings. Required repository CI, Milestone and CodeQL remain the
merge gates. [Operator workflow and limits](../HUNT_GUIDE_SOURCES.md).
