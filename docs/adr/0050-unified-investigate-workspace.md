# ADR 0050: Reports and exploration in one Investigate workspace

Status: Accepted

## Context

Triage held the report list and reader, while Investigate held indicators, vulnerabilities, techniques
and threat groups. Exploring any of these often returned to Triage to read the supporting evidence.
The functions were useful, but the main-menu split interrupted a single investigation.

## Decision

- Keep one **Investigate** section with five views: **Reports**, **Threat groups**, **Vulnerabilities**,
  **Indicators** and **Techniques**. Reports is the default view. Intel Brief, Threat Hunt, Share and
  Settings retain their separate purposes.
- Build the existing inbox and reader once. Keep report search, status, TLP and revision filters,
  selected reports and unsaved notes. Keep the exploration views' separate queries, date ranges and
  industry choices; a navigation change does not turn them into one search or one shared date filter.
- Offer reviewers **All reports** and **Needs review** within Reports. Needs review selects current
  reports with document status `new`; it does not include `reviewing` or `reviewed` reports and does not
  infer document status from accepted or rejected observations. The count says how many matching reports
  are shown, not how many exist beyond the bounded list. Other filters remain available; the status and
  historical-revision choices are retained while the queue temporarily uses new, current reports.
- Public visitors and signed-in viewers start with all reports and do not receive the review-queue
  control or write actions. Public reads remain TLP:CLEAR, without working notes, private provider
  answers or API downloads. Current permissions and the stricter caller/instance ceiling still control
  data access; combining panels does not combine permissions.
- Preserve `/?report=<id>`, `show_inbox()` and the internal `show_section('triage')` alias. They open
  Investigate's Reports view. When another view opens a report, **Back to results** restores that view
  without rebuilding it. In-reader refreshes do not overwrite the origin; choosing another view clears
  the old return destination. Direct report links have no invented previous result set.
- Preserve lazy evidence loading and revision labels. **Start a hunt** still rechecks the actor and
  opens the separate Threat Hunt builder with that actor selected; it does not build, save or run a hunt.

## Consequences and checks

This is a navigation and review-filter change. It adds no database migration, route, dependency or
external request. The reader, review services, audit behavior and public API boundary remain in place.

UI regressions cover direct and legacy report links, return navigation, independent filters, unsaved
notes, current revisions, document versus observation review, read-only roles and existing hunt handoffs.
Phone layouts retain the report list/reader transition and keyboard-accessible tab navigation.
