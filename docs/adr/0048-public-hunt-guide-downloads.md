# ADR 0048: PDF and Markdown downloads for every visible hunt guide

Status: Accepted

R15 refines preview/download identity in [ADR 0073](0073-guide-identity-and-checked-downloads.md).
Current authorization and evidence rebuilding remain mandatory. Matching content can preserve only the
preview's creation/deadline metadata; changed or expired previews must be reviewed before download.

## Context

Public readers can build TLP:CLEAR hunt guides, but the save/download section was hidden because it
linked to authenticated API routes. A reader could see the plan without taking it to their hunting tools.
Signed-in downloads also opened a new tab from a callback instead of requesting a file directly.

## Decision

- Offer **Download PDF** and **Download Markdown** after a successful build for all nine guide kinds.
  Keep **Save as hunt package** restricted to callers with the existing hunting permission.
- Send the existing bounded renderers' bytes directly to the current NiceGUI browser client. Use a safe
  filename and the correct media type. Do not create a static route, temporary server file, public API
  endpoint, reusable token or new tab. Existing API download routes remain authenticated and unchanged.
- Recheck workspace authorization on every click and rebuild the selected guide from current evidence,
  using the stricter caller and instance TLP limit. Never serialize the cached preview. If a subject is
  hidden, removed or no longer valid, clear the stale preview and require another build.
- Public downloads use only TLP:CLEAR intelligence, with the same metadata-only source policy as the
  public preview. They perform no writes, including audit events. Turning off the public view stops
  subsequent anonymous downloads. Revalidation prevents old restricted previews from becoming files
  after a session or visibility change.
- Signed-in downloads keep the existing `hunt.guide` audit event, attributed to the current caller and
  naming the subject, format and TLP label. Permission and session checks apply at download time.
- Preserve PDF page labels, Markdown escaping, defanged indicators and existing size limits. There is
  no external fetch, language-model call, rule execution, schema migration or new dependency.

## Consequences and checks

Files represent evidence visible at download time, so they may differ from an earlier preview. Public
readers still cannot save packages, access private working material or use the API.

Page-load limits do not count button callbacks, so a visitor's guide builds, query copies and file
downloads share their own budget per client address (`public-guide`, 20 a minute). A refused click changes
nothing and says to wait. Files are rebuilt and rendered in a worker thread, one at a time per page, so a
large PDF does not hold up the event loop that serves every open page. Signed-in people are not counted
against this budget. Behind a reverse proxy, `INSIGHT_TRUSTED_PROXIES` must be set, or every visitor shares
the proxy's address and one budget; keep the proxy's own rate limit as well.

Regression coverage verifies both artifact formats across guide kinds, public zero-write delivery,
current visibility and instance limits, expired sessions, and the unchanged API authentication boundary.
PDFs are parsed for content and TLP labels and visually rendered before deployment.
