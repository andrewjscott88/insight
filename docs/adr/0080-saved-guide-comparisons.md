# ADR 0080: Explicit saved-guide captures and currently authorized comparisons

- Status: Accepted
- Date: 2026-12-10
- Roadmap: R40, issue #182
- Extends: ADR 0073 (identity), ADR 0034 (retained packages)

## Context

R15 identifies live guides but deliberately stores no preimage. A saved package retains selected items
and a bounded hypothesis, neither of which reconstructs old guide members from a SHA-256 hash. R40
needs added/removed techniques, hunts, sources and indicators, including after evidence moves or a
review expires. Historical material can outlive its original source visibility.

## Decision

Only an explicit HUNTING package-save or guide-review write creates an immutable `HuntGuideSnapshot`.
The row belongs to a package, has a monotonic revision and capture provenance, and stores a canonical,
integrity-checked semantic manifest with its complete authorization dependencies. No GET, preview,
background job or migration manufactures a reviewed baseline. Legacy packages say unavailable.

Use the existing public identified guide for hash/schema metadata, and structured selectors for member
identity. Compare four declared member sets. A separate hash-change flag covers narrative/build/schema
changes outside those sets. Never parse rendered prose, reconstruct a full previous guide, or infer
execution/verification from a displayed query. New captures digest complete bounded version 2 hunt
records, including query-free plans. Existing v1 captures keep their original query-only member facts
and selected-template IDs. Mixed-version comparisons disclose that newly recorded planning fields can
change hunt membership; they never rewrite old payloads, hashes or schema labels.

Authorize the parent and both operands using fresh scalar database reads under the current caller and
instance ceiling. Captured labels are immutable provenance and a lowering floor, not access grants.
Capture every source contributing a label, exclusion, selection or truncation statement, including
contributors beyond display caps. Missing, hidden or corrupt historical dependencies deny the entire
comparison with uniform `404`. Bounds fail explicitly rather than dropping authorization contributors.

Following ADR 0034, a retained source's eligibility may change without losing access. Visible rejected
observations, expired verdicts, removed-but-retained technique tags and superseded reports remain valid
historical dependencies; removed indicators are expressly former membership, not active IOC advice.
Deleted relationships or sources are unavailable. Current guides retain current/accepted selection.
Actor and industry captures retain the alias-review rows that contributed their subject labels, even
for sector groups beyond the display cap. Rejection preserves readable history; a hidden or deleted
review denies every comparison operand that retained it.

Pending writes are flushed before capture. Each authoritative build uses a separate fresh ORM identity
map on the owner's connection. The `rollback_only` reader Sessions only close; they never begin, commit or
roll back the owning transaction or savepoint, and never expire unrelated caller objects. The second
fresh build must match, and final authorization must not raise a label above the encoded floor. Review
writers acquire a package write lock before reading the expected prior snapshot. The expected hash and
snapshot ID prevent unseen evidence or a concurrent review from being acknowledged. Package/item/
capture/audit writes are atomic. Unique package/revision storage is a second concurrency guard.

Same-hash re-reviews append new IDs and clocks because R15 intentionally excludes clock fields from
the hash. Hash lookup selects the newest matching capture inside that package. The live status route
separately checks expiry. Retain at most 32 captures, 2,048 members, 4,096 dependencies and 512 KiB per
capture; a full history starts a new package rather than silently evicting prior captures.

## Consequences

The package UI can explain changed and expired evidence, open the fresh guide, and record explicit
review. Every callback that re-renders a comparison reauthorizes historical dependencies; failure clears
cached content. Authenticated READ endpoints compare, HUNTING endpoints capture, with existing CSRF,
scoped-key and TLP controls. No write MCP tool, new dependency, external lookup or execution is added.

Storage grows only through bounded explicit writes. Historical access is conservative: deleting a
captured association can prevent comparison even when a report survives elsewhere. Existing guide-less
packages cannot acquire an invented earlier baseline. A superseded subject can lose its live comparison
while authorized stored-to-stored comparisons remain meaningful.

Migration 0038 follows R16's actor-alias decisions in 0037. This preserves one reversible migration
sequence; downgrading guide snapshots to 0037 leaves alias reviews intact. Typed-member integration
retains an exact synthetic capture from the original version 1 implementation as a compatibility
fixture. See [the full contract and limits](../GUIDE_CHANGES.md).
