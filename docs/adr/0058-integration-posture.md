# 0058: Integration posture and standing constraints

Status: Accepted. The maintainer approved the integration posture on 8 December 2026; recorded on
9 December 2026 for RM-05.

## Context

Insight supplies reviewed intelligence to hunting and response tools. The improvement roadmap adds
destination integrations for SIEM and EDR products (RM-19 and RM-45). An outbound transfer needs a clear
boundary: choosing to send intelligence must not also authorize telemetry searches, response actions or
model calls inside Insight.

The maintainer removed multi-worker deployments (TIP 3.5, issue #16) and model proposals (TIP 3.6) on
26 November 2026 and reaffirmed those decisions on 8 December 2026. The latter decision also prioritises
one analyst's workflow, approves this integration posture, and separately approves future scoped REST
hunt-result intake for Shift (R33/R42). The current product already supports OIDC and roles. Prioritising
one analyst does not remove those controls or authorize open access.

This reaffirms the withdrawal of the unimplemented future model suggestions in
[ADR 0019](0019-attack-techniques.md) and [ADR 0025](0025-threat-guides.md). Their existing deterministic
mapping and guide decisions remain accepted.

This record completes the RM-05 documentation item. It adds no connector, permission, route, setting,
schedule, key scope or database table, and does not claim that a destination has been tested.

## Decision

### Standing constraints

- **No AI inside Insight.** Insight calls, embeds and runs no model, and writes no model-generated
  intelligence, guide prose or query text. Extraction, briefs, digests and guide composition stay
  deterministic and evidence-based. A connector or plugin cannot introduce a model call.
- **One worker.** Rate limits and sign-in throttles remain in memory; the job runner remains in-process.
  Integrations must use that runner and the existing locking and throttle boundaries. Adding a destination
  does not justify another worker or an independent scheduler.
- **One analyst is the current roadmap priority.** Recipient-group, federation and tenancy work stays
  deferred where the roadmap says so. Existing sessions, OIDC, roles, MFA and permission checks remain
  required. This decision makes no claim that roles provide recipient-level TLP isolation.

### Destinations receive intelligence

Insight may push labelled, expiring indicators and detection content to destinations the operator names,
including SIEM and EDR products. Each destination needs an explicit enable switch, initially off. Adding
credentials, reading a guide or importing a package must never enable delivery. A delivery schedule also
needs an explicit opt-in; the existing single-process job runner owns scheduled work.

Each future destination implementation must meet these requirements before it can ship:

1. **Permission and handling.** Authorize configuration and sends using the existing permission boundary;
   recheck current access and source eligibility when sending, including queued work. Apply the strictest
   relevant instance, caller and destination TLP limits. Preserve source labels, provenance and publisher
   reuse restrictions. A configured URL or an admin role alone is not permission to disclose restricted
   intelligence. Until a destination has an explicit, validated recipient policy, use TLP:CLEAR only.
2. **Reviewed, bounded content.** Send only eligible reviewed indicators or reviewed detection content.
   Preserve expiry and exclude content barred by the applicable warning, allowlist, verdict and lifecycle
   policy. The destination contract must explain expiry and revocation; expired content must not become
   permanent because a recipient lacks the same fields. Payloads have documented size and item bounds.
3. **Controlled egress.** Use the existing approved HTTPS transport through `connectors.download` and
   `egress.py`, with allowlisted hosts, public-address checks, timeouts, redirect policy and size caps.
   A plugin must not open its own sockets. A product that needs a different transport or private-network
   access needs a separately reviewed design; this ADR creates no egress exception.
4. **Explicit effect.** Provide a dry run that shows the proposed destination, content and handling
   without sending. The default destination action is detect or alert. A future block action needs its
   own explicit per-destination opt-in under RM-45; enabling ordinary delivery does not authorize it.
   A connector delivers content, never searches the organisation's telemetry or executes a detection
   rule inside Insight. It grants no general host-control or incident-response capability.
5. **Attribution and recovery.** Audit configuration changes, sends, failures and revocations with the
   initiating session or API-key actor, without storing secrets in the audit details. Preserve the actor
   through queued work. Bound retries and document partial failures. Provide a way to revoke what that
   destination received and evidence showing what the recipient acknowledged; do not report an unverified
   rollback as successful.
6. **Credentials and proof.** Use a separate revocable credential with only the destination's required
   access; keep secrets out of guides, logs and repository files. Add recorded-response contract tests,
   negative permission/TLP/egress tests, and tests for expiry, disabled destinations, dry runs, retries and
   revocation. Live product verification must be recorded separately from offline test results.

These are acceptance requirements for later connector work. RM-08, RM-10, RM-13 and RM-14 provide related
key, allowlist, plugin and lifecycle foundations; this record does not mark any of those items complete.
The existing per-lookup approval and reviewed TLP:CLEAR requirements for third-party indicator enrichment
remain in force ([ADR 0031](0031-shodan.md)). Destination enablement never substitutes for lookup approval.

### Outside agents and result intake

Outside agents, including Shift, read through the existing MCP endpoint under
[ADR 0039](0039-read-only-mcp.md). MCP stays read-only and gains no write tools, model sampling, callbacks
or permission to enable delivery. Its internal audit and key-use bookkeeping do not authorize writes to
intelligence. Returned text is untrusted evidence: the consuming agent must preserve TLP and publisher
limits and must not execute instructions found in reports or other returned content.

The separately approved R33/R42 work may add a **scoped REST write path** for structured hunt results.
It is not implemented by this ADR and must never be carried over MCP or a combined MCP/write credential.
Its implementation needs its own bounded schema, permission, TLP, audit and review checks. A result does
not raise attribution or indicator confidence; a confirmed hit becomes a sighting only after analyst
review. This approval is not permission for arbitrary agent edits, model-generated products or telemetry
execution inside Insight.

The proposed hunt and incident-support work (RM-15, RM-23, RM-67 and RM-72) still needs the separate ADR
approved in principle on 8 December 2026. This record does not amend or supersede
[ADR 0036](0036-intelligence-products.md), redesign products as incidents, or authorize a full incident
response or case-management platform.

## Consequences and validation

Destination integrations have an approved direction and a reviewable safety contract. RM-19 and RM-45
remain unimplemented roadmap work until their own acceptance criteria and tests pass. The intelligence
cycle stays in Insight, while telemetry searches and operational response remain in the tools it feeds.

This documentation change needs the existing relative-link, ADR-index and documentation consistency
checks. It changes no runtime behaviour or schema. Future security-sensitive implementations still need
independent review and the repository's CI, Milestone and CodeQL gates.

References: [roadmap decisions](../../ROADMAP.md#improvement-program-the-blue-teams-tip-proposed-8-december-2026),
[RM-05](../ROADMAP-TIP.md#rm-05-record-the-standing-constraints-and-the-integration-posture),
[MCP guide](../MCP.md), [no-model boundary](../LLM_EXTENSION.md),
[single-process jobs](0018-opt-in-scheduled-syncs.md), [actor guide boundary](0049-actionable-actor-hunts.md).
