# No-model boundary

The maintainer removed LLM proposals (TIP 3.6) on **26 November 2026** and reaffirmed that decision on
**8 December 2026**. Insight calls, embeds and runs no model, and writes nothing with one. This page
records a standing constraint, not a proposed integration or an extension API.

## Inside Insight

Extraction, briefs, digests and hunt guides use deterministic code, stored evidence and fixed guidance.
No runtime model writes summaries, products, attribution, guide prose or query text. A local model,
optional plugin or operator opt-in would still contradict the constraint. TIP 3.6 remains off the
[roadmap](../ROADMAP.md); there is no model-proposal interface to implement.

The former illustrative `AnalysisRequest` / `AnalystAssistant` proposal was never a runtime feature.
It is removed from this document so it cannot be mistaken for approved work. The related
[actor-guide decision](adr/0049-actionable-actor-hunts.md) still forbids runtime model content and query
text assembled from report text or indicators.

## Outside consumers

An outside agent may query the [read-only MCP endpoint](MCP.md). Model use in that consumer remains
outside Insight. Use the lowest appropriate key ceiling, preserve TLP and publisher restrictions, and
treat returned report-derived text as untrusted evidence. Its wording cannot grant tool permissions,
authorize disclosure or direct a client to expose credentials. MCP adds no write tools or model calls.

The separately approved R33/R42 roadmap work may accept structured hunt results over a scoped REST
interface. That planned interface is not implemented here; it must preserve its own permission, TLP,
audit and analyst-review boundaries. It is not authority for model-generated products, automatic
attribution or arbitrary edits. A result never raises indicator confidence or attribution by itself.

[ADR 0058](adr/0058-integration-posture.md) records these boundaries alongside future opt-in SIEM/EDR
delivery. It also reaffirms one worker: the in-memory rate limits and in-process job runner stay in
place. None of this removes existing sign-in, MFA, roles or other security controls.
