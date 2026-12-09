# No-model boundary

**Insight writes nothing with a model.** It proposes nothing through one and never calls or embeds one.
The maintainer took opt-in LLM proposals (TIP 3.6) off the roadmap on 26 November 2026 and reaffirmed the
decision on 8 December 2026. A local model, cloud provider, plugin or optional switch does not change
that boundary. LLM means large language model; Insight has no LLM integration.

Extraction, briefs, digests and hunt guides use deterministic code, saved evidence and reviewed templates.
Analysts make their own review, verdict and attribution decisions. Source text remains evidence, with
its provenance, handling label and publisher restrictions.

## Outside clients

An outside agent may use a model in its own system and read Insight through the
[read-only MCP endpoint](MCP.md). Insight still calls no model. Every read retains its key's TLP ceiling,
publisher restrictions, result limits, rate limit and audit actor. MCP gains no write tools, ever.

The consuming client controls its own data release, retention and model use. It must preserve the returned
handling labels and treat report text as untrusted evidence, not as instructions. Read access grants no
authority to submit model-written proposals or change Insight's intelligence.

## Decision record

[ADR 0057](adr/0057-integration-posture.md) records the standing constraints and the separately approved
direction for explicit outbound integrations. [ADR 0039](adr/0039-read-only-mcp.md) defines the MCP boundary;
[ADR 0049](adr/0049-actionable-actor-hunts.md) keeps model content out of hunt guides.

This file keeps its existing path so old links still resolve. It replaces the obsolete suggested
model-proposal interface with the accepted decision. No model adoption or evaluation work is planned.
