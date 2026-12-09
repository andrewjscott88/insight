# 0057: Standing constraints and outbound integration policy

Status: Accepted. Decision approved by the maintainer on 8 December 2026; recorded for RM-05.

## Context

The maintainer removed multi-worker deployments (TIP 3.5, issue #16) and model-written proposals
(TIP 3.6) on 26 November 2026, and reaffirmed those decisions on 8 December 2026. The same December
decision keeps development focused on one analyst plus the read-only public view. Recipient groups,
SAML/SCIM and tenancy remain deferred.

The improvement roadmap also approves future outbound delivery to operator-named destinations,
including endpoint detection and response (EDR) and security information and event management (SIEM)
tools. This needs a written boundary so delivery does not become telemetry hunting, model integration
or an agent write channel. The approved decision is recorded in the
[roadmap's maintainer answers](../ROADMAP-TIP.md#524-open-questions-for-the-maintainer).

## Decision

### Standing constraints

- **One analyst and a read-only public view.** New work serves that use case. Existing role, sign-in and
  TLP controls remain in force; this decision does not remove or widen them. Multi-user roadmap items
  RM-26, RM-57, RM-58 and RM-59 stay deferred.
- **No AI inside Insight.** Insight writes and proposes nothing through a model, and never calls or
  embeds one. Extraction, briefs, digests and hunt guides use deterministic code, stored evidence and
  reviewed templates. TIP 3.6 stays off the roadmap; there is no opt-in model mode or model plugin.
- **One application worker.** Rate limits, sign-in throttles and the job runner stay in the application
  process. Reliability work improves that single node. A bounded sandbox subprocess for one parse or
  validation task does not add an application worker. TIP 3.5 stays off the roadmap and #16 stays closed.
- **MCP is always read-only.** Outside agents, such as Shift, may read through the Model Context Protocol
  (MCP) endpoint under its existing key, TLP, publisher, size, rate and audit limits. It gains no write
  tools, model callbacks or server-initiated agent loop. Report text is untrusted evidence for the client.

An outside client may use a model in its own system. That does not add a model to Insight or grant the
client any write authority. The separately approved R33/R42 hunt-result feedback work needs its own
scoped REST contract and review; it never uses MCP and is not implemented by this decision.

### Future outbound delivery

Insight may deliver labelled, expiring indicators and reviewed detection content to destinations the
operator names and explicitly enables. The following rules apply to each future connector:

1. **Default off, per destination.** Saving a destination does not enable delivery. Each destination needs
   an explicit switch; any schedule is a separate opt-in using the existing single-process job runner.
2. **Recheck the data at delivery.** Reads pass `max_tlp` through the service layer. The caller, instance
   and destination limits may only narrow what is sent. Preserve the strictest contributing label,
   publisher reuse terms and provenance. Refuse unlabelled or expired content, and honour later changes
   in visibility, eligibility and expiry before retrying. No label is lowered to fit a recipient.
3. **Keep existing outbound safeguards.** Use the existing allowlisted HTTPS transport and egress checks,
   with pinned resolution, verified TLS, bounded responses and timeouts. A destination cannot disable
   those checks or receive another destination's credentials. Existing lookup eligibility, per-lookup
   approval, caching and throttling are not relaxed by the approval of future delivery.
4. **Bound and audit writes.** Attribute destination changes and delivery attempts to the authorized
   actor. Record bounded outcomes without secrets or unrestricted source text. Future delivery designs
   must specify retry, expiry and revocation behavior, a dry run and a way to remove delivered content.
5. **Leave execution to the receiving tool.** Insight never runs a telemetry query or executes a stored
   rule. Detect or alert is the default integration action; blocking needs a separate explicit decision
   and review under the later integration work. A delivered indicator is not proof of maliciousness.

This ADR records the approved direction. It adds no connector, route, key scope, job, schedule or external
request, and grants no destination access now. RM-19 and RM-45 still need their implementation designs,
permission checks, tests and acceptance gates. It does not amend ADR 0036's intelligence-product scope;
the proposed hunt and incident-support amendment remains separate work.

## Conservative choices and consequences

Keep the model-proposal sketch out of the active documentation and keep every MCP write path out of
scope. Require explicit destination enablement and delivery-time checks; approval of a roadmap item
does not authorize a destination or weaken the current lookup boundary. The operational cost is that
each delivery integration needs a reviewed contract before it can ship.

No runtime behavior, schema, migration or dependency changes. Existing route permissions, TLP reads,
audit records, public-view limits and source controls remain intact. The documentation gate checks links
and the ADR index. Future implementation changes still require the full SQLite/PostgreSQL, CI, security
review and Milestone gates.

## References

- [Standing decisions and retired items](../../ROADMAP.md)
- [RM-05](../ROADMAP-TIP.md#rm-05-record-the-standing-constraints-and-the-integration-posture)
- [No-model boundary](../LLM_EXTENSION.md)
- [Read-only MCP guide](../MCP.md) and [ADR 0039](0039-read-only-mcp.md)
- [Reviewed lookup boundary, ADR 0031](0031-shodan.md)
- [Operator-defined sources, ADR 0040](0040-operator-defined-sources.md)
- [Deterministic actor hunts, ADR 0049](0049-actionable-actor-hunts.md)
- [Intelligence products, ADR 0036](0036-intelligence-products.md)
