# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub's "Report a vulnerability"
(Security → Advisories) on this repository. If that option is not shown, open an issue that only asks for a
private contact, with no details of the problem. Include:
- the affected version (`insight --version`) and deployment (Docker or local);
- steps to reproduce, or a proof of concept using only documentation addresses and synthetic data;
- the impact as you understand it.

Never include real intelligence, credentials or TLP:AMBER/RED material in a report.

You will get an acknowledgement within 5 working days. Fixes ship through the normal release gates (signed
images, changelog entry). Credit is given unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes. Upgrade using [docs/RUNBOOK.md](docs/RUNBOOK.md) §6.

## Scope and posture

Insight is a self-hosted workbench for one team: an operator, people who sign in through your identity
provider with a role, and optionally anonymous readers of TLP:CLEAR intelligence in the public view. By
default it listens on loopback only; it can be published behind a TLS reverse proxy. What it protects
against, what it does not, and what to do before exposing it to a network is documented in
[docs/SECURITY.md](docs/SECURITY.md). API keys start with `insk_`: if you find one in a public place, report
it as above so it can be revoked. Operational incident handling is in [docs/RUNBOOK.md](docs/RUNBOOK.md) §12.

## Optional outside providers

Every outside provider below starts off, takes only a reviewed value from a current TLP:CLEAR report, and
needs explicit approval for each uncached lookup. Results are context, never intelligence by themselves.

- **RDAP and RIPEstat:** require an accepted observation, a provider switch, and a session or unlimited
  read-write key. Results are metadata only, cached for 24 hours and rechecked against the disclosure policy
  on every read. RDAP entity/contact records are discarded. Outbound hosts come from pinned HTTPS IANA
  bootstrap entries (RDAP) or `stat.ripe.net` (routing), through the existing checked-address downloader,
  with response caps and timeouts. No redirects or referrals are followed. Consult individual RDAP registry
  terms and [RIPEstat's usage terms](https://stat.ripe.net/docs/getting-started/what-is-ripestat);
  commercial RIPEstat use requires contacting RIPE NCC. [ADR 0037](docs/adr/0037-infrastructure-pivots.md)
  records the design.
- **crt.sh** receives only a reviewed domain. Its fixed HTTPS endpoint, metadata limits, audit, cache rules
  and terms references are documented in [Infrastructure pivots](docs/INFRASTRUCTURE_PIVOTS.md). Public
  certificate metadata is context, not a verdict or a blanket grant to redistribute provider data.
- **CIRCL passive DNS** also requires the operator's approved access and host credentials. Basic credentials
  go only to its fixed HTTPS endpoint, never URLs or stored context. Active queries are explicitly disabled.
  [Provider conditions and controls](docs/INFRASTRUCTURE_PIVOTS.md).
- **Censys Platform** host lookups require a host token and private sign-in, for one reviewed public IP.
  Credentials go only in headers to its fixed HTTPS API. Provider metadata stays in a private cache;
  temporary open access refuses both lookup and cache reads. No banners, contact details or provider data
  enter intelligence exports. [Account terms and controls](docs/CENSYS.md).
