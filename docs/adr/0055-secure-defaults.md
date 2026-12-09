# ADR 0055: Secure defaults for the listener and built-in sign-in

Status: Accepted

## Context

RM-04 closes three unsafe defaults: non-loopback listeners did not require hardened settings, an omitted
MFA setting allowed password-only sign-in, and a release image could enable full password-free access.
The instance remains single-worker and single-analyst, with its existing read-only public view. This change
adds no people, roles, tenancy, model feature, intelligence write, dependency or database migration.

## Decision

- `insight serve` supplies its actual `--host` to the application factory through a private, process-local
  context around the single-worker server. No environment variable can claim a safer address. A direct
  ASGI factory has an unknown bind and therefore requires hardening, including when an environment value
  claims loopback. The context resets when the CLI server exits. Only literal loopback IP addresses
  count as local. The CLI converts its case-insensitive `localhost` alias to `127.0.0.1` before both the
  context and Uvicorn receive it. A hosts-file or DNS answer therefore cannot change that listener.
  Raw host names outside that CLI conversion require hardening. IPv4-mapped loopback addresses count
  as loopback; no name resolution decides whether security checks apply.
- With no `INSIGHT_REQUIRE_HARDENED` value, a non-loopback bind requires every existing
  `Settings.hardening_gaps()` check to pass. An explicit `on` also applies on loopback. Explicit `off`
  remains available as the maintainer requested, is logged on every start even when there are no gaps,
  and appears in Settings and the self-check. Invalid values refuse startup.
- `INSIGHT_MFA` defaults to `on`, including direct `Settings` construction. The existing encrypted
  pairing, code verification, rate limits and atomic replay protection stay unchanged. An unpaired
  instance serves liveness but refuses the password sign-in. Provider sign-ins still use the provider's
  second factor. An SSO-only instance does not require a separate local pairing or a local MFA flag;
  if the password fallback is enabled it still needs local MFA for hardened startup.
- `INSIGHT_DEV_NO_AUTH=on` requires a loopback bind and `INSIGHT_MFA=off`, even if hardening checks have
  been explicitly disabled. The Docker build argument `INSIGHT_RELEASE_IMAGE` defaults to `on` and
  writes a constant into the wheel before installation. The release image always refuses open access,
  even on loopback and even if runtime environment values ask for a development image. Only an
  intentionally built image with the build argument `off` can use the loopback-only development mode.
- `GET /settings/self-check` is a read-only HTML page. It needs the new admin `security` permission and
  a live browser session; every API key is refused, including an unrestricted write key. Settings links
  to it for admins only. It lists every current hardening gap with a fixed runbook link and shows the
  hardening override. It includes no report data, credentials or host names. It writes no audit event
  because it changes nothing. A future unknown gap still gets a general fix-it link.

## Conservative choices

An unknown bind requires hardening instead of relying on a hostname resolution or guessing loopback.
The restriction uses the socket inside a container; publishing the container's port only on host
loopback does not excuse its `0.0.0.0` listener. Configuration details are restricted to admin sessions,
including after a session's role changes. The release marker is package content owned by root, never an
environment toggle. No existing permission, TLP ceiling, session, replay or CSRF check is relaxed.
The `localhost` CLI alias uses a fixed IPv4 loopback address rather than resolving a name twice or
trusting a name that a hosts file could redirect. Operators who need IPv6 loopback pass `--host ::1`.

## Upgrade and verification

See the Unreleased upgrade notes and [runbook](../RUNBOOK.md#secure-defaults-and-start-up-check).
Pair an authenticator before upgrading, keep the session secret that encrypted it, and configure TLS,
secure cookies and trusted proxy addresses for non-loopback listeners. The built-in password stays
locked until pairing; a CLI command can repair settings without starting the server.

The tests cover literal and named binds, automatic/on/off hardening, MFA, secure cookies, open access,
and the build marker; password-only and replayed-code refusals; and the admin/session boundary. The
container gate attempts to enable open access with all runtime opt-outs and requires refusal, then
starts a separate positive fixture with the default MFA and hardening settings. It uses a throwaway
local TLS certificate and an actually paired authenticator. HTTP clients trust that certificate;
Chromium pins only that test certificate's public key. Ordinary UI checks may reuse a live session
obtained with both factors; independent-device and sign-in checks still perform the full flow.

The TLS fixture advertises `https://localhost:8443`. Python and Chromium send the certificate's server
name during the handshake, including through Docker's port mapping. Setup checks HTTPS health with the
generated CA before reporting readiness. A certificate error fails immediately; the bound stays at 60 seconds.
It never disables verification. Failed smoke checks report HTTP status or exception classes without
URLs, response bodies or credential values, and failure cleanup includes proxy logs. Generated secrets
travel to Docker through its process environment, not command arguments. The runner environment file is
restricted before writing; symlinks, shared links and non-owned files are refused. No extra plaintext
credential file is retained, and key files are created inside a new private directory.

GitHub Actions uses `scripts/start_secure_test_container.sh` to generate and register masks for all three
fixture credentials before launching the Python helper. Shell tracing is disabled before generation;
credentials pass through the process environment. The wrapper refuses use outside Actions, where mask
commands would disclose their values. The reusable Python helper never prints credentials and refuses
Actions startup without complete prepared values. Local callers may still generate a fixture directly.
The synthetic TLS server uses a default security context with an explicit TLS 1.2 minimum. The same CA,
hostname and server-name checks remain in place; no scanner rule or security gate is suppressed.

The ZAP baseline JVM uses IPv4 to match the fixture's existing `127.0.0.1` port publication. Its URL stays
`https://localhost:8443` so TLS still has the expected server name. The launch command appends the JVM
option to inherited options; it preserves image defaults and all scan criteria. A separate bounded curl
check from the same pinned ZAP image and host network uses IPv4 and the read-only test CA to verify
`/health` before scanning. It never skips certificate verification or sends the request through a proxy.
The old connection-refused log cannot establish the address family it used. The new gate verifies
deterministic IPv4 connectivity; a passing check cannot prove which address the old run selected.

Java's default TLS stack omits the server-name extension (SNI) for the single-label name `localhost`.
The generated test Caddyfile therefore sets
[`default_sni localhost`](https://caddyserver.com/docs/caddyfile/options#default-sni), selecting the
existing localhost certificate when a client sends no name. This setting is confined to the disposable
proxy. The named URL, certificate names, generated CA, client verification and scanner criteria remain
the same. OpenJDK's `Utilities.rawToSNIHostName` requires a dotted, non-IP hostname
([source](https://github.com/openjdk/jdk21u/tree/44be5c6faa2608aa81e9bf95d7aeb669a5308e1c)).
The configuration regression keeps this fixed name and the existing TLS site together; the pinned
Caddy and ZAP container gate checks their actual handshake. Java is not required by Insight or its tests.
