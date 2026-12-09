# ADR 0054: Strict browser policy with reviewed NiceGUI assets

Status: Accepted

## Context

RM-03 adds Content Security Policy (CSP), Permissions-Policy, Cross-Origin-Opener-Policy (COOP), and
Cross-Origin-Resource-Policy (CORP). Insight shows untrusted report content. A browser policy must not turn
that content into trusted code. The existing host, Origin, session, CSRF, TLP and permission checks remain
independent requirements.

The locked NiceGUI 3.19.0 template contains inline scripts and styles. Its Vue components compile templates
at runtime, its JavaScript transport evaluates command strings, and its Tailwind browser compiler creates
styles at runtime. Adding nonces to the page alone would leave enforce mode unusable. Allowing
`unsafe-inline` or `unsafe-eval`, or granting a nonce to every tag in rendered HTML, would defeat the policy.

## Decision

### Policy and response boundary

`INSIGHT_CSP` accepts `report` and `enforce`; blank/unset means `report` in this release. Other values refuse
startup. Report mode emits `Content-Security-Policy-Report-Only`; enforce mode emits
`Content-Security-Policy`. Both use the same policy:

```text
default-src 'self';
script-src 'nonce-<fresh random value>' 'strict-dynamic'; script-src-attr 'none';
style-src 'self' 'nonce-<fresh random value>'; style-src-attr 'none';
img-src 'self' data:; font-src 'self'; connect-src 'self';
frame-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none';
form-action 'self'; worker-src 'none'; report-to insight-csp
```

The response wrapper creates 32 random bytes for each HTTP request. Only trusted template literals and
Insight-owned theme styles receive that nonce, before page content is rendered. Imported modules follow
their trusted bootstrap under `strict-dynamic`. The policy grants no script source by host name alone.
Images may use `data:` for the existing embedded favicon; scripts, connections, frames and workers may not.

The outer response wrapper in `web/boundary.py` covers HTML, JSON, static files and early host/Origin/body
refusals. It keeps existing cache behavior and adds `Reporting-Endpoints: insight-csp="/csp-report"`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and a Permissions-Policy
which denies camera, microphone, location, motion sensors, payments, USB, screen capture and browsing topics.
Existing `nosniff`, frame denial, same-origin referrers and conditional HSTS stay in place. Clipboard writes
remain available for the analyst's existing copy buttons.

Reporting uses the CSP Level 3 `report-to` directive and its named `Reporting-Endpoints` mapping. The
deprecated `report-uri` advertisement produced ZAP's `10055-3` notice even with `report-to` present; it is
omitted, with every enforcement directive and the strict scanner gate retained. The public endpoint still
accepts both modern batches and legacy report bodies. There is no browser-specific or scanner-specific policy.

MDN records `report-to` support across current browsers from March 2026. Older browsers may enforce the
policy but omit automatic reports because they lack this reporting mechanism. The Reporting API requires
a trustworthy origin, normally HTTPS; non-secure origins are ignored. Its delivery is best effort and can
be delayed, disabled or dropped. A missing report never proves that the policy was satisfied. The API tests
check the advertised endpoint and its bounded audit intake; they do not establish browser report delivery.

### Finite NiceGUI integration

`scripts/build_csp_assets.py` uses only the installed, locked NiceGUI package and local Node.js. It makes no
network request and adds no dependency. It produces:

- Static Vue render functions for the component templates used by Insight. Runtime template compilation is
  an exact map lookup; an unknown template is refused.
  The reviewed set includes NiceGUI's internal `functions/refreshable.js` wrapper, which the workspace
  loads in addition to the `elements/` components. Its exact installed source is hash-checked and its
  slot template is precompiled; no other internal function template is admitted.
- Static JavaScript functions for the exact trusted browser commands present in Insight's UI source. The
  socket handler dispatches by exact text, never by `eval`, `Function` or injected script tags. The two
  framework shapes for `focus`/`updateValue` and clipboard writes parse their arguments as JSON data only;
  no arbitrary method or expression is accepted.
- Static Tailwind utilities from literal class names in Insight and the installed framework, plus NiceGUI's
  existing Headwind override. Runtime Tailwind compilation is disabled.
- A SHA-256 manifest of the framework internals the adapter relies on. Startup refuses a mismatch; upgrades
  must rebuild and review the generated assets. The gate repeats the build with `--check`.

The adapter rejects dynamic property expressions, JavaScript event-handler strings and slot templates.
Current Insight uses none. This restriction applies in report mode too: reporting is a rollout choice for
the browser policy, not a switch that restores generic string execution. There is no runtime compiler
fallback, no blanket response rewriting, and no global DOM patch that authorizes new scripts or styles.
Generated derivatives retain the upstream MIT notices in `static/csp-LICENSE.txt` and `NOTICE`.

### Public report intake

`POST /csp-report` is an exact public diagnostic exception in `PUBLIC_ROUTES`. It accepts
`application/csp-report` or `application/reports+json`, at most 8 KiB including chunked bodies, and one legacy
report or a modern batch of 1–8 records. Strict schemas reject unknown fields and wrong types, including
attempts to supply an actor, action or object ID. Nullable modern report fields follow CSP Level 3.

A separate in-process limiter permits a burst of 10 records per client address and 100 records across the
instance, refilling over 60 seconds. The boundary charges before reading; a batch charges for every extra
record before any audit write. Invalid attempts consume the first token. These budgets cannot consume the
authenticated API budgets. Trusted proxy handling still controls the address used. Insight remains a
single-worker application.

The service writes only `security.csp` on the fixed `browser-policy` object. Its detail is a fixed summary:
directive from a finite vocabulary, disposition, blocked-resource category, HTTP status and `verified: false`.
It discards document/referrer/source/blocked URLs, policy text and nonce, source samples, line numbers and user
agent. A valid session supplies its existing actor; otherwise the actor is `public:csp-report`. Bearer tokens
are not interpreted by this public diagnostic endpoint. Reports are untrusted claims, never proof of an
attack. No session/cookie is created, no intelligence is read or written, and no report value grants authority.

The existing same-origin boundary applies. A browser can submit its report without a CSRF token; this exact
endpoint cannot call any other write operation. The protected-route sweep is rerun after an anonymous report
to show that no other route opens. There is no new GET, table, migration or TLP-bearing service read, so the
GREEN-key sweep and release fixture need no new intelligence rows. Public report intake is the explicit
exception to the general rule that application writes require authentication.

## Verification and rollout

The secure container harness accepts an explicit `--csp enforce` for the Milestone browser job. Its Actions
wrapper forwards that bounded choice while leaving MFA and hardened startup at their defaults. Omitting
the option keeps the image's report-only policy. A regression reads the actual workflow command, captures
environment-only credentials and checks the resulting settings. Its offline fixture clears Actions-only
credential variables and stubs external readiness; the separate real TLS regressions still verify the CA,
hostname and server name. Container execution, browser behavior and ZAP still require the real gate.

API tests cover headers, fresh nonces, both modes, early refusals, byte/batch/rate limits, nullable report
formats, privacy-preserving audit summaries, actors and isolation from existing protected routes. NiceGUI
simulation tests check trusted nonces and that untrusted head/body content receives none. An offline V8 test
disables string-to-code compilation and tests the finite bridge with malicious command and clipboard data.

The milestone's password and provider containers use `INSIGHT_CSP=enforce`. The browser suite exercises
screens/dialogs and asserts zero policy violations; negative tests prove injected scripts/styles are blocked.
Computed-style waits use native locator assertions with the same exact values and deadlines. Other asynchronous
checks use function predicates: Playwright caches the compiled function, while a raw expression may call
`eval` again on a later animation frame and be correctly refused by the policy. These test-only waits keep
the script/style injection assertions and browser restrictions intact.

The negative injection fixture fetches the actual login response and inserts fixed, nonce-free script and
style tags into its HTML before browser parsing. It preserves the response headers and checks that the
enforced policy is unchanged. The listener is installed before navigation; the test still requires both
directive events, no script execution and no applied injected style within the original deadline.
Programmatically creating a script from privileged test code would exercise an allowed `strict-dynamic`
path: [CSP Level 3 section 6.7.3.3](https://www.w3.org/TR/CSP3/#match-element-to-source-list) distinguishes
non-parser-inserted scripts from untrusted markup encountered by the HTML parser.

The existing axe suite runs in that same enforced instance. The ZAP JSON checker fails on CSP,
Permissions-Policy, COOP or CORP alerts at every severity, including informational findings, while preserving
the existing baseline and active-scan gates. A missing or malformed scan report also fails.

This change requires real Chromium and ZAP gate evidence before review approval. In-process tests and the
offline JavaScript check cannot establish browser compatibility by themselves. The rollout default remains
report for this release as requested; enforcement by default needs a later decision and release note.

The password and provider browser fixtures record bounded diagnostic metadata before sign-in starts. Only
fixed error classes, exact reviewed same-origin source paths and line numbers, CSP directive names and blocked
resource categories may appear in test output. They never print console text, exception messages, page contents,
cookies, URL queries or source samples. Records and repeat counts are capped. These unverified observations
help explain a failed workspace assertion; they neither relax that assertion nor establish acceptance.

## Conservative choices and consequences

Unknown framework versions, templates, dynamic expressions and command strings fail closed. This requires
maintainer review when adding a component or upgrading NiceGUI, but does not silently widen script execution.
The existing NiceGUI dependency is pinned to the already-locked 3.19.0 version, so a clean package install
selects the framework matching these assets. There is no new package or dependency-version change.
Public reports keep less context than a full CSP report so they cannot store confidential URLs or source
text in the audit log. The size and global/per-address limits may drop diagnostics during a storm. Browser
reporting is best effort, and a missing report is not proof that no policy violation occurred.

References:

- [CSP Level 3](https://www.w3.org/TR/CSP3/), including nullable report fields and nonce/strict-dynamic semantics.
- [Reporting API](https://www.w3.org/TR/reporting-1/), including same-origin relative endpoint resolution.
- [Browser support for report-to](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/report-to).
- [NiceGUI CSP discussion](https://github.com/zauberzeug/nicegui/discussions/4864).
- [ZAP CSP](https://www.zaproxy.org/docs/alerts/10038/),
  [Permissions-Policy](https://www.zaproxy.org/docs/alerts/10063/), and
  [site-isolation rules](https://www.zaproxy.org/docs/alerts/90004/).
