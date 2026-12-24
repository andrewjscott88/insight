# Insight operations runbook

For whoever installs, runs, upgrades, backs up or troubleshoots Insight. Commands assume the Docker Compose
deployment from the README, run from the directory that contains `compose.yaml`. Local-Python equivalents are
given where they differ.

> Insight is a self-hosted workbench for one team (an operator, plus people who sign in through your identity
> provider), bound to loopback by default. To publish it, use a TLS reverse
> proxy ("Reverse proxy" in §2) and work through the checklist in [SECURITY.md](SECURITY.md) ("Publishing an
> instance"). Never expose port 8080 itself. `make help` lists a shortcut for most commands below.

## Quick reference

The Makefile wraps these (`make help`); the commands it runs are the ones in the right-hand column.

| Task | Make | Command |
| --- | --- | --- |
| Start / stop / restart | `make up` · `make stop` · `make restart` | `docker compose up -d` · `docker compose stop` · `docker compose restart` |
| Status and health | `make ps` · `make health` | `docker compose ps` · `curl -fsS http://127.0.0.1:8080/health` |
| Follow logs | `make logs` | `docker compose logs -f insight` |
| Backup (online, safe while running) and copy it off the volume | `make backup` (into `backups/`, owner-only) | `docker compose exec insight insight backup /data/backup-$(date +%F).db` · `docker compose cp insight:/data/backup-YYYY-MM-DD.db ./` |
| Restore | `make restore BACKUP=backups/…` (asks first) | §5 |
| Export IOCs (e.g. shareable at GREEN), copy it off the volume, remove it | `make export-iocs EXPORT_ARGS="--max-tlp GREEN --review-status accepted --defang --no-evidence"` | `docker compose exec insight insight export-iocs /data/iocs-$(date +%F).json …` · `docker compose cp insight:/data/iocs-YYYY-MM-DD.json ./` · `docker compose exec insight rm /data/iocs-YYYY-MM-DD.json` |
| Exchange MISP events | [MISP guide](MISP.md) | `insight misp-export FILE --max-tlp GREEN` · `insight misp-import FILE` |
| Apply migrations explicitly | `make migrate` | `docker compose exec insight insight migrate` |
| Smoke-test a running instance | `make smoke` (password from `.env`, no demo data) | `python scripts/smoke.py http://127.0.0.1:8080 --password "$INSIGHT_PASSWORD"` |
| Version | `make version` | `docker compose exec insight insight --version` |
| API key | `make api-key-create NAME=siem TOKEN_FILE=/data/siem.key` · `make api-key-status` · `-rotate` · `-revoke` | `docker compose exec insight insight api-key …` |
| Sign-in MFA (on by default) | `make mfa-enable` · `make mfa-disable` · `make mfa-status` · `make mfa-reset` | §4, "Sign-in second factor" |
| Alert destinations | Settings › Watch terms: *Alerts* | `insight notify list`, `add`, `enable`, `disable` or `remove` ([alerts guide](ALERTS.md#manage-destinations-on-the-host)) |
| Scheduled syncs (off by default) | Settings › Sources: *Start at* and *Sync by itself* | `docker compose exec insight insight schedule all --every 24h --at 00:00` · `insight schedule` lists them (§8) |
| Default colour theme (System by default) | `make theme THEME=dark` · `make up THEME=light` | Set `INSIGHT_THEME` in `.env`, then `docker compose up -d` (§4, "Colour theme") |
| Full threat-group library (optional, on request) | `make threat-library-sync`, then `make restart` | `docker compose run --rm insight insight threat-library-sync` (§8, "Threat library") |


## 1. System overview

```
Browser ──HTTP (127.0.0.1:8080)──► uvicorn (1 worker)
                                    ├─ FastAPI: /login, /logout, /api/*, /health, /static
                                    └─ NiceGUI workspace (/) over a WebSocket
                                         │
                                  services/ (only SQL layer) ────► SQLite /data/insight.db
                                         │                          (or PostgreSQL)
                                  connectors.py ──HTTPS (on demand or on a schedule you set)──► CISA, GitHub (CISA CSAF), SANS ISC, UK NCSC, FIRST, NVD
```

| Item | Location / value |
| --- | --- |
| Container user | UID/GID 10001; root filesystem read-only; writable: `/data` (volume), `/tmp` (tmpfs) |
| Database | `/data/insight.db` (SQLite) or `INSIGHT_DATABASE_URL` |
| NiceGUI storage | `/data/.nicegui` |
| Volume | `<project>_insight-data` (`docker volume ls`) |
| Port | `127.0.0.1:8080` only |
| Sessions | In the database (8 hours): a restart or upgrade keeps you signed in; a new password, MFA setting or temporary-access mode invalidates existing sessions. **Sign out everywhere** on the sign-out page ends every session. Rate limits stay in memory, so run exactly **one** worker. |
| Outbound network | Only when an operator presses **Sync now** or approves a CVE lookup |

## 2. Configuration

Set in `.env` (Compose reads it) or the process environment. Real environment variables override `.env`.

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `INSIGHT_PASSWORD` | yes | - | At least 12 characters. `insight init` generates one. |
| `INSIGHT_SESSION_SECRET` | yes | - | At least 32 random characters. Signs session cookies and derives the MFA encryption key. Changing it invalidates cookies and requires re-pairing any stored authenticator. |
| `INSIGHT_DATA_DIR` | no | `data` (`/data` in the image) | SQLite file and NiceGUI storage location |
| `INSIGHT_DATABASE_URL` | no | `sqlite:///<data dir>/insight.db` | e.g. `postgresql+psycopg://user:pass@host/insight` |
| `INSIGHT_ALLOWED_HOSTS` | no | `localhost,127.0.0.1` | Host headers accepted. Anything else gets HTTP 400. |
| `INSIGHT_SECURE_COOKIES` | no | `0` | Set `1` only behind HTTPS |
| `INSIGHT_CSP` | no | `report` | Browser content security policy: `report` logs reported violations; `enforce` also blocks them. Other values refuse startup. See "Browser policy" below. |
| `INSIGHT_TRUSTED_PROXIES` | no | none | Reverse proxy address(es), IPs or CIDRs (`172.18.0.1`, `10.0.0.0/24`). See "Reverse proxy" below. `*` and malformed entries stop start-up. |
| `INSIGHT_MFA` | no | `on` | `on` requires an authenticator-app code at sign-in (`make mfa-enable` pairs the app and sets it). Anything other than on/off stops start-up. |
| `INSIGHT_DEV_NO_AUTH` | no | `off` | Temporary password-free operator access. Only `on` enables it; blank or `off` disables it. Invalid values or enabling it with MFA stop start-up. Only loopback source/development builds permit it; release images refuse it. See "Temporary password-free access" in §4. |
| `INSIGHT_PUBLIC_VIEW` | no | `off` | Read-only public view: visitors who are not signed in read the TLP:CLEAR intelligence as viewers, with no writes, no downloads through the API and no settings. Only `on` enables it. Start-up refuses it unless `INSIGHT_MAX_TLP=CLEAR`, and together with `INSIGHT_DEV_NO_AUTH`. See "Public view" in §4. |
| `INSIGHT_REQUIRE_HARDENED` | no | automatic | `on` refuses to start unless `INSIGHT_SECURE_COOKIES=1` and `INSIGHT_MFA=on` (and `INSIGHT_DEV_NO_AUTH` is off), naming each missing setting. Required by default for non-loopback binds. Explicit off is logged every start and shown in Settings. Empty means automatic; a typo stops startup. CLI commands still run, so `make mfa-enable` can fix a refusal. |
| `INSIGHT_MAX_TLP` | no | `AMBER+STRICT` | Most restrictive label stored. Reports at or raised to a higher label (i.e. TLP:RED) are refused on upload. `RED` allows everything. |
| `INSIGHT_RUN_JOBS` | no | `on` | Run scheduled syncs in this process ([ADR 0018](adr/0018-opt-in-scheduled-syncs.md)). Nothing is scheduled until you choose a schedule (§8). Set `off` in every process but one if you run several. Anything other than on/off stops start-up. |
| `INSIGHT_THEME` | no | `system` | Colour theme for browsers that have not picked one: `system` (follow each device's light/dark setting), `light` or `dark`. Each browser can override it with the Light/Dark/System buttons in the workspace header (`make theme THEME=dark` sets it). Anything else stops start-up. |
| `INSIGHT_PUBLIC_URL` | no | (none) | The address people open Insight at; alerts link to `/?report=<id>` ([docs/ALERTS.md](ALERTS.md)) |
| `INSIGHT_SMTP_HOST`, `INSIGHT_SMTP_PORT`, `INSIGHT_SMTP_SECURITY`, `INSIGHT_SMTP_USERNAME`, `INSIGHT_SMTP_PASSWORD`, `INSIGHT_SMTP_FROM` | for e-mail alerts | port 587, `starttls` | The mail server for e-mail alerts. `SECURITY` is `starttls`, `tls` (port 465) or `none` (only for a relay on this host). Treat the password like `INSIGHT_PASSWORD` |
| `INSIGHT_ALERT_PRIVATE_TARGETS` | no | `off` | `on` lets webhooks reach private networks (a chat or automation server on your LAN); link-local addresses stay blocked ([ADR 0022](adr/0022-alerts.md)) |
| `INSIGHT_ABUSECH_AUTH_KEY` | no | (none) | Account key for the optional URLhaus, ThreatFox and MalwareBazaar Community APIs. Sent in the `Auth-Key` header to the enabled publisher API. |
| `INSIGHT_GREYNOISE_KEY` | no | (none) | Enables manual GreyNoise Community IP lookups from Entity explorer and the API. [IP context](#greynoise-community-ip-context) |
| `INSIGHT_CIRCL_PDNS_USER` / `INSIGHT_CIRCL_PDNS_PASSWORD` | no | (none) | Your approved CIRCL passive DNS credentials. Fixed HTTPS host, Basic header only; requires Settings opt-in and each uncached approval. [Guide](INFRASTRUCTURE_PIVOTS.md) |
| `INSIGHT_SHODAN_KEY` | no | (none) | Your own Shodan API key. Enables manual Shodan host lookups of reviewed CLEAR IPs (paid, optional). Sent only to `api.shodan.io`, never logged. [Shodan](#shodan-exposure-context) |
| `INSIGHT_CENSYS_PAT` | no | (none) | Platform personal access token for manual reviewed CLEAR IPv4/IPv6 lookups. Requires private sign-in; never scheduled. [Censys](CENSYS.md) |
| `INSIGHT_CENSYS_ORG_ID` | no | (none) | Optional Censys organization UUID for its account access and credit balance. Omit for an individual account. |
| `INSIGHT_NVD_API_KEY` | no | (none) | A free NIST NVD API key: CVE lookups at NVD every 0.7 s instead of every 6.5 s ([ADR 0023](adr/0023-automatic-cve-lookups.md)). Sent only in NVD's `apiKey` header, never logged |
| `INSIGHT_VULNCHECK_API_KEY` | no | (none) | Your own VulnCheck community token. Needed for VulnCheck KEV lookups (exploitation reports and public exploit links, [ADR 0028](adr/0028-exploit-availability.md)); without it they do not run. Sent only as a Bearer header, never logged |
| `INSIGHT_MISP_URL` and `INSIGHT_MISP_KEY` | no | (none) | The trusted HTTPS instance and its API key, read by host CLI MISP transfers. File exchange also works offline. |
| `INSIGHT_MISP_PRIVATE_NETWORK` | no | `off` | `on` lets the MISP instance be on a private network; loopback, link-local and reserved addresses stay blocked ([MISP.md](MISP.md)) |
| `INSIGHT_SOURCES_PRIVATE_NETWORK` | no | `off` | Set to `on` to allow an operator-defined source on your private network. Each source can contact only its configured host. |
| `NICEGUI_STORAGE_PATH` | no | `/data/.nicegui` in the image | Must be writable |
| `INSIGHT_OTX_API_KEY` | no | (none) | The operator's OTX subscription key. Set it on the host and switch on the AlienVault OTX source. |

Never commit `.env`: a pre-commit hook and CI block it. Treat the file like the password it contains.

Invalid values for `INSIGHT_TRUSTED_PROXIES`, `INSIGHT_MAX_TLP`, `INSIGHT_MFA`, `INSIGHT_DEV_NO_AUTH`, `INSIGHT_REQUIRE_HARDENED`, `INSIGHT_RUN_JOBS`, `INSIGHT_THEME` or the alert settings stop start-up with a message naming the
variable, rather than running with a setting that silently does nothing.

### Secure defaults and start-up check

RM-04 changes startup defaults without changing the database schema. Before an upgrade:

1. Back up the database and retain its current `INSIGHT_SESSION_SECRET`. It encrypts the authenticator
   pairing; changing it requires deliberate recovery or re-pairing.
2. Pair an authenticator with `insight mfa setup`. In Docker, use
   `docker compose run --rm insight insight mfa setup`; this works even if the server refuses to start.
   An omitted or empty `INSIGHT_MFA` now means `on`. Until pairing, the password sign-in is locked.
3. For every non-loopback bind, configure HTTPS, `INSIGHT_SECURE_COOKIES=1`, allowed hosts and the
   addresses of trusted reverse proxies. The image binds `0.0.0.0` inside the container, so host-side
   loopback port publishing does not remove this requirement. Do not expose its plain HTTP port.
4. Remove `INSIGHT_DEV_NO_AUTH=on` before starting a release image. For public reading use
   `INSIGHT_PUBLIC_VIEW=on` with `INSIGHT_MAX_TLP=CLEAR`. Existing label and public-view checks still apply.
5. Restart, sign in with the password and a fresh code, and open **Settings → Start-up self-check**.
   Every item from `Settings.hardening_gaps()` has a fix-it link. Admin sessions alone can read this page;
   API keys and public visitors cannot. After changing host settings, restart and check again.

`INSIGHT_REQUIRE_HARDENED` has three choices: absent/empty chooses automatically from the actual bind;
`on` requires the checks even on loopback; explicit `off` opts out and is logged on every start and shown
in Settings. It never overrides the release-image or loopback-only development restrictions. An SSO-only
instance uses its provider's second factor; an enabled password fallback still requires local MFA.

`insight serve --host` supplies the actual bind through a private process context. Direct ASGI factory
launches have an unknown bind and always require hardening by default; an environment value cannot
claim that the listener is local. Unknown host names are also treated as non-loopback, without a DNS
lookup. Use `insight serve` for local development. The self-check reports configured settings, not a
live security assessment; an enabled but unpaired authenticator still locks password sign-in.

### Reverse proxy (public deployment)
Put Insight behind a TLS-terminating reverse proxy (Caddy, nginx, Traefik); never expose port 8080 itself. The
Compose port stays bound to 127.0.0.1, so only the proxy on the same host can reach it.

1. In `.env`: `INSIGHT_ALLOWED_HOSTS=insight.example.org`, `INSIGHT_SECURE_COOKIES=1` and
   `INSIGHT_TRUSTED_PROXIES=<address the proxy connects from>`.
2. Find that address: before setting it, make one request through the proxy and read the client address in
   `docker compose logs insight` (uvicorn's access line, e.g. `172.18.0.1:53422 - "GET /login"`). With the
   proxy on the host, this is the Compose network's gateway:
   `docker network inspect insight_default -f '{{(index .IPAM.Config 0).Gateway}}'` (the network name follows
   your directory name).
3. The proxy must pass the original `Host` header, set `X-Forwarded-For` and `X-Forwarded-Proto`, and forward
   WebSocket upgrades (the workspace uses them). Caddy does all of this by default:
   `insight.example.org { reverse_proxy 127.0.0.1:8080 }`. For nginx:

   ```nginx
   location / {
       proxy_pass http://127.0.0.1:8080;
       proxy_set_header Host $host;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_http_version 1.1;
       proxy_set_header Upgrade $http_upgrade;
       proxy_set_header Connection "upgrade";
   }
   ```
4. Pair an authenticator (`docker compose run --rm insight insight mfa setup`). MFA is on by default.
   The non-loopback listener already requires secure cookies and password MFA; startup names any gap.
5. `docker compose up -d`. The log shows `Trusting X-Forwarded-For/-Proto from: …`. Sign in through the
   public URL to confirm.

With no explicit setting, every non-loopback bind requires hardening. `INSIGHT_REQUIRE_HARDENED=off` is
an explicit opt-out, logged on every start and shown in Settings even when no gaps remain. A loopback bind
uses the automatic local policy; its built-in password still needs MFA.

Without step 1, sign-in through an HTTPS proxy fails with `403` (Insight sees `http`, the browser's `Origin`
says `https`), and every client appears to come from the proxy's address. Forwarded headers from any other
address are ignored, so clients cannot forge their address or scheme.

### Browser policy

This release defaults to `INSIGHT_CSP=report`. The browser reports content security policy violations but
does not block them. `INSIGHT_CSP=enforce` uses the same rules and blocks violations. Other values refuse
startup. Restart after changing the setting. The existing host, Origin, sign-in and permission checks apply
in both modes.

HTML, API and static responses carry the policy, Permissions-Policy and same-origin opener/resource headers.
Trusted page scripts and styles receive a fresh nonce, a random value for that response only. Page content
never receives one. NiceGUI's component templates, styles and browser commands come from reviewed static
assets; no runtime string compiler is enabled, even in report mode.

The browser sends short diagnostics to `/csp-report`. They appear in the protected audit log as `security.csp`
on `browser-policy`, with `verified: false`. A report is an untrusted claim, not proof of an attack. Insight
keeps only the directive, disposition, resource category and status; it discards web addresses, source samples,
policy text and nonces. Reports from public visitors use the `public:csp-report` actor and cannot grant
workspace or API access. Separate byte and rate limits can discard reports during a storm.

Before switching to enforce, exercise the browser workflow and review these diagnostics. The milestone gate
runs the full browser/axe suite and ZAP against enforce mode. An empty audit log alone is not a compatibility
test: reporting is best effort and browsers can omit or delay reports.

For maintainers changing NiceGUI or UI code, use the hash-locked environment and local Node.js:

```sh
python scripts/build_csp_assets.py
python scripts/build_csp_assets.py --check
```

Review the generated changes and rerun the enforced browser gate. These commands work offline and install
nothing. Startup refuses framework files that differ from the reviewed manifest. Unknown templates, dynamic
expressions or browser commands fail closed; add a finite reviewed implementation instead of widening the
policy. [ADR 0054](adr/0054-content-security-policy.md) describes the integration and its limits.

## 3. First start

1. `insight init` (or the one-liner in the README) creates `.env` with mode 0600. It refuses to overwrite an
   existing file.
2. `docker compose up --build -d`, then wait for `docker compose ps` to show `healthy` (within 30 s).
3. Open http://localhost:8080 and sign in with `INSIGHT_PASSWORD`.
4. Optional: **Load demo** to confirm the workspace renders. The demo is idempotent and uses only
   documentation addresses.

Local Python: `pip install --require-hashes -r requirements.lock && pip install --no-deps .`, then
`insight init`, then `insight serve`.

## 4. Routine operations

### Daily
- Confirm the container is `healthy`.
- Review **Sources → Recent sync activity** for `error` runs (see §8).
- Scan logs for `Failed sign-in attempt` and `Sign-in refused` (see §11).

### Weekly
- Take a backup and copy it off the host (§5).
- Check volume usage: `docker system df -v | grep insight-data`.
- If you track releases, compare `insight --version` with the latest GitHub Release (§6).

### Rotating credentials
Rotate at least every 90 days, when anyone who knew them leaves, and **immediately** if they may have leaked.
1. Generate new values: `python -c "import secrets; print(secrets.token_urlsafe(18)); print(secrets.token_urlsafe(48))"`.
2. Replace `INSIGHT_PASSWORD` and `INSIGHT_SESSION_SECRET` in `.env`.
3. `docker compose up -d` (recreates the container with the new environment).

Everyone is signed out, and cookies issued with the old secret stop working. If an authenticator is paired,
replace the pairing on the host using the new `INSIGHT_SESSION_SECRET`. See
[Sign-in second factor](#sign-in-second-factor-mfa).

### Temporary password-free access

`INSIGHT_DEV_NO_AUTH=on` is available only to a source checkout or an intentionally built development
image listening on a literal loopback address. `insight serve --host localhost` selects `127.0.0.1`
without a name lookup; use `--host ::1` for IPv6 loopback. The release image refuses it on every bind,
even if `INSIGHT_REQUIRE_HARDENED=off` or `INSIGHT_RELEASE_IMAGE=off` is set at runtime. Use the read-only
public view to share TLP:CLEAR intelligence without a sign-in.

For a local disposable source fixture, keep the password and session secret, explicitly set
`INSIGHT_MFA=off` and `INSIGHT_DEV_NO_AUTH=on`, then run `insight serve --host 127.0.0.1`.
Do not forward that listener through a public proxy. Anyone reaching it gets the full operator workspace.
The existing session, CSRF, origin, rate-limit and API-key controls still apply. To restore protection,
remove `INSIGHT_DEV_NO_AUTH`, restore MFA and restart. All sessions from open mode then stop working.

A development-only image can be built with `docker build --build-arg INSIGHT_RELEASE_IMAGE=off ...`.
Its listener must still be loopback. The normal image build defaults to the release marker; the constant
is written into its wheel before installation and cannot be changed with a container environment setting.

### Public view

`INSIGHT_PUBLIC_VIEW=on` opens a **read-only** view of the workspace to visitors who are not signed in
([ADR 0046](adr/0046-sso-sign-in-and-roles.md)). It replaces temporary password-free access for public
demonstrations.

What a visitor gets:
- the Intel Brief, Triage, Investigate and the hunt guide builder, reading TLP:CLEAR reports, indicators,
  techniques and threat groups;
- nothing above TLP:CLEAR, even reports stored before the limit was lowered: every workspace read is limited
  to CLEAR for them;
- no changes of any kind (not even audit events), no outside lookups or provider context;
- PDF and Markdown downloads for built TLP:CLEAR hunt guides, delivered directly to the current browser
  after rechecking visible evidence. Other downloads use the API, which still needs a sign-in or a key;
- no Settings or Share, and none of the team's working material: analyst notes, watch terms, intelligence
  requirements, hunt records, saved hunt packages and products.

Page loads are rate-limited by address (300 a minute). Behind a reverse proxy, set `INSIGHT_TRUSTED_PROXIES`
(see "Reverse proxy"); otherwise every visitor shares the proxy's address and so one budget. A visitor's
Threat Hunt clicks (build guide, copy query, download PDF or Markdown) share a second budget of 20 a minute
per address; a refused click asks them to wait. Other interactive clicks are not counted separately, so on a
public site also rate-limit at the reverse proxy. People who sign in (the operator, and anyone with a
role who signs in through the identity provider) get the full workspace for their role; the sign-in page links back to the public view.

**Move a public site from open access to the public view:**
1. In `.env`: `INSIGHT_DEV_NO_AUTH=off`, `INSIGHT_MAX_TLP=CLEAR`, `INSIGHT_PUBLIC_VIEW=on`. Start-up refuses
   any other combination. Recommended too: `INSIGHT_SECURE_COOKIES=1`, `make mfa-enable`, then
   `INSIGHT_REQUIRE_HARDENED=on`.
2. Restart (`docker compose up -d`). The start-up log says `INSIGHT_PUBLIC_VIEW=on`. If it warns that reports
   are labelled above `INSIGHT_MAX_TLP=CLEAR`, visitors never see them; review them anyway (§9).
3. Check from a private browser window: `/` shows **Public view** and a **Sign in** link but no Settings, no
   **Import Intel** and no **Export IOCs**; `curl -s -o /dev/null -w '%{http_code}' https://<host>/api/stats`
   prints `401`; signing in still opens the whole workspace.

To close it again, set `INSIGHT_PUBLIC_VIEW=off` and restart: visitors are sent to the sign-in page.

### Identity provider sign-in

People can sign in through your organisation's OpenID Connect provider ([ADR 0046](adr/0046-sso-sign-in-and-roles.md)).
The workspace password stays as the built-in operator, an admin, until you turn it off.

**Settings** (in `.env`; Compose passes them through):

| Setting | Meaning |
| --- | --- |
| `INSIGHT_OIDC_ISSUER` | The provider's issuer, exactly as its discovery document states it, `https://` on port 443 |
| `INSIGHT_OIDC_CLIENT_ID`, `INSIGHT_OIDC_CLIENT_SECRET` | Insight's confidential client at the provider |
| `INSIGHT_PUBLIC_URL` | The `https://` address people open Insight at; the redirect URI is this plus `/login/sso/callback` |
| `INSIGHT_OIDC_SCOPES` | Optional; default `openid email profile` (must include `openid`) |
| `INSIGHT_OIDC_GROUPS_CLAIM` | Optional; the ID token claim that lists the person's groups, default `groups` |
| `INSIGHT_OIDC_ADMIN_GROUPS`, `..._ANALYST_GROUPS`, `..._VIEWER_GROUPS` | Optional, comma-separated: the highest matching group sets the role at every sign-in. Names must match exactly what the provider sends |
| `INSIGHT_OIDC_PRIVATE_NETWORK` | `on` for a provider on your private network (loopback and link-local stay blocked) |
| `INSIGHT_OIDC_CA_FILE` | A PEM file of the certificate authorities that sign the provider's certificate (an internal CA). They replace the public ones for requests to the provider only; mount the file read-only into the container |
| `INSIGHT_SSO_ONLY` | `on` turns the password sign-in off; `insight users` on the host stays the break-glass |

Start-up refuses a half-set provider, an `http://` issuer or public URL, and the provider together with
`INSIGHT_DEV_NO_AUTH=on`. Insight reaches the provider only through its outbound checks: HTTPS on port 443, to
the issuer and to the token and key-set hosts its discovery document names. Put a provider that listens on
another port behind your reverse proxy.

**Who gets in.** Without group settings, a person who signs in for the first time waits with no access until an
admin gives them a role in Settings → People (or on the host: `insight users list`, then
`insight users role <email> analyst`; see "People and roles"). With group settings, the groups decide at every sign-in; leaving every group takes the role away. A
role an admin gave by hand stays unless the groups give one.

**Keycloak:**
1. In your realm, create a client: client type OpenID Connect, client authentication on (confidential),
   standard flow only. Valid redirect URI: `https://<insight>/login/sso/callback`. Under Advanced, set
   *Proof Key for Code Exchange Code Challenge Method* to `S256`.
2. Copy the client secret from the Credentials tab. The issuer is `https://<keycloak>/realms/<realm>`.
3. For roles from groups: add a *Group Membership* mapper to the client's dedicated scope, token claim name
   `groups`, added to the ID token. With *Full group path* on, names look like `/insight-analysts`; use them
   that way in `INSIGHT_OIDC_*_GROUPS`.

**Authentik:**
1. Create an OAuth2/OpenID Provider: client type Confidential, redirect URI
   `https://<insight>/login/sso/callback`, signing key set (RS256 or ES256), scopes `openid`, `email`,
   `profile`. Then an Application that uses it.
2. The issuer is `https://<authentik>/application/o/<application slug>/`, with the trailing slash. Authentik
   puts group names in the `groups` claim through its `profile` scope.

**Microsoft Entra ID, Google, Okta:** register a web application with the same redirect URI and a client
secret. Entra's issuer is `https://login.microsoftonline.com/<tenant ID>/v2.0`; its groups claim sends group
object IDs unless you configure names. Google offers no groups claim, so approve people by hand.

**Sessions.** A person's session lasts 8 hours like the operator's. Changing the issuer, the client ID or
`INSIGHT_SSO_ONLY`, or turning provider sign-in on or off, ends every session (as a new password does), so
plan the change. Insight's own MFA guards only the password sign-in; require a second factor in the provider.

**Check:** the sign-in page shows **Sign in with your organisation**; signing in sends you to the provider and
back. The log records `Signed in through the identity provider: user:<id>`, and refusals with their reason
(never a token or secret). Once someone who signs in through the provider is an admin, you can set
`INSIGHT_SSO_ONLY=on`.

### Staging against your identity provider

Try a provider change on a staging instance before production. The milestone gate does the same against a
containerised Keycloak on every release (`docs/CI_CD.md`, "Sign-in through Keycloak").

1. Run a second instance with its own database, `INSIGHT_SESSION_SECRET` and address, for example
   `https://insight-staging.example.org`. Copy no production data you are not allowed to copy.
2. At the provider, register a separate client for it, with the redirect URI
   `https://insight-staging.example.org/login/sso/callback` and its own secret. Never reuse the production client.
3. Create one test person per role, plus one in no group, and put them in the groups you map (or plan to
   approve them in Settings → People). Use test accounts, not real people's.
4. Set the `INSIGHT_OIDC_*` settings as for production (plus `INSIGHT_OIDC_CA_FILE` for an internal CA), start
   it, and check: the newcomer is told to wait; the viewer reads but cannot import reports; the analyst can
   import and sync but sees switches and schedules only in words; the admin sees Settings → People with all
   of them, their roles and where each came from; `insight users list` on the host shows the same people.
5. Try what should fail: a disabled person is refused; leaving a group takes the role away at the next
   sign-in; `INSIGHT_SSO_ONLY=on` hides the password form; the log has the reason for each refusal and no
   token or secret.
6. Then change production, the same way. Changing the issuer, the client ID or `INSIGHT_SSO_ONLY` signs
   everyone out once.

### API keys
`insight api-key list` shows each key's owner, scopes, expiry, source-IP restriction and last use. Use a
separate credential for each service. Select `--scope taxii` for a TAXII consumer, `--scope mcp` for an outside
reader and `--scope write-sightings` for a sightings sender. MCP and write scopes cannot share a credential.

Create and rotate require `--token-file FILE`, a new mode-0600 file in an existing directory you control.
For Docker choose a new path such as `/data/next.key`; symlinks and existing names are refused. Tokens never
appear in command output. Transfer the file securely to the client's secret store and remove transfer copies.

Rotate before expiry with
`insight api-key rotate --key-id ID --overlap-seconds 3600 --token-file /data/next.key`, update the client, and
let the old token retire after that window. Omit overlap to stop it at once. `revoke --key-id ID` immediately
ends all overlapping tokens in that family, without stopping other integrations. If there are several active
families, commands without an ID refuse to guess. Session-secret changes do not affect API keys.

File-write failures and rejected transactions leave the previous credential working; an empty reserved
file may remain after failed delivery. A fully persisted token file is retained if commit reports an error,
so an active replacement remains recoverable. After interruption or a lost database acknowledgement, check
`api-key list` before retrying and keep the private file until the state is known. A failed acknowledgement
may leave the replacement active and the old key retired. Revoke any unwanted generation by ID; family
revocation still ends all overlap tokens.

Settings shows inventory and safe activity only to admins. `insight api-key audit --key-id ID` shows the
same action names and times. Migration 0036 labels the old key Legacy and preserves its current access.
Its rotation requires explicit scopes; split any combined MCP/REST writer into two keys. Downgrading revokes
new scoped keys and overlap originals rather than losing their restrictions. `429` with `Retry-After`
means a client exceeded its per-key budget ([API reference](API.md)).

### Sign-in second factor (MFA)
This second factor protects the workspace password (the built-in operator). People who sign in through your
identity provider get their second factor there: require it in the provider's sign-in flow.

MFA is **on by default**: sign-in needs the password and a code from a paired authenticator
app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis, Bitwarden, ...). Two separate things are
involved: **pairing** the app (stored in the database) and the **switch** `INSIGHT_MFA=on|off` (in `.env`).

| With Docker (Makefile) | What it does |
| --- | --- |
| `make mfa-enable` | Pairs an app if none is paired (shows a secret, then asks for one code; nothing is saved until a code matches), sets `INSIGHT_MFA=on` in `.env`, restarts Insight |
| `make mfa-disable` | Sets `INSIGHT_MFA=off` and restarts. The app stays paired, so `make mfa-enable` later needs no new pairing |
| `make mfa-status` | Whether MFA is on and whether an app is paired |
| `make mfa-reset` | Forgets the paired app (lost or replaced phone) |

Without make: `docker compose run --rm insight insight mfa setup`, then set `INSIGHT_MFA=on` in `.env` and run
`docker compose up -d`. Local Python: `insight mfa setup`, set `INSIGHT_MFA=on`, restart `insight serve`.

Pairing prints a secret and an `otpauth://` URI: enter the secret in the app manually as a time-based account,
or turn the URI into a QR code on your own machine. With MFA on, each code works once. If `INSIGHT_MFA=on` but no
app is paired, sign-in is **locked** (the sign-in page says so) rather than falling back to the password alone;
start-up logs an error. If codes are refused, check the time on both the phone and the server (NTP).

**Upgrading an existing pairing.** Use the same `INSIGHT_SESSION_SECRET` for the migration, server and host
CLI. Revision `0017` encrypts the stored pairing secret and preserves the last accepted time step. Continue
using the same app entry and wait for its next code if you just used one.

**Recovering an existing pairing.** A wrong session secret produces the same sign-in error as an incorrect
code. If this starts after an environment change or database restore, recover the `INSIGHT_SESSION_SECRET`
that matches the encrypted database. Keep the existing pairing, recreate
the container with `docker compose up -d --no-deps insight` (or restart the Python server with the corrected
environment), and sign in with a fresh code.

**Replacing a pairing.** If the old host secret is unavailable, you deliberately rotated it, or the paired
phone was lost, use a trusted shell with the intended session secret and database. Run `insight mfa reset`,
then `insight mfa setup`. Reset discards the old pairing. Add the new secret to the authenticator and confirm
one code when prompted. With MFA enabled, sign-in requires the next fresh code. The Docker equivalents for
an MFA-enabled deployment are `make mfa-reset` followed by `make mfa-enable`.

### Colour theme and text size
The workspace and the sign-in pages come in a light and a dark theme. **System** (the default) follows each
device's light/dark setting and changes with it, e.g. when a phone switches to dark mode in the evening.

- **In the browser:** the **Light / Dark / System** buttons at the top right of the workspace (icons only on a
  phone) switch at once. The choice is remembered by that browser in the `insight_theme` cookie for a year, so
  a phone and a desktop can differ. It is a display preference, not a credential.
- **Instance default** (browsers that have not picked one): `INSIGHT_THEME=system|light|dark` in `.env`.

| With Docker (Makefile) | What it does |
| --- | --- |
| `make theme THEME=dark` | Sets `INSIGHT_THEME=dark` in `.env` (the file stays private) and restarts Insight |
| `make up THEME=light` | The same while building and starting; without `THEME`, `make up` leaves `.env` alone |
| `make theme` | Shows the usage and the current value |

Without make: set `INSIGHT_THEME` in `.env` and run `docker compose up -d` (local Python: restart `insight serve`).
A browser that has already picked a theme keeps it; choosing **System** there hands it back to the device.

**Larger text** (next to the theme buttons) gives that browser a 19 px base size with more space between
letters, words and lines, for anyone who finds dense text hard to read. It is remembered per device in the
`insight_text` cookie and also applies to the sign-in page. **What the words mean** explains every abbreviation and
specialist term in plain language. Messages stay on screen until you press **Dismiss**. The readability standard
the GUI meets is [ADR 0017](adr/0017-readability-standard.md).

### Who did what
`GET /api/audit` (and the `audit_events` table) records an `actor` per event: `operator`, `user:<id>` (a person
who signed in through the identity provider), `api-key:<key ID>`, `cli`, `connector:<source>` or `system`.
Events from before schema revision `0005` have an empty actor. `insight users list` shows who each `user:<id>`
is; audit events never hold a person's e-mail address.

### People and roles
Each person, the operator and each API key acts with a role: `viewer`, `analyst` or `admin`
([ADR 0046](adr/0046-sso-sign-in-and-roles.md), [the matrix](API.md#roles)). The password sign-in is the built-in
operator, always an `admin`. People sign in through the organisation's identity provider ("Identity provider
sign-in" above); until an admin or their provider groups give them a role, they wait with no access.

**Settings → People** (admins only) lists everyone who has signed in through the provider, people waiting
first. For each person an admin can give or change the role (`none` puts them back to waiting), turn them off
or on, sign them out everywhere, or remove them (after a confirmation; their audit events stay). A role that
comes from provider groups is changed in the provider. Your own account has no controls there: another admin,
or `insight users` on the host, changes it, so nobody removes the last admin by accident. **Recent activity**
below the list (open it) shows the latest 50 audit events with people named; the API's audit log keeps IDs
(`user:<id>`), because viewers and read keys may read it.

On the host, `insight users` does what an admin does in Settings → People, and works when nobody who can sign
in is an admin:

```sh
insight users list                          # people waiting for approval first
insight users role ann@example.org analyst  # approve, or change a role (viewer, analyst, admin, none)
insight users disable ann@example.org       # cannot sign in; sessions end
insight users enable ann@example.org
insight users sign-out ann@example.org      # end their sessions everywhere
insight users remove ann@example.org        # asks first; their audit events stay
# Docker: docker compose exec insight insight users list
```

Every change ends the person's sessions at once and is audited (`user.role`, `user.disable`, `user.enable`,
`user.sign_out`, `user.remove`, actor `cli`). **Sign out everywhere** in the workspace ends only your own
sessions; other people stay signed in.

### Sign-in throttling (expected behaviour)
Each failed sign-in waits about 1 s before it is answered. After 30 failures in one minute, wrong passwords
get HTTP 429 for the rest of that minute (still after the delay), and the log says `Sign-in refused`. The right
password always signs in, even during a flood of bad guesses ([ADR 0002](adr/0002-login-delay-not-lockout.md)):
there is no lockout.

## 5. Backup and restore

### Back up (online, no downtime)
```sh
docker compose exec insight insight backup /data/backup-$(date +%F).db     # refuses to overwrite
docker compose cp insight:/data/backup-$(date +%F).db ./backups/
docker compose exec insight rm /data/backup-$(date +%F).db                  # optional: free volume space
```
`insight backup` takes a consistent snapshot of live records with SQLite's `VACUUM INTO`. This leaves historical
free pages out of the copy. It runs `PRAGMA integrity_check` on the destination and prints
`integrity ok` on success. Store backups with the same protection as the data (they contain TLP:RED material
if you do). For PostgreSQL, use `pg_dump --format=custom` instead.

Keep a protected copy of the matching `INSIGHT_SESSION_SECRET` in your secret store, separate from database
backups. An encrypted pairing in a restored database needs that secret. Pre-`0017` backups, snapshots and
old database pages or logs may still contain the plaintext MFA seed. Retain or expire them under your
credential-backup policy. Take a fresh backup after upgrading.

Host cron example (daily at 02:30, keep 14):
```cron
30 2 * * * cd /opt/insight && docker compose exec -T insight insight backup /data/b-$(date +\%F).db && docker compose cp insight:/data/b-$(date +\%F).db /srv/backups/ && docker compose exec -T insight rm /data/b-$(date +\%F).db && find /srv/backups -name 'b-*.db' -mtime +14 -delete
```

### Restore
`make restore BACKUP=backups/backup-YYYY-MM-DD-HHMMSS.db` performs these steps after asking for confirmation
(`CONFIRM=yes` skips the question). By hand:

1. `docker compose stop`
2. Copy the backup into the volume as the live database, preserving ownership:
   ```sh
   docker compose run --rm --no-deps -v "$PWD/backups:/restore:ro" --entrypoint sh insight \
     -c 'cp /restore/backup-YYYY-MM-DD.db /data/insight.db'
   ```
3. `docker compose up -d`. Migrations run automatically if the backup is from an older version.
4. Sign in, using the paired authenticator if enabled, and check **Source documents** and a known report.

Every milestone gate runs an automated backup and restore drill (`scripts/backup_restore_drill.py`). Run it
yourself after changing the backup procedure.

## 6. Upgrades

### Moving from 1.2.0 to 1.3.0

Back up the database before the first start. Migration `0039` adds three empty telemetry inventory
tables. Verify that the migration reached `0039` and that saved packages and digest links still open.
If you paused ESET collection, the upgrade leaves it paused. To resume, check the source in Settings,
run a manual sync, review the results for older articles with changed links, then enable its schedule.

For rollback, use the previous image with the pre-upgrade backup. Downgrading the schema drops the
inventory tables, and 1.2.0 cannot read the new snapshots that 1.3.0 saves during guide reviews.
Restoring a backup loses changes made after that backup.

### Before
1. Read the new version's section of `CHANGELOG.md`, especially **Upgrade notes**.
2. Take a backup (§5) and copy it off the host.
3. Verify the published image's signature with cosign v3 or later (releases are signed with cosign, keyless):
   ```sh
   cosign verify ghcr.io/<org>/insight@sha256:<digest> \
     --certificate-identity-regexp '^https://github.com/<org>/insight/' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

### Upgrade
- From source: `git pull && docker compose up --build -d`.
- From a published image: set `image: ghcr.io/<org>/insight@sha256:<digest>` in `compose.yaml`, then
  `docker compose up -d`.

Migrations run at start-up. When upgrading from 1.2.0, look for these lines in `docker compose logs insight`.

```
WARNING  insight.migrations: Database schema upgraded 0038 -> 0039
INFO:     Application startup complete.
```

An up-to-date database logs `Database schema at revision 0039 (up to date)`. `insight migrate` is idempotent
and prints the before and after revision.

### After
- `curl -fsS http://127.0.0.1:8080/health` returns `{"status":"ok"}`.
- `docker compose exec insight insight --version` shows the new version. A signed-in browser session can also read the `version` field from `GET /api/session`.
- Sign in through the usual site URL and confirm you can open Settings with an admin account.
  For a private test instance with password sign-in, use `scripts/smoke.py` with the instance URL,
  `INSIGHT_PASSWORD` in the environment and `--no-demo`. Supply a fresh code with `--otp` if MFA is on.

### Roll back
Prefer **restore, not downgrade**:
1. Stop the container.
2. Switch back to the previous image digest or git tag.
3. Restore the pre-upgrade backup (§5).

An explicit downgrade from `0017` to `0016` with a paired authenticator needs the matching session secret.
It restores the legacy plaintext seed so that the older release can verify codes. Protect the resulting
database and any copies as you would a pre-upgrade backup.

## 7. Migrations in detail

| Situation | What happens |
| --- | --- |
| Empty database | All revisions are applied from `0001` |
| 0.1.0 database (no `alembic_version` table) | Stamped at `0001` (identical to the 0.1.0 schema), then upgraded |
| Migrated database | Only newer revisions are applied |
| Downgrading below `0033` | People's sessions end first, so none can turn into the operator's; the `users` table is dropped |

On SQLite, migrations temporarily disable foreign keys (SQLite's documented procedure for table rebuilds) and
run `PRAGMA foreign_key_check` before committing. On any error the transaction rolls back and the application
does not start.

**If start-up fails during a migration:**
1. Read the traceback in `docker compose logs insight`.
2. Do not edit the database by hand. Restore the pre-upgrade backup and start the previous version.
3. Open an issue with the log; a release fixture for your version will reproduce it.

## 8. Sources, enrichment and their failures

Nothing syncs automatically unless you turn on a schedule. **Sync now** contacts exactly one publisher and
records a run (success or error) under *Recent sync activity*. **Sync all sources** (top of the workspace, or
`POST /api/sources/sync-all`) does the same for every source in turn; a failing source does not stop the
others, and the message names it.

In **Settings › Sources**, add an RSS or Atom feed under **Your sources**. Enter the publisher's HTTPS feed
URL and choose a TLP label. Reports from that feed carry at least that label. Keep the default
**metadata-only** reuse rule unless the publisher allows you to share its text.
Use a feed URL without an embedded login, query string or fragment.

For a **TAXII 2.1 collection**, enter the publisher's API root and the collection ID separately. For a
public collection leave the host variable name empty. For a private collection give the name of a host
variable starting with `INSIGHT_SOURCE_` and followed by 1 to 40 upper-case letters, digits or underscores.
Set its value to a bearer token or to a Basic login in the form `user:password`. Enter only the variable
name in Insight. If the variable is missing or empty, the source shows **Not configured**.

With Docker Compose, pass that single variable to the service. For example, set the variable on the host
and add the following to `compose.override.yaml`, then recreate the Insight container.

```yaml
services:
  insight:
    environment:
      - INSIGHT_SOURCE_PARTNER
```

A successful sync saves the publisher's last date-added value for the next poll. A failed import leaves
the previous position available for retry. See the [TAXII polling guide](TAXII.md#poll-a-publishers-collection).

Switch the source on, then select **Sync now** to fetch it. To fetch updates automatically, set its schedule.
Switching the source off also stops its schedule. Removing a source keeps the reports you already collected
and limits future exports of those reports to metadata. A source inside your private network also requires
`INSIGHT_SOURCES_PRIVATE_NETWORK=on` on the host.

**Schedules** ([ADR 0018](adr/0018-opt-in-scheduled-syncs.md)) make a source sync by itself: *Off* (default),
*Every hour*, *Every two hours*, *Every 6 hours* or *Every day*, per source or for all at once, in Settings › Sources (which also
shows the next sync), or on the host with `insight schedule SOURCE|all --every off|1h|2h|6h|24h` (`insight
schedule` alone lists them). API keys may read schedules (`GET /api/schedules`) but not change them. A schedule
you turn on syncs within a minute, then every interval, unless you choose a start time: **Start at** in the
Settings › Sources, or `--at HH:MM` (for example `insight schedule all --every 24h --at 00:00` syncs everything daily
at midnight UTC, which is 7 pm in New York in winter). Times are UTC, and every next sync keeps the slot, so a
daily sync stays on its hour. Changing **Start at** moves the schedules that are on. Scheduled syncs run inside `insight serve` while
`INSIGHT_RUN_JOBS` is on (the default); the start-up log names every enabled schedule. A failed scheduled sync
is tried again after 5, then 10 minutes, and each attempt appears in *Recent sync activity*. `GET /api/jobs`
lists recent jobs.

If reports stop arriving, first check the enabled schedules and their next sync time. An enabled source
with a successful manual sync still needs its own recurring schedule. If schedules are empty, the worker
has nothing to collect. If a due schedule exists, check `INSIGHT_RUN_JOBS`, then Recent sync activity for
retries or missing publisher credentials. A successful run with no new reports can mean the feed is unchanged.

For two-hour landing-page updates, select **Every two hours (UTC)** for both digests in
**Settings → Digest publication**, and set the enabled source schedules to **Every two hours**, starting at
**00:00 UTC**. Slots are 00:00, 02:00, 04:00, and so on. Both editions wait for the shared collection and
enabled EPSS checks. Their reporting windows remain the latest 24 hours and seven days, ending when collection
finishes. A failed prerequisite keeps the previous edition; an overdue slot is skipped rather than publishing
stale work. Migration `0035` adds this option without enabling or changing existing schedules. Downgrading to
`0034` disables two-hour digest calendars and two-hour source schedules because the older controls cannot
represent them. Other intervals keep their settings.

The digest's collection status lists unconfigured keyed providers separately. They are excluded from failed
check counts; configured providers with failed checks remain failures. Saved editions retain their original
collection status, so use **Latest edition** to inspect the current publication.

Public GET feeds use the publisher's cache validators (`If-None-Match`, `If-Modified-Since`). These feeds and the abuse.ch feeds compare the
response bytes with the last successful import. An unchanged feed records `Unchanged since the last
sync.` and nothing else. After an upgrade, every source is read once in full.

**KEV inbox policy** (TIP 1.1). Every CISA KEV sync stores the whole catalog in `kev_records`, but only some
entries become inbox reports:

- **First sync:** reports for the newest 100 entries by date added. The rest of the catalog is background,
  not news, so it does not flood the inbox (and sends no alerts).
- **Every later sync:** reports for the newest 100 entries, plus every CVE CISA added since the last sync
  (newest first, up to 500 per sync), even if it carries an older date or more than 100 arrived in between.
  These are also the entries that trigger KEV alerts.
- **Older entries stay catalog-only.** They still mark every CVE they cover: the reader's CISA KEV line, the
  brief's *Exploited now* and *Used in ransomware attacks*, and Investigate › CVEs all read
  `kev_records`, not the reports.
- Nothing is deleted when an entry falls out of the newest 100, and an entry missing from a later catalog is
  kept: absence is not evidence that CISA removed it. Reports already made are never re-made.

**abuse.ch indicator feeds.** Get an abuse.ch Auth-Key from [the account portal](https://auth.abuse.ch/),
set `INSIGHT_ABUSECH_AUTH_KEY` in the server environment and recreate the container. In **Sources → Indicator
feeds**, switch on the feeds you use and choose **Sync now**. Each sync makes one request for recent metadata.
URLhaus asks for 100 recent URL records, ThreatFox asks for the last day of indicators, and MalwareBazaar
asks for the last hour of file metadata. Insight reads up to 100 entries per sync. Short feed windows can
leave gaps when an instance is offline. The source record ID or SHA-256 connects subsequent revisions.
Reported network indicators are stored in defanged form. Publisher record links are for manual reference.

Each feed starts off. The imported public indicator records are marked TLP:CLEAR, with publisher text and
evidence withheld from exports. Check your abuse.ch access and sharing terms before enabling a schedule or
redistributing data. Community access has fair-use limits, and commercial use may require a subscription.
[URLhaus API](https://urlhaus-api.abuse.ch/) · [ThreatFox API](https://threatfox.abuse.ch/api/) ·
[MalwareBazaar API](https://bazaar.abuse.ch/api/) · [abuse.ch terms](https://abuse.ch/terms-of-use/)

#### GreyNoise Community IP context

Set `INSIGHT_GREYNOISE_KEY` on the host and restart Insight. In **Investigate › Indicators**, expand a public IPv4 address, open **GreyNoise Community context**, and approve sending the address. The action requires an accepted observation in a current TLP:CLEAR report. When an address occurs at several labels, a separately accepted CLEAR mention qualifies it.

Insight queries the fixed GreyNoise HTTPS endpoint, sending the one IPv4 address and the account key. The dialog shows GreyNoise’s classification, whether it observed internet scanning, RIOT membership, the organisation, the provider’s last-seen date, and the time Insight fetched the result. An address outside the Community dataset gets a dated “no record” result. Earlier classifications remain available through the cache when the provider fails. Verdicts and blocklists are controlled by the analyst.

Successful results and “no record” responses are reused for 24 hours. The manual API and workspace share one in-flight request and one new lookup per second. A GreyNoise `429` with `Retry-After` delays fresh lookups for that period. When it supplies no usable delay, Insight waits 24 hours. GreyNoise documents a combined allowance of up to 50 lookups per week for qualifying free accounts across its API and Visualizer. Check the allowance and terms on your account. [Community API guide](https://docs.greynoise.io/docs/using-the-greynoise-community-api) · [Provider API reference](https://docs.greynoise.io/reference/getcommunityip)

#### Shodan exposure context

Optional and paid ([ADR 0031](adr/0031-shodan.md)). Set `INSIGHT_SHODAN_KEY` on the host and restart Insight. Without it, Insight makes no Shodan calls. In **Investigate › Indicators**, expand a reviewed public IPv4 from a current TLP:CLEAR report, open **Shodan exposure context**, and approve sending the address. Insight never looks addresses up by itself.

The dialog shows the open ports Shodan saw, host names, organisation, network, ASN, country, operating system, tags, the CVEs Shodan links to the host (inferred from software versions, so not confirmed) and Shodan's last update. Insight keeps only these fields, never service banners. Answers, including "no record", are reused for 24 hours. All callers share one request per second. When Shodan refuses the key (401), or the plan, credits or access (402 or 403), the dialog says so and nothing is cached. A host lookup does not spend Shodan query credits, but what your plan allows is set by Shodan. See their plans and terms; data shown from Shodan must be attributed to it, and Insight does so. Allow egress to `api.shodan.io` if you use it. [Shodan API](https://developer.shodan.io/api) · [Plans](https://account.shodan.io/billing)

**AlienVault Open Threat Exchange (OTX).** Set `INSIGHT_OTX_API_KEY` in the host environment (or Compose
`.env`), restart Insight, then turn on **AlienVault Open Threat Exchange (OTX)** in Sources. **Sync now**
reads up to four pages of 25 subscribed pulses. Later syncs ask only for pulses changed since the newest one
read; a longer backlog, or a sync that fails part-way, continues from the next page at the following sync
(the run message says so). Insight imports only explicitly public pulses marked TLP:CLEAR
or its former name, WHITE. Recent sync activity gives the numbers imported and skipped. A missing key,
refused request or malformed response records an error. A valid empty page is a successful sync.

Insight keeps each eligible pulse's ID, title, source link and supported indicator values from its first
100 indicator entries. It leaves descriptions and reference articles at OTX. A pulse keeps the same ID
across syncs, and changes to its imported content create a report revision. Unsubscribing or a subsequent
change to private visibility leaves the previously imported public snapshot in the workspace. Source reuse
is metadata-only. Review the terms for your intended use, including the non-commercial use condition for
free access. [OTX DirectConnect and keys](https://otx.alienvault.com/api) ·
[OTX end-user agreement](https://www.levelblue.com/legal/otx-eula-terms)

**CVE lookups** (FIRST EPSS and NIST NVD) send only the CVE number. People start one with *Look up this CVE*
after agreeing to the request. **Automatic lookups** ([ADR 0023](adr/0023-automatic-cve-lookups.md)) are off
until you switch a provider on under *Automatic CVE lookups* in Settings › Sources (audited as `lookup.on` and
`lookup.off`). Then the job runner looks up each CVE that a current TLP:CLEAR or GREEN report mentions and that
has no recent answer (EPSS after 1 day, NVD after 30), newest reports first, as `lookup` jobs (in
`GET /api/jobs` and the start-up log). CVEs seen only in AMBER or RED reports are never looked up by
themselves. Settings › Sources shows how many CVEs are waiting. One throttle per provider is shared by people,
the API and the job runner: NVD gets one request every 6.5 s, EPSS one a second. Without a key NVD gets
through about 550 CVEs an hour, so a first backlog of thousands takes a day; set `INSIGHT_NVD_API_KEY` (free,
from NVD) for one request every 0.7 s, and restart. The key goes only in NVD's `apiKey` header and is never
logged. A failed lookup job is tried again after 5, 10 and 20 minutes; after the last failure that provider
pauses for an hour, then tries again by itself.

**VulnCheck KEV** ([ADR 0028](adr/0028-exploit-availability.md)) is a third lookup provider: whether
exploitation in the wild has been reported, and links to public exploits on VulnCheck's site. It follows the
same rules (switch, CLEAR/GREEN only, one request every 2 s, answers fresh for 7 days) and needs your own free
VulnCheck community token in `INSIGHT_VULNCHECK_API_KEY`. Without the token Settings › Sources says *waiting for
INSIGHT_VULNCHECK_API_KEY* and no job runs. Insight keeps only dates, counts and VulnCheck links, never
descriptions, exploit code or repository addresses. VulnCheck's terms ask for prominent attribution, so every
screen and API answer with its data names it. Reports also give **exploit signals**: a report that mentions a
public proof of concept, a Metasploit module or an Exploit-DB entry near a CVE raises that CVE to *Public
exploit*. After upgrading to 0.9.0, run `make exploit-backfill` once to read older reports (safe to rerun).

| Message (run history / API 502) | Meaning | Action |
| --- | --- | --- |
| `HTTPStatusError: … 403/404` | Publisher blocked or moved the feed | Check the URL in a browser; update `SOURCES` in `connectors.py` and ship a release |
| `HTTPStatusError: … 429/503` | Rate-limited or down | Retry later |
| `ValueError: Redirects are disabled…` | Feed moved | Review the new location, then update the registry |
| `ValueError: Source resolves to a non-public destination` | DNS returned a private or loopback address | Possible DNS tampering: check resolvers; do not work around it |
| `ValueError: Source exceeds the 8 MB payload limit` | Feed grew | Confirm it is legitimate; raise `MAX_BYTES` in a release |
| `ValueError: Invalid CVE in KEV input` / `Invalid KEV record field` | KEV format changed | Nothing was imported (all-or-nothing). Report it; the nightly live tests should also flag it. |
| `Read N advisories; … X could not be read.` (success) | Some CISA advisory files failed to download or are not valid CSAF | The others were imported; the next sync tries again. Report it if it persists. |
| `Unchanged since the last sync.` (success) | The publisher's feed has not changed since the last successful sync | Nothing to do; nothing was re-imported. |
| `ValueError: The CSAF index lists no advisories` / `None of the N newest CSAF advisories could be read` | CISA moved or changed its CSAF repository | Nothing was imported. Report it; the nightly live tests should also flag it. |
| `OSError` / `ConnectError` | No network or DNS | Check host egress (an egress firewall is recommended) |
| `TimeoutError: The download took longer than 120 seconds` | The publisher answered too slowly (every download has an overall limit, review L6) | Retry later; nothing was imported |
| Lookup `429` / *Wait N more second(s)* | The provider's window is taken, possibly by Insight's own automatic lookups | Wait the seconds shown |
| Lookup `502 … non-JSON` | Provider outage or HTML error page | Retry later |
| Lookup job `NVD answered HTTP 403/404 (check INSIGHT_NVD_API_KEY)` | NVD refused the key (mistyped, revoked or expired) | Fix or remove `INSIGHT_NVD_API_KEY` and restart; jobs resume within an hour |
| Lookup job `NVD answered HTTP 403` (no key hint) | NVD's rate limit without a key, often another tool on the same address | It retries by itself; a key avoids it |
| Lookup job `… request failed: ConnectError` | No network or DNS | Check host egress; allow `services.nvd.nist.gov`, `api.first.org` and, with VulnCheck on, `api.vulncheck.com` |
| Lookup job `VULNCHECK answered HTTP 401/403/404 (check INSIGHT_VULNCHECK_API_KEY)` | VulnCheck refused the token | Fix the token and restart; jobs resume within an hour |
| Lookup job `Looked up N CVEs …; M could not be answered` / Settings › Sources *could not answer for M CVE(s)* | NVD refused those CVEs (for example a CVE number a report got wrong) | Nothing to do: each is tried again after 1 hour, then 2, 4 … up to 7 days, without holding up the rest |

**CISA Security Advisories** (`cisa-csaf`) reads CISA's machine-readable CSAF 2.0 files from its GitHub
repository (`raw.githubusercontent.com/cisagov/CSAF`): the `changes.csv` index of the OT (industrial control
systems) and IT folders, then the 25 newest advisories, so one sync makes about 27 requests. Newest means by
publication date, which is part of each file name (`icsa-26-323-03`: 2026, day 323), not by when CISA last
saved the file: CISA sometimes re-saves years-old advisories in bulk. Advisories already stored are read again
while they are among the newest, so an update becomes a new revision of its report. Each report keeps the
advisory's summary, vendors, sectors and every CVE with its CVSS score (up to 100), and links to CISA's web page
for the advisory. CISA does not publish its threat-actor advisories (AA-series, #StopRansomware) as CSAF, so they
are not included. It replaced the CISA advisories RSS feed, which cisa.gov refuses to automated clients (`403`).

Feed items keep at most 500 characters of summary. Such items show **Truncated by the connector**, because the
full report may contain more indicators. Open the original source and paste it if you are permitted to.

Publisher edits become **revisions**: the inbox shows the current one, and **Include superseded revisions**
shows history.

### Threat library

Industry threats and threat guides ([THREAT_GUIDES.md](THREAT_GUIDES.md)) read a threat-group library. Insight
ships a small edition (`src/insight/data/actors.json`), so they work offline from the first start. The full
edition adds whole group descriptions, ATT&CK procedure examples, analytics and every reference:

```sh
make threat-library-sync      # Docker: docker compose run --rm insight insight threat-library-sync
make restart                  # load it (the running process keeps the edition it loaded)
```

The sync downloads two files whose versions and SHA-256 are pinned in the code (MITRE ATT&CK Enterprise 20.1,
about 55 MB, and the MISP galaxy threat-actor cluster, version 359, about 1.5 MB) from `raw.githubusercontent.com`
over HTTPS, refuses anything larger than 80 MB or 8 MB, checks both hashes before parsing, and writes
`/data/threat-library.json` (`<INSIGHT_DATA_DIR>/threat-library.json`) atomically. It contacts nothing else
and never runs by itself. Allow `raw.githubusercontent.com` in the egress firewall for it (the CISA CSAF source
uses the same host).

| Message | Meaning | Action |
| --- | --- | --- |
| `… SHA-256 … does not match the pinned release; nothing was changed` | The file served is not the pinned one | Nothing was written. Do not override; report it (a moved or altered upstream file) |
| `Source exceeds the 80 MB payload limit` (or 8 MB) | The download exceeded its limit | Nothing was written. Report it |
| `OSError` / `ConnectError` | No network, DNS or egress | Check host egress; the bundled edition keeps working |
| Industry threats still says `bundled copy` after a sync | The process was not restarted, or the file is invalid (logged as `insight.threat_library` warning) | `make restart`; if it persists, delete `/data/threat-library.json` and sync again |

To go back to the bundled edition, delete `/data/threat-library.json` and restart. Moving to a newer ATT&CK or
MISP release is a code change in an Insight release (`scripts/update_actors.py`, ADR 0025), never a setting.

## 9. Data handling

**TLP policy** (enforced in the service layer for the UI, the API and connectors):
- The default label is AMBER.
- A `TLP:` marking in the title or body **raises** the label to the most restrictive marking. It is never
  lowered.
- Raises are audited (`document.tlp_raised`), the UI warns, and the API returns `tlp_raised_from`.
- Public feeds are CLEAR.
- Labels are metadata: there is no recipient-level enforcement (single user).
- **TLP limit** (`INSIGHT_MAX_TLP`, default `AMBER+STRICT`): a report labelled, or raised by a marking in its
  text, above the limit is refused on upload from the workspace and the API (`422`), and nothing is stored.
  So by default TLP:RED never reaches the server. A text that only *mentions* "TLP:RED" is refused too: reword
  the marking if it is not the report's own handling label. Connector items (public feeds) and the synthetic
  demo are not limited. Reports stored before the limit are kept and stay readable; at start-up Insight logs
  how many exceed it. Review them and delete any that must not stay (`make delete-report`, below) before exposing the
  instance.

**Exports** keep provenance and TLP. They are not permission to share.
- A **report export** (`/api/documents/{id}/export`) contains one report with all its observations.
- An **IOC export** (**Export IOCs**, `insight export-iocs`, `/api/iocs/export`) lists indicators across reports.
  The file is labelled with the most restrictive TLP of the reports it includes. Filter with `max_tlp` when
  exporting for a given audience, rather than editing the file afterwards. Evidence excerpts are raw report text
  and can carry victim details an analyst rejected, so leave them out when sharing (`--no-evidence`, or untick
  **Include evidence excerpts**). See [IOC_EXPORT.md](IOC_EXPORT.md).
- Every export is audited (`document.export`, `ioc.export`). The `ioc.export` event's `object_id` equals the
  `export_id` inside the file, so a file found later can be traced to when and how it was produced.
- CLI exports are written owner-only (`0600`). Browser and API downloads follow your normal file permissions.
  Exports written into the Docker volume stay there until you remove them, so copy them out and delete them.

**Deleting a report** (legal or retention obligations). Reports can carry victims' names, addresses and hosts,
so the law may require you to delete one. Deletion has no undo and needs shell access, like API keys and MFA
(no API route or button).

1. **Take a backup** (§5).
2. Find the report ID (in the export file name, `GET /api/documents?q=…`, or the reader's URL).
3. Run, with a reason your records can trace (a ticket, the retention rule):
   ```sh
   make delete-report ID=<report id> REASON='ticket 1234: retention period ended'
   # without Docker: insight delete-report <report id> --reason '...'   (add --yes for scripts)
   ```
   It shows the report and what goes with it, and deletes only after you type `delete`.

In one transaction it deletes the report, its observations and notes, and every indicator that no other report
mentions, with any verdict on it. It repairs the revision chain: later revisions point past the deleted one, and
when it was the current revision of a synced item, the newest remaining revision becomes current. One
`document.delete` audit event (actor `cli`) keeps the reason, the content hash and the counts, never the title or
the text. Insight can stay running.

Two things it cannot reach: **backups** taken before the deletion still contain the report, so apply your
retention policy to them; and a report **synced from a public source** comes back if the publisher still lists
the item and the feed changes, so remove it at the source too or turn that source's schedule off.

## 10. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Browser shows `Forbidden` on sign-in | Request `Origin` does not match `Host` (reverse proxy, different host name) | Use http://localhost:8080 or http://127.0.0.1:8080 exactly. Behind a proxy, keep the `Host` header and terminate TLS consistently. |
| `Invalid host header` (400) | Host not in `INSIGHT_ALLOWED_HOSTS` | Add it, and understand the exposure first |
| `Too many login attempts` (429) | More than 30 failed sign-ins in a minute | Wait 60 s. Check logs for unknown sources (§11). |
| Signed out unexpectedly | 8-hour session expiry, sign-out in another tab, **Sign out everywhere**, or a new password, MFA setting or session secret | Sign in again (expected) |
| Container `unhealthy` | Start-up failure (often a migration, or bad credentials) | `docker compose logs insight`. A `RuntimeError: Set INSIGHT_PASSWORD…` means `.env` is missing or values are too short. |
| `Read-only file system` in logs | Something writes outside `/data` or `/tmp` | Check `NICEGUI_STORAGE_PATH` and `INSIGHT_DATA_DIR` point into `/data` |
| `database is locked` | Another process holds a write lock (manual `sqlite3` session, backup script) | Close it. Insight waits 5 s (`busy_timeout`). |
| Search misses a report | Search is a literal substring of title, source and body (folded for case, accents and width) | Use a shorter distinctive substring. Superseded revisions need **Include superseded revisions**. |
| TLP changed after ingest | The text contains a more restrictive `TLP:` marking | Expected (§9). See the `document.tlp_raised` audit event. |
| An indicator is wrong or missing | Extraction limits (see docs/EXTRACTION.md) | Review the evidence. Add the case to `tests/corpus/` and run `scripts/benchmark_extraction.py`. |
| Workspace slow with many reports | Inbox shows up to 200 reports; entity pivots load lazily | Filter by status or TLP. Report sizes and counts in an issue. |
| Sync button greyed out | Another sync is running (one at a time) | Wait |
| IOC export: `More than 100,000 indicator mentions match` | The per-export cap | Export in parts (by type, TLP or search). See [IOC_EXPORT.md](IOC_EXPORT.md#9-limits-and-troubleshooting) |
| IOC export in Docker: `cannot create …: Read-only file system` | The file was written outside `/data` | Write to `/data/...`, then `docker compose cp` |
| IOC export: `max_tlp` rejected although it says `AMBER+STRICT` | `+` in a URL means a space | Use `AMBER%2BSTRICT`, or let the client encode parameters |
| IOC export: `The database schema is not current` | CLI run against a database from an older release | Back up, then `insight migrate` |
| IOC export is empty (`Nothing matched the filters`, `tlp: AMBER`) or misses an indicator | Filters exclude it: rejected mentions and superseded revisions are left out by default, as are reports above `max_tlp` | Loosen the filters; check the mention's review state. The workspace preview shows the count before downloading |

Logs go to stdout/stderr (`docker compose logs`). Insight's own records have the form
`2026-11-13 00:39:58,372 INFO     insight.auth: Operator signed in`. The loggers are:
- `insight.auth`: sign-ins, failures and refusals, never passwords;
- `insight.migrations`: schema changes at start-up.

Uvicorn logs every request line.

## 11. Monitoring and alerting

| Signal | How | Alert when |
| --- | --- | --- |
| Liveness | Docker `HEALTHCHECK` → `/health` every 30 s | Not `healthy` for more than 2 minutes |
| Brute-force attempts | Log lines `Failed sign-in attempt` (says whether the password or the code was wrong) / `Sign-in refused` | More than 10 in 10 minutes |
| API key probing | Log lines `Rejected API key <key ID> from <address>: <reason>` (reason `revoked`/`expired`: an old key is still in use somewhere) | More than 10 in 10 minutes, or any `revoked` |
| Unexpected API writes | Log lines `API key <key ID>: POST /api/...`; `GET /api/audit` (`actor`) | Writes you did not schedule |
| Rate limiting | Log lines `Rate limit '<policy>' exceeded by <caller>` | Repeated for your own integration (raise its schedule interval) |
| Refused uploads | Log lines `Refused a TLP:RED report` (never the content) | Any, if nobody expected to upload RED |
| MFA misconfiguration | Log line `INSIGHT_MFA=on but no authenticator app is paired` (sign-in locked) | Any |
| Source health | Run history / `GET /api/sources` (`runs[0].status`) | Same source `error` 3 times in a row |
| Alert delivery | **Watch terms → Alerts → Recent alerts** (status `Failed` with the reason); job messages `Sent N alert(s); M failed.` | Any `Failed`: a destination moved, or its secret or mail password changed |
| Disk | Volume usage | Above 80% |
| Upstream changes | Nightly pipeline issue "Nightly pipeline failure" | Any new comment |
| Vulnerabilities | CI `pip-audit`, Trivy, nightly image re-scan | Any HIGH/CRITICAL |

## 12. Security incidents

| Incident | Immediate actions |
| --- | --- |
| Password or secret may be exposed | Rotate both (§4), then review logs for sign-ins you did not make. `.env` is plaintext: check who can read it. |
| Phone with the authenticator app lost | `make mfa-reset`, then `make mfa-enable` with the new phone (see §4). If the phone may be in someone else's hands, also rotate `INSIGHT_PASSWORD`. |
| API key may be exposed | `insight api-key revoke --key-id ID` (ends its whole overlap family), then `insight api-key create --name NAME --scope SCOPE --token-file /data/replacement.key` and update the client. Check `insight.auth` logs for `API key <key ID>` writes and `Rejected API key` lines, and the audit log for unexpected changes. |
| Unknown sign-ins or brute force | Confirm the port is bound to 127.0.0.1 (`docker compose port insight 8080`); rotate credentials; find the local process responsible |
| Secret committed to git | Rotate it, then purge the history (`git filter-repo`). gitleaks in CI should have flagged it. |
| Vulnerable dependency (CI, Trivy, Dependabot) | Wait for (or trigger) `lock-refresh`, then release through the normal gates. Do not hot-patch the container. |
| Host compromise | Assume all stored intelligence and credentials are exposed: notify per your TLP obligations; rebuild the host; restore a known-good backup; rotate everything |
| Malicious content in a report | Reports are stored and rendered as text only (tested against embedded `<script>`). No action needed beyond normal review. |

Report suspected vulnerabilities in Insight itself as described in [SECURITY.md](../SECURITY.md).

## 13. Releases (the "CD" part)

Insight is published, not deployed: signed images in GHCR plus GitHub Releases. Procedure:
[RELEASING.md](RELEASING.md). Pipeline: [CI_CD.md](CI_CD.md). In production, pin the image **by digest** and
verify the signature (§6).

## 14. Known limitations

- No recipient-level TLP enforcement; roles change what people may do, not which TLP labels they read. Rate
  limits and the sign-in throttles live in memory (one worker; a restart resets them). Sessions are stored in
  the database and survive restarts.
- Key rotation defaults to no overlap. Choose an explicit overlap of at most 24 hours when a client needs
  time to change credentials; it cannot extend the old key's expiry. Revocation ends the entire key family.
- `make smoke` and `scripts/smoke.py` sign in with the password only, so they need MFA off.
- Deleting a report is CLI-only (`make delete-report`, §9); audit events are not tamper-proof.
- Extraction is deterministic regex plus validation. The 279-entry corpus has per-kind scores and 95%
  intervals; these do not establish accuracy on unseen reports.
  Known gaps:
  - an unlabelled hash split evenly into two valid lengths stays two hashes;
  - table continuations require an explicit `(wrapped)` algorithm label and an empty next-row type cell;
  - CIDR ranges must start at a network boundary;
  - IPv6 zone IDs are dropped.
  See [EXTRACTION.md](EXTRACTION.md).
- Stored reports keep their original observations. New reports and revisions use `regex-v6`, which rejects
  interrupted hash fragments and joins explicitly labelled table continuations. Supported bracketed web
  schemes and word-form e-mail separators remain available.
  Look for the personal-data warning when reviewing an address or choosing indicators to share.
- Feed summaries are capped at 500 characters (flagged as truncated).
- IOC export:
  - at most 100,000 mentions per export (export in parts);
  - defanging leaves source URLs, IP-shaped version numbers and names without a real TLD as written;
  - evidence excerpts can contain context an analyst rejected unless evidence is left out;
  - an expired session shows `{"detail":"Sign in required"}` in the download tab.
  See [IOC_EXPORT.md](IOC_EXPORT.md).
- Industry threats and threat guides: industry claims come only from MITRE ATT&CK prose and MISP galaxy labels
  (plus your own), so coverage follows those sources; "reports naming a group" is a count of names, not
  attribution; hunt hypotheses are generic starting points; rules are stored, never run. See
  [THREAT_GUIDES.md](THREAT_GUIDES.md#limits).
- The application checks DNS answers but does not pin connections, so use an egress firewall against DNS
  rebinding.

## 15. Reference

| Document | Contents |
| --- | --- |
| [README](../README.md) | Quick start, daily workflow, commands |
| [ARCHITECTURE](ARCHITECTURE.md) | Design, data model, migrations, revisions |
| [API_GUIDE](API_GUIDE.md) | Every API call with `curl`, authentication, limits, recipes, troubleshooting |
| [API](API.md) | HTTP endpoint and field reference |
| [Makefile](../Makefile) | `make help`: shortcuts for running, backing up, keys, MFA, tests and CI gates |
| [EXTRACTION](EXTRACTION.md) | Indicator extraction rules and limits |
| [SECURITY](SECURITY.md) | Security posture and hardening requirements |
| [TESTING](TESTING.md) · [CI_CD](CI_CD.md) · [RELEASING](RELEASING.md) | Quality gates and release process |
| [VALIDATION](VALIDATION.md) | What each release was validated against |
| [adr/](adr/) | Architecture decision records |


### Local PDF import

The official container provides the Linux PDF worker and libseccomp2. For a local Linux installation,
install libseccomp2 or your distribution’s equivalent alongside the pinned Python dependencies. An
unsupported operating system or unavailable kernel filter gives a 503 for PDF uploads. Other report
ingest paths continue to work.

The parser receives the original bytes through standard input. It starts at the filesystem root with a minimal environment, closed inherited application descriptors and
kernel-enforced CPU, address-space and output-size limits. It loads trusted parser code before installing
its default-deny syscall filter and reading the input. The filter permits in-memory decoding and communication
over the worker’s existing descriptors. File path traversal, process creation and network calls are blocked.
The parent enforces the wall-clock timeout, bounds the result, hashes the original bytes and writes the
report and provenance together. To verify a retained original, compare the SHA-256 under **Where this report
came from** with `sha256sum advisory.pdf`. [Upload limits](API.md#post-apidocumentspdf)
