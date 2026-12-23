# API guide: every call, with curl

## Read the start-up self-check

After signing in as the operator or an admin, save the session cookie in a private cookie jar. This
read-only HTML page requires that session; an API key cannot read configuration gaps.

```bash
curl --fail --cookie "$INSIGHT_COOKIE_JAR" "$INSIGHT_URL/settings/self-check"
```

The response lists every gap and a link to the matching runbook fix. It also shows an explicit hardening
opt-out. Restart Insight after changing host settings, then reload the page. See
[secure defaults](RUNBOOK.md#secure-defaults-and-start-up-check).

## Optional infrastructure lookups

Enable RDAP or RIPEstat under **Settings › Sources › Infrastructure lookups**. Review a matching indicator
in a current TLP:CLEAR report first. These examples use an unlimited read-write key and explicitly approve
sending the value to the named provider. Read-only or TLP-limited keys may read an eligible cache only.

```bash
curl -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/pivots?value=example.com"
curl -X POST -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"value":"example.com","approved":true}' "$INSIGHT_URL/api/pivots/rdap"
curl -X POST -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"value":"8.8.8.8","approved":true}' "$INSIGHT_URL/api/pivots/asn"
```

A cached read never sends a value out. Missing or newly ineligible subjects return `404`; a fresh eligible
subject with no cached answer returns `[]`. Follow `Retry-After` on `429`. See [ADR 0037](adr/0037-infrastructure-pivots.md)
for the privacy policy and provider terms. Certificate and passive DNS providers are planned later parts.

A practical companion to the [API reference](API.md): how to authenticate, how limits and errors behave, and a
`curl` command for every route. Every `sh` block in this guide runs as written, in order, against a running
instance (they were executed end to end before this guide was published); `bash` blocks need your own values.

- [1. Before you start](#1-before-you-start)
- [2. Authentication](#2-authentication)
- [3. Conventions: errors, rate limits, TLP, paging](#3-conventions-errors-rate-limits-tlp-paging)
- [4. Every endpoint](#4-every-endpoint)
- [5. Recipes](#5-recipes)
- [6. Troubleshooting](#6-troubleshooting)

## 1. Before you start

### Browser policy reports

Browsers submit content security policy reports to `POST /csp-report` without API credentials. The response
headers name that endpoint through `report-to` and `Reporting-Endpoints`. Automatic reporting needs a browser
that supports both headers and a trustworthy origin, normally HTTPS. Reports may be delayed or dropped;
an empty audit log does not prove that every page met the policy. The deprecated `report-uri` directive is
not advertised, but the intake still accepts its report format. To check the intake on a test instance,
send one short diagnostic report:

```bash
curl -i -X POST "$INSIGHT_URL/csp-report" \
  -H 'Content-Type: application/csp-report' \
  --data '{"csp-report":{"effective-directive":"script-src-elem","blocked-uri":"inline","disposition":"report","status-code":200}}'
```

Expect `204` and one unverified `security.csp` audit entry. A modern browser batch uses:

```bash
curl -i -X POST "$INSIGHT_URL/csp-report" \
  -H 'Content-Type: application/reports+json' \
  --data '[{"type":"csp-violation","body":{"effectiveDirective":"script-src","blockedURL":"eval","disposition":"report"}}]'
```

Use at most eight records and 8 KiB per request. Every record counts toward the separate 10-per-address and
100-per-instance burst budgets, which refill over a minute. Respect `Retry-After` on `429`. This endpoint
does not sign you in, read intelligence or grant access to any other write. It discards reported web addresses
and source text. The [reference](API.md#browser-policy-reports) lists formats and responses.

### Your API credentials

You need a running instance (`make up`, or `insight serve`) and a separate scoped key for each integration.
Create keys on the host, selecting a new private file for each credential. The database stores only its
hash; command output never contains the credential:

```bash
# This guide covers every REST route. Give each integration only the scopes it needs:
insight api-key create --name scripts --scope read-intel --scope admin \
  --scope read-feedback --scope read-blocklist --scope taxii --token-file scripts.key
# A dedicated TAXII reader that never sees AMBER or RED reports:
insight api-key create --name siem --owner-kind service --owner siem \
  --scope taxii --max-tlp GREEN --token-file siem.key
# Docker: docker compose exec insight insight api-key ... --token-file /data/NAME.key
```

Move the selected mode-0600 file into the client's secret store, or read it without echo for these host
examples. Use an existing directory you control with no symlink components. Create and rotate refuse an
existing destination; use a fresh filename. On a non-POSIX host, use the Linux container. Keep shell tracing
off and keep the key out of scripts, URLs and shell history:

```bash
export INSIGHT_URL=http://127.0.0.1:8080     # your public URL behind the reverse proxy, e.g. https://insight.example.org
IFS= read -r INSIGHT_API_KEY < scripts.key && export INSIGHT_API_KEY
```

The examples use `curl -sS` (quiet, but errors are shown) and, where a value is picked out of a response, `jq`.
Check that everything works:

```sh
curl -sS "$INSIGHT_URL/health"
curl -sS "$INSIGHT_URL/api/stats" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

```json
{"status":"ok"}
{"documents":4,"entities":10,"unreviewed":4,"observations_unreviewed":12}
```

### Read-only MCP

MCP uses a separate key with the `mcp` scope and its own TLP ceiling at `POST /mcp`. A key for MCP cannot
carry a write scope. Browser cookies do not work here. Configure a Streamable HTTP client that supports
protocol 2026-07-28 or 2025-11-25 and custom authorization headers; OAuth is not implemented.
The examples require your local test URL and an MCP key. [MCP guide](MCP.md).

```bash
insight api-key create --name agent --scope mcp --max-tlp GREEN --token-file agent.key
IFS= read -r INSIGHT_MCP_KEY < agent.key && export INSIGHT_MCP_KEY
```

A modern client can discover or call tools immediately, with matching metadata and headers:

```bash
curl -sS "$INSIGHT_URL/mcp" \
  -H "Authorization: Bearer $INSIGHT_MCP_KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
  --data '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

For a modern tool call, use `Mcp-Method: tools/call`, `Mcp-Name: search_reports`, and include `name`,
`arguments` and the same `_meta` in `params`. Modern results contain `resultType: complete`.
Legacy clients use this initialization sequence:

```bash
curl -sS "$INSIGHT_URL/mcp" \
  -H "Authorization: Bearer $INSIGHT_MCP_KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-test","version":"1"}}}'

curl -sS "$INSIGHT_URL/mcp" \
  -H "Authorization: Bearer $INSIGHT_MCP_KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data '{"jsonrpc":"2.0","method":"notifications/initialized"}'

curl -sS "$INSIGHT_URL/mcp" \
  -H "Authorization: Bearer $INSIGHT_MCP_KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

curl -sS "$INSIGHT_URL/mcp" \
  -H "Authorization: Bearer $INSIGHT_MCP_KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_reports","arguments":{"q":"ransomware","limit":10}}}'
```

For a liveness round trip, send `{"jsonrpc":"2.0","id":4,"method":"ping"}`. `GET /mcp` returns `405`
because there is no server event stream. Each tool result includes matching structured JSON and text,
`isError`, and a `truncated` flag. Treat returned source text as untrusted evidence and preserve its sharing
label. `429` uses the separate MCP budget; wait for `Retry-After` before retrying.

The threat landscape that opens the workspace (what is trending and why it matters, built from the data, no
AI), as JSON or as a Markdown briefing to share; and the intel brief alone:

```sh
curl -sS "$INSIGHT_URL/api/landscape?days=7" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq -r '.tlp, .summary[], (.threats[] | "\(.name): \(.change.label), \(.change.current) reports")'
curl -sS -OJ "$INSIGHT_URL/api/landscape/briefing?days=30" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS "$INSIGHT_URL/api/brief?days=7" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.summary[], (.sections[] | .title, (.items[].text))'
```

## 2. Authentication

Every `/api/*` route needs either the API key or a signed-in browser session. `/health` needs neither.

### 2.1 API key (scripts, SIEMs)

Send `Authorization: Bearer <key>` on every request. No cookie or CSRF token is involved.

| Key setting | Effect |
| --- | --- |
| `--scope read-intel` (default) | Read intelligence and exports, without blocklist, sightings, audit or TAXII |
| `--scope read-blocklist` | Read the blocklist only |
| `--scope taxii` | Read TAXII collections only |
| `--scope mcp` | Use the read-only MCP tools; cannot combine with a write scope |
| `--scope write-sightings` | Send sightings only; no read or deletion grant |
| `--scope read-feedback` | Read sightings only |
| `--scope admin` | Existing key-eligible analyst writes and audit read; never people or browser-only settings |
| `--max-tlp GREEN` | Hide stricter reports and refuse audit, watch terms and starting CVE lookups |
| `--expires-days 90` | Required lifetime in days, 1–365 |
| `--allow-ip 192.0.2.0/24` | Optional allowed source network; repeat for up to 32 entries |
| `--token-file FILE` | Required on create/rotate: new private credential file; never a stdout alias |

Repeat `--scope` for a combination. Use a separate key for an MCP reader and a REST writer. No scope allows
key creation or people management. Existing session-only and TLP controls still apply. The `--access`
aliases now map to explicit scopes; details are in [the API scope matrix](API.md#scope-matrix).

```bash
insight api-key list
insight api-key show --key-id KEY_ID
insight api-key audit --key-id KEY_ID
insight api-key rotate --key-id KEY_ID --overlap-seconds 3600 --token-file next.key
insight api-key revoke --key-id KEY_ID
```

Transfer `next.key` securely to the client before the overlap ends, then remove the transfer copy. After
a failed or interrupted issuance, inspect `api-key list` before retrying with a new filename. Delivery
and database-commit failure handling are described in [the API reference](API.md#api-key-scripts-and-siem).

A key with `read-blocklist` can read the current blocklist:

```sh
curl -fsS "$INSIGHT_URL/api/iocs/blocklist?kind=ip" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

Overlap defaults to zero, with an explicit maximum of 24 hours. Revocation ends every token in that rotation
family, without affecting other keys. Use `--offset` and `--limit` (1–100) to page inventory; `audit` also
accepts `--limit`. Settings shows safe key metadata and recent activity to admins. Last use is recorded at
most every five minutes and means a valid credential was checked, even if its route was refused later.

Migration 0036 keeps the original token's old access and labels it Legacy. Rotation requires explicit scopes
and never reproduces that grant. A legacy writer that also uses MCP needs separate scoped replacements.
Rollback revokes scoped credentials rather than forgetting their restrictions; see the Unreleased notes.

### 2.2 Browser session (what the workspace uses)

Scripts should use the key. For completeness, this is the session flow with `curl`: a cookie jar, the sign-in
form's CSRF token, then the API's CSRF token on every write. `INSIGHT_PASSWORD` is the workspace password.

```sh
JAR=$(mktemp)      # holds the session cookie: treat it like the password, delete it afterwards
FORM_TOKEN=$(curl -sS -c "$JAR" "$INSIGHT_URL/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p')
curl -sS -o /dev/null -w 'sign-in: %{http_code}\n' -b "$JAR" -c "$JAR" "$INSIGHT_URL/login" \
  --data-urlencode "csrf_token=$FORM_TOKEN" --data-urlencode "password=$INSIGHT_PASSWORD"
CSRF=$(curl -sS -b "$JAR" "$INSIGHT_URL/api/session" | jq -r .csrf_token)
curl -sS -b "$JAR" "$INSIGHT_URL/api/stats"                                     # reads: cookie only
curl -sS -b "$JAR" -X POST "$INSIGHT_URL/api/demo" -H "X-CSRF-Token: $CSRF"     # writes: plus X-CSRF-Token
```

`sign-in: 303` means success. With MFA on (`make mfa-enable`), add the authenticator code to the sign-in POST:
`--data-urlencode "otp=123456"`. Each code works once. Sign out (revokes the session on the server):

```sh
LOGOUT_TOKEN=$(curl -sS -b "$JAR" "$INSIGHT_URL/logout" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p')
curl -sS -o /dev/null -w 'sign-out: %{http_code}\n' -b "$JAR" -c "$JAR" "$INSIGHT_URL/logout" \
  --data-urlencode "csrf_token=$LOGOUT_TOKEN"
rm -f "$JAR"
```

Browser sessions last 8 hours and survive a restart; changing the password or the MFA setting ends them all. A
request from a browser page on another site is refused (`Origin` check, `SameSite=Strict` cookie, CSRF token).

## 3. Conventions: errors, rate limits, TLP, paging

**Requests and responses.** JSON in and out; send `Content-Type: application/json` with a body. Request bodies
are limited to 2 MB. IDs are UUID strings; timestamps are ISO-8601 UTC strings (`2026-11-16T21:33:39.434188+00:00`).
The API is unversioned; breaking changes are listed under "Upgrade notes" in the [CHANGELOG](../CHANGELOG.md).

**Status codes.**

| Code | Meaning |
| --- | --- |
| `200` | Success. Exports add `Content-Disposition: attachment; filename="..."` |
| `303` | Sign-in and sign-out redirects (HTML forms only) |
| `400` | The `Host` header is not in `INSIGHT_ALLOWED_HOSTS` |
| `401` | No valid key or session. A bad key also gets `WWW-Authenticate: Bearer error="invalid_token"` |
| `403` | Read-only key writing; TLP-limited key on the audit log, watch terms or starting a CVE lookup; missing CSRF token (sessions); cross-site `Origin`; browser-only route |
| `404` | Not found, **or** above the key's TLP limit (the two are indistinguishable by design) |
| `409` | Another source sync is running, or a concurrent import (retry once) |
| `413` | Request body larger than 2 MB |
| `422` | Invalid input, too many indicators in one report, a report above the instance's TLP limit, too large an IOC export |
| `429` | Rate limited, or a CVE lookup within the provider's window: wait for `Retry-After` seconds |
| `502` | An external source or provider failed (sync, enrichment) |
| `503` | Sign-in only: MFA is on but no authenticator app is paired |

**Errors** are `{"detail": "message"}`. Request-body validation errors (FastAPI) list every problem instead:

```json
{"detail":[{"type":"string_too_short","loc":["body","title"],"msg":"String should have at least 1 character","input":"","ctx":{"min_length":1}}]}
```

**Rate limits** apply per caller: the API key and the browser session have separate budgets.

| Policy | Requests | Budget |
| --- | --- | --- |
| `read` | `GET`, except the IOC export | 300 per minute |
| `write` | `POST` | 60 per minute |
| `ioc-export` | `GET /api/iocs/export` | 30 per hour |
| invalid keys | wrong, revoked or expired keys, per client address | 10 per minute (never blocks the valid key) |

Every limited response says where you stand (IETF draft `RateLimit` headers); a `429` adds `Retry-After`:

```sh
curl -sS -D - -o /dev/null "$INSIGHT_URL/api/stats" -H "Authorization: Bearer $INSIGHT_API_KEY" | grep -i '^ratelimit'
```

```text
ratelimit-policy: "read";q=300;w=60       # 300 requests per 60 s
ratelimit: "read";r=299;t=1               # 299 left; the budget is full again in 1 s
```

Budgets refill continuously (read: 5 per second; ioc-export: one every 2 minutes). Source sync (one at a time:
`409`) and enrichment (one lookup per 6.5 s across everyone: `429`) have their own rules. Limits live in server
memory and reset on restart.

**TLP.** Reports carry a TLP label (`CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT`, `RED`; default `AMBER`). A
`TLP:` marking in the text raises the label, never lowers it. The instance refuses reports above
`INSIGHT_MAX_TLP` (default `AMBER+STRICT`, so TLP:RED is refused). A key with `MAX_TLP` only sees, changes and
stores reports at or below its limit.

**Paging.** `GET /api/documents` and `GET /api/entities/{id}` take `offset` and `limit` (at most 200); results
are newest first. See [the paging recipe](#53-page-through-every-report).

## 4. Every endpoint

The [API reference](API.md) lists every field. Here, each route with a working command.

### Health

```sh
curl -sS "$INSIGHT_URL/health"
```

This public endpoint returns `{"status":"ok"}` when Insight is up. Monitors can call it without signing in.

### Sign-in pages (browser)

| Route | Purpose |
| --- | --- |
| `GET /login` | Sign-in form (contains `csrf_token`) |
| `POST /login` | Form fields `csrf_token`, `password`, and `otp` when MFA is on. `303` success, `401` wrong password or code, `403` bad CSRF, `429` throttled, `503` MFA on but no app paired |
| `GET /logout` | Sign-out confirmation form (contains `csrf_token`) |
| `POST /logout` | Form field `csrf_token`; revokes the session, `303` to `/login` |
| `GET /login/sso` | With `INSIGHT_OIDC_ISSUER` set: `303` to your identity provider (otherwise `404`) |
| `GET /login/sso/callback` | Where the provider sends the browser back; answers a page that posts the code on |
| `POST /login/sso/callback` | Form fields `code` and `state` (or `error`): checks them, signs the person in, `303` to `/` |
| `GET /api/session` | Returns `{"csrf_token": "...", "version": "...", "role": "admin", "actor": "operator"}` for a signed-in browser session: the role says what you may do ([API reference](API.md#roles)). API keys receive `403`. |

Commands: [section 2.2](#22-browser-session-what-the-workspace-uses).

### Documents (reports)

**Ingest a report** (`POST /api/documents`, read-write key). `tlp` defaults to `AMBER`; `source_url` is optional.

```sh
curl -sS "$INSIGHT_URL/api/documents" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"title": "Phishing wave", "source_name": "SOC", "tlp": "GREEN",
       "body": "Lure linked to hxxps://login-portal[.]example[.]com/verify and 203.0.113.45."}' \
  | jq '{id, created, tlp, tlp_raised_from, observations: [.observations[] | {kind, value}]}'
```

```json
{"id": "ba9ab617-...", "created": true, "tlp": "GREEN", "tlp_raised_from": null,
 "observations": [{"kind": "url", "value": "https://login-portal.example.com/verify"},
                  {"kind": "domain", "value": "login-portal.example.com"}, {"kind": "ip", "value": "203.0.113.45"}]}
```

`created: false` means an exact duplicate (same title, body, source, URL and label) already existed.
`tlp_raised_from` is set when a `TLP:` marking in the text raised the label. To ingest a file, see
[recipe 5.2](#52-ingest-a-text-file).

**Search and list** (`GET /api/documents`): `q` (literal text, case- and accent-insensitive), `status`
(`new`/`reviewing`/`reviewed`), `tlp`, `include_superseded`, `offset`, `limit`.

```sh
curl -sS "$INSIGHT_URL/api/documents?q=phishing&status=new&limit=20" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.[] | {id, title, tlp, status, entity_count}'
DOC_ID=$(curl -sS "$INSIGHT_URL/api/documents?q=phishing&limit=1" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.[0].id')
echo "$DOC_ID"
```

**Read one report** (`GET /api/documents/{id}`): body, observations (with offsets and KEV context), notes and
revisions.

```sh
curl -sS "$INSIGHT_URL/api/documents/$DOC_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '{title, tlp, status, content_hash, notes, observations: [.observations[] | {id, kind, value, review_status}]}'
OBS_ID=$(curl -sS "$INSIGHT_URL/api/documents/$DOC_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.observations[0].id')
```

**Import a local PDF advisory** with a read-write key. For an advisory you have permission to retain,
put its metadata in a header and send the original file bytes as the request body. The response includes the
report ID and a SHA-256 digest you can compare with your local file.

```sh
META=$(python -c 'import base64,json; data={"title":"Example advisory","source_name":"Example publisher","tlp":"GREEN"}; print(base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode())')
curl --fail-with-body -sS "$INSIGHT_URL/api/documents/pdf" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H "X-Insight-Document: $META" -H 'Content-Type: application/pdf' --data-binary @advisory.pdf
```

**Import a local STIX 2.1 bundle** with a read-write key. The response lists the report IDs and the
number of new revisions. The same file can be imported from the workspace ingest dialog.

```sh
curl --fail-with-body -sS "$INSIGHT_URL/api/import/stix" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' --data-binary @bundle.json
```

**Triage a report** (`POST /api/documents/{id}/review`): `new`, `reviewing` or `reviewed`.

```sh
curl -sS "$INSIGHT_URL/api/documents/$DOC_ID/review" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"status": "reviewing"}'
```

**Review an extracted indicator** (`POST /api/observations/{id}/review`): `unreviewed`, `accepted` or
`rejected`. Rejected mentions are left out of IOC exports by default.

```sh
curl -sS "$INSIGHT_URL/api/observations/$OBS_ID/review" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"status": "accepted"}'
```

**Add an analyst note** (`POST /api/documents/{id}/notes`, up to 10,000 characters; returns the note's `id`):

```sh
curl -sS "$INSIGHT_URL/api/documents/$DOC_ID/notes" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"body": "Escalated to the SOC lead."}'
```

**Export one report** (`GET /api/documents/{id}/export`, `insight-report-v1`, audited). `-OJ` saves it under
the server's file name (`insight-report-<id>.json`):

```sh
curl -sS -OJ "$INSIGHT_URL/api/documents/$DOC_ID/export" -H "Authorization: Bearer $INSIGHT_API_KEY"
ls insight-report-*.json && rm -f insight-report-*.json
```

### IOC export

`GET /api/iocs/export`: every indicator across the selected reports, once, with its sources and the most
restrictive TLP of those sources (`insight-ioc-v1`, **not STIX**; guide: [IOC_EXPORT](IOC_EXPORT.md)).
Repeat `kind`, `review_status` and `document_id` for several values. Budget: 30 per hour.

```sh
# Everything except rejected mentions, saved as insight-iocs-<time>.json
curl -sS -OJ "$INSIGHT_URL/api/iocs/export" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Only IPs and domains an analyst accepted, from reports up to GREEN
curl -sS "$INSIGHT_URL/api/iocs/export?kind=ip&kind=domain&review_status=accepted&max_tlp=GREEN" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '{tlp, counts, values: [.iocs[].value]}'
# Safe to paste into a ticket or e-mail: defanged, without the report text around each indicator
curl -sS "$INSIGHT_URL/api/iocs/export?defang=true&evidence=false&max_tlp=GREEN" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.iocs[] | "\(.kind)\t\(.value)"'
# One report's indicators
curl -sS "$INSIGHT_URL/api/iocs/export?document_id=$DOC_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.counts'
# `+` must be encoded (AMBER%2BSTRICT); --data-urlencode does it for you
curl -sS -G "$INSIGHT_URL/api/iocs/export" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'max_tlp=AMBER+STRICT' | jq '.filters.max_tlp'
# Only indicators an analyst judged malicious, without private or documentation addresses
curl -sS "$INSIGHT_URL/api/iocs/export?verdict=malicious&exclude_flag=non-routable&exclude_flag=documentation" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.iocs[] | "\(.kind)\t\(.value)\t\(.flags)"'
rm -f insight-iocs-*.json
```

| Parameter | Values (case-sensitive) | Default |
| --- | --- | --- |
| `kind` | `cve` `url` `domain` `ip` `cidr` `email` `md5` `sha1` `sha256` `sha512` | all |
| `review_status` | `unreviewed` `accepted` `rejected` | `unreviewed`, `accepted` |
| `max_tlp` | a TLP label: only reports at or below it | none (a TLP-limited key: its limit) |
| `defang` | `true` / `false` | `false` |
| `evidence` | `true` / `false` (`false`: no report text around mentions) | `true` |
| `document_id` | report IDs | all reports |
| `verdict` | `unknown` `benign` `suspicious` `malicious` | all |
| `exclude_flag` | `non-routable` `documentation` `reserved-name` `common-benign` `personal-data` | none |
| `q`, `status`, `tlp`, `include_superseded` | as for `GET /api/documents` | |

Use `exclude_flag=personal-data` to omit e-mail indicator entries. Other entries can still carry addresses in report titles or evidence.

An invalid value is a `422` naming it (`kind 'IP': Input should be 'cve', ...`); more than 100,000 matching
mentions is a `422` too (narrow the filters).

### STIX 2.1 bundles

To share accepted indicators with a partner cleared for TLP:GREEN, download a bundle with evidence excerpts omitted:

```sh
curl --fail --silent --show-error --get "$INSIGHT_URL/api/iocs/stix" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'review_status=accepted' --data-urlencode 'max_tlp=GREEN' \
  --data-urlencode 'evidence=false' --output partner-stix.json
```

The download retains source report UUIDs and TLP 2.0 markings. Consumers can match indicators across
filtered exports by canonical STIX pattern or value while retaining each download's markings.
[STIX object mapping and sharing rules](IOC_EXPORT.md#stix-21-export)

### Blocklists

`GET /api/iocs/blocklist?kind=…`: values safe to block, one per line: a `malicious` verdict that has not
expired, an accepted mention, no warning flag, within your TLP limit (full rules: [API](API.md)). Shares the
export budget of 30 per hour.

```sh
curl -sS "$INSIGHT_URL/api/iocs/blocklist?kind=ip" -H "Authorization: Bearer $INSIGHT_API_KEY"
# With the date of each verdict, when it expires and its label
curl -sS "$INSIGHT_URL/api/iocs/blocklist?kind=domain&format=csv" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

For a sensor, download rules to a staging file and review them before replacing a loaded file.

```sh
curl --fail -sS "$INSIGHT_URL/api/iocs/blocklist?kind=domain&format=suricata" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o insight-domains.staging.rules
curl --fail -sS "$INSIGHT_URL/api/iocs/blocklist?kind=ip&format=snort" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o insight-ips.staging.rules
```

### Entities (indicators and pivots)

```sh
# Search canonical indicators (up to 200, with how many reports mention each)
curl -sS "$INSIGHT_URL/api/entities?q=example" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.[0:3]'
ENTITY_ID=$(curl -sS "$INSIGHT_URL/api/entities?q=203.0.113.45" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.[0].id')
# Pivot: every report mentioning it, newest first (offset/limit, at most 200 per page)
curl -sS "$INSIGHT_URL/api/entities/$ENTITY_ID?offset=0&limit=50" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '{kind, value, flags, assessment, first_seen_at, last_seen_at, document_count, reports: [.documents[] | {id, title, tlp}]}'
# Record a verdict: what the indicator means (review only says it was copied correctly). Needs a read-write key.
curl -sS -X POST "$INSIGHT_URL/api/entities/$ENTITY_ID/assessment" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"verdict": "malicious", "reason": "C2 in the March campaign", "tlp": "GREEN", "valid_until": "2027-06-30"}' | jq
# "unknown" clears it
curl -sS -X POST "$INSIGHT_URL/api/entities/$ENTITY_ID/assessment" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"verdict": "unknown"}'
```

### ATT&CK techniques

Reports are tagged with the MITRE ATT&CK® technique IDs written in them; analysts add the rest. Adding or
removing a technique needs a read-write key. Enterprise is the default catalog; set `domain=mobile` or
`domain=ics` for Mobile or industrial control systems. Report tags and ID-specific report pivots work
across all three catalogs. Each technique response includes its `domain`.

```sh
# Look a technique up in the bundled catalog
curl -sS "$INSIGHT_URL/api/attack/techniques?q=powershell" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.techniques[0]'
# What reports described over the last 30 days, most reports first
curl -sS "$INSIGHT_URL/api/attack/summary?days=30" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq -r '.techniques[] | "\(.reports)\t\(.id)\t\(.name)"'
# The reports behind one technique
curl -sS "$INSIGHT_URL/api/attack/techniques/T1486/documents" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.documents[] | {id, title}'
# A layer to open in ATT&CK Navigator ("Open Existing Layer" > "Upload from local")
curl -sS -OJ "$INSIGHT_URL/api/attack/navigator?days=90" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Browse Mobile techniques and show industrial-control-system report coverage
curl -sS "$INSIGHT_URL/api/attack/techniques?domain=mobile&q=T1398" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS "$INSIGHT_URL/api/attack/summary?domain=ics&days=30" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Navigator layers contain only the selected domain
curl -sS -OJ "$INSIGHT_URL/api/attack/navigator?domain=ics&days=30" -H "Authorization: Bearer $INSIGHT_API_KEY"
# One report's techniques; add one, remove one
curl -sS "$INSIGHT_URL/api/documents/$DOC_ID/techniques" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq
curl -sS -X POST "$INSIGHT_URL/api/documents/$DOC_ID/techniques" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"technique_id": "T1566.001"}' | jq
curl -sS -X DELETE "$INSIGHT_URL/api/documents/$DOC_ID/techniques/T1059.001" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

### Industry threats and threat guides

Pick an industry, see the top groups a cited source names for it, then export a group's threat guide, its ATT&CK
Navigator layer and its indicator sweep list. `G0016` is an ATT&CK group ID from the bundled library; an actor
you created has a UUID instead. Writes need a read-write key. See [THREAT_GUIDES.md](THREAT_GUIDES.md).

```sh
# Industries, and how many groups a cited source names for each
curl -sS "$INSIGHT_URL/api/industries" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq -r '.industries[] | "\(.groups)\t\(.key)\t\(.name)"'
# The top ten for healthcare, with the evidence for each (reports naming them counted over 90 days)
curl -sS "$INSIGHT_URL/api/industries/healthcare/actors?days=90" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.actors[] | {rank, name, reports_naming_it, evidence: [.evidence[] | {source, url}]}'
# Find a group by name, alias or ID; list the actors you created
curl -sS "$INSIGHT_URL/api/actors?q=cozy" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.groups[] | {ref, name}'
# Track your own actor (optionally the same as an ATT&CK group)
ACTOR_ID=$(curl -sS -X POST "$INSIGHT_URL/api/actors" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"name": "Copper Fox", "aliases": ["CF-1"], "tlp": "AMBER"}' | jq -r .ref)
# One group: names, industry claims with sources, your decisions, linked reports
curl -sS "$INSIGHT_URL/api/actors/G0016" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq
# Track a campaign and record an explicit technique link at a chosen label
CAMPAIGN_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/campaigns" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"name":"Example series","tlp":"GREEN"}' | jq -r .id)
curl -fsS "$INSIGHT_URL/api/campaigns" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq
curl -fsS "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq
curl -fsS -X POST "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"target_kind":"technique","target_id":"T1059.001","tlp":"GREEN"}'
curl -fsS "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links/technique/T1059.001" -H "Authorization: Bearer $INSIGHT_API_KEY"
# The same link operations accept a local actor UUID
curl -fsS -X POST "$INSIGHT_URL/api/actors/$ACTOR_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"target_kind":"technique","target_id":"T1059.001","tlp":"GREEN"}'
curl -fsS "$INSIGHT_URL/api/actors/$ACTOR_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/actors/$ACTOR_ID/links/technique/T1059.001" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Link a report to the group (your decision; Insight never infers it), and remove the link
curl -sS -X POST "$INSIGHT_URL/api/actors/G0016/documents" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"document_id\": \"$DOC_ID\", \"note\": \"Same loader\"}"
curl -sS -X DELETE "$INSIGHT_URL/api/actors/G0016/documents/$DOC_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Add an industry with a citation, or remove a library claim with a reason
curl -sS -X POST "$INSIGHT_URL/api/actors/G0016/industries" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"industry": "energy", "citation_url": "https://example.org/report", "tlp": "CLEAR"}'
# The guide as JSON or Markdown; at most GREEN (for sharing)
curl -sS "$INSIGHT_URL/api/actors/G0016/guide" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.hunt.hypotheses[0]'
curl -sS -OJ "$INSIGHT_URL/api/actors/G0016/guide?format=md&max_tlp=GREEN" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
# ATT&CK Navigator layer, and the indicator sweep list (things to search for, not proof of the group)
curl -sS -OJ "$INSIGHT_URL/api/actors/G0016/navigator" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS -OJ "$INSIGHT_URL/api/actors/G0016/sweep?format=csv" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Report dates mean added dates; source activity dates are unknown. Stale values are retro-hunt only.
curl -sS "$INSIGHT_URL/api/actors/G0016/sweep?format=json" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.indicators[] | {kind, value, first_seen, last_seen, date_basis,
      observed_first_seen, observed_last_seen, age_as_of, age_weight, half_life_days, recommended_use}'
# By default only reports you linked feed the sweep list; opt in to reports that only name the group
curl -sS -OJ "$INSIGHT_URL/api/actors/G0016/sweep?format=csv&linked_only=false" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
# Hunts: start one, record a check for one hypothesis, close it
curl -sS "$INSIGHT_URL/api/actors/G0016/hunts" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq
HUNT_ID=$(curl -sS -X POST "$INSIGHT_URL/api/actors/G0016/hunts" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"title": "APT29 hunt, Q4", "tlp": "AMBER"}' | jq -r .id)
curl -sS -X PUT "$INSIGHT_URL/api/hunts/$HUNT_ID/checks/T1059.001" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"result": "nothing-found", "data_checked": "EDR process events",
  "period_start": "2026-10-01", "period_end": "2026-11-20"}'
curl -sS -X PUT "$INSIGHT_URL/api/hunts/$HUNT_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"status": "closed", "summary": "Nothing found in 7 weeks."}'
curl -sS "$INSIGHT_URL/api/hunts/$HUNT_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.checks'
# Rules: store a Sigma, YARA, Suricata or Snort rule as text (never run), link it, list, read, delete
RULE_ID=$(curl -sS -X POST "$INSIGHT_URL/api/rules" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' --data-binary @- <<'JSON' | jq -r .id
{"kind": "sigma", "name": "Encoded PowerShell", "licence": "DRL-1.1", "tlp": "CLEAR",
 "body": "title: Encoded PowerShell\nlogsource:\n  product: windows\ndetection:\n  sel:\n    CommandLine|contains: ' -enc '\n  condition: sel\n"}
JSON
)
curl -sS -X POST "$INSIGHT_URL/api/rules/$RULE_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"target_kind": "technique", "target_id": "T1059.001"}'
curl -sS -X DELETE "$INSIGHT_URL/api/rules/$RULE_ID/links" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"target_kind": "technique", "target_id": "T1059.001"}'
curl -sS "$INSIGHT_URL/api/rules?kind=sigma" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.[] | {id, name, linked_to}'
curl -sS "$INSIGHT_URL/api/rules/$RULE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r .body
curl -fsS "$INSIGHT_URL/api/rules/$RULE_ID/export" -H "Authorization: Bearer $INSIGHT_API_KEY" -o rule.zip
curl -sS -X DELETE "$INSIGHT_URL/api/rules/$RULE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

### Telemetry inventory

Use the [inventory API](API.md#telemetry-inventory) to describe available sources. Use short names for
products and teams. Keep log samples, passwords, addresses and queries out of this inventory.
These commands use a key with both `read-intel` and `admin` scopes at AMBER or higher.

Create one example environment, add a backend and a source, then read both lists.

```bash
AUTH="Authorization: Bearer $INSIGHT_API_KEY"
JSON='Content-Type: application/json'
ENV_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/telemetry/environments" -H "$AUTH" -H "$JSON" \
  -d '{"name":"Example lab"}' | jq -er '.id')
BACKEND_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/backends" \
  -H "$AUTH" -H "$JSON" -d '{"language":"spl","schema_profile":"splunk-cim"}' | jq -er '.id')
SOURCE_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/sources" \
  -H "$AUTH" -H "$JSON" -d '{"telemetry_family":"endpoint-registry","product":"Sysmon",
  "data_components":["DC0063"],"platforms":["Windows"],"coverage_percent":85,
  "retention_days":30,"owner":"Blue Team"}' | jq -er '.id')
curl -fsS "$INSIGHT_URL/api/telemetry/environments?limit=25&offset=0" -H "$AUTH"
curl -fsS "$INSIGHT_URL/api/telemetry/environments/$ENV_ID" -H "$AUTH" | jq .
```

Edit by ID. Recheck the environment's `tlp` after changes. It applies to both lists.

```bash
curl -fsS -X PATCH "$INSIGHT_URL/api/telemetry/environments/$ENV_ID" \
  -H "$AUTH" -H "$JSON" -d '{"name":"West lab"}'
curl -fsS -X PATCH "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/backends/$BACKEND_ID" \
  -H "$AUTH" -H "$JSON" -d '{"language":"kql","schema_profile":"ASIM"}'
curl -fsS -X PATCH "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/sources/$SOURCE_ID" \
  -H "$AUTH" -H "$JSON" -d '{"retention_days":90}'
```

To create a separate environment from YAML, send one document up to 256 KiB. For a local file,
use `--data-binary @inventory.yaml`. Every successful import creates a new ID. If any field fails,
the whole import fails.

```bash
curl -fsS -X POST "$INSIGHT_URL/api/telemetry/import" -H "$AUTH" \
  -H 'Content-Type: application/yaml' --data-binary @- <<'YAML'
name: East lab
tlp: AMBER
backends:
  - language: elastic-eql
    schema_profile: ecs
sources:
  - telemetry_family: endpoint-registry
    product: Sysmon
    data_components: [DC0063]
    platforms: [Windows]
    coverage_percent: 95
    retention_days: 90
    owner: Blue Team
YAML
```

To remove the example records, use their saved IDs. Deleting an environment also deletes any
remaining backends and sources in it. The separate YAML import keeps its own ID.

```bash
curl -fsS -X DELETE "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/backends/$BACKEND_ID" -H "$AUTH"
curl -fsS -X DELETE "$INSIGHT_URL/api/telemetry/environments/$ENV_ID/sources/$SOURCE_ID" -H "$AUTH"
curl -fsS -X DELETE "$INSIGHT_URL/api/telemetry/environments/$ENV_ID" -H "$AUTH"
```

### Hunt packages

One hypothesis for a hunt tool, with the ATT&CK techniques, indicators, rules and reports behind it
([ADR 0034](adr/0034-hunt-packages.md)). Published packages are served in the *Hunt packages* TAXII
collection; retired ones come back as revoked. A package takes the strictest label of what it holds.

```bash
# A draft with a group and a technique, then an indicator, a rule and a report for context
PKG_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"title": "Encoded PowerShell beacons", "group": "G0016", "tlp": "GREEN",
  "hypothesis": "The crew runs encoded PowerShell, then beacons over HTTPS.",
  "items": [{"kind": "technique", "target_id": "T1059.001"}]}' | jq -r .id)
ITEM_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$PKG_ID/items" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"kind\": \"indicator\", \"target_id\": \"$ENTITY_ID\"}" | jq -r .id)
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$PKG_ID/items" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"kind\": \"rule\", \"target_id\": \"$RULE_ID\"}"
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$PKG_ID/items" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"kind\": \"document\", \"target_id\": \"$DOC_ID\"}"
# Check the STIX a hunt tool will get, then publish
curl -fsS "$INSIGHT_URL/api/hunt-packages/$PKG_ID/stix" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.objects[] | {type, name, pattern_type}'
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$PKG_ID/publish" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Packages with what they hold, and one package
curl -fsS "$INSIGHT_URL/api/hunt-packages?status=published" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.hunt_packages[] | {id, title, techniques, indicators, rules}'
curl -fsS "$INSIGHT_URL/api/hunt-packages/$PKG_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.items[] | {kind, name}'
# Change the hypothesis, remove an item (the label stays), retire, delete
curl -fsS -X PATCH "$INSIGHT_URL/api/hunt-packages/$PKG_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"hypothesis": "Encoded PowerShell, then beacons over DNS."}'
curl -fsS -X DELETE "$INSIGHT_URL/api/hunt-packages/$PKG_ID/items/$ITEM_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$PKG_ID/retire" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/hunt-packages/$PKG_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

### Saved guide comparisons

Only an explicit save or review records history. Review the downloaded JSON before these writes; a hash
is a content precondition and grants no access. Use a key with the existing hunt-package write grant.
Browser sessions also need `X-CSRF-Token`. Read-only keys can compare within their current TLP ceiling.

```bash
# Build and review a current guide, then explicitly save it as a package with a first capture.
curl -fsS "$INSIGHT_URL/api/hunt-guides/theme/ransomware" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o guide-to-review.json
guide_hash=$(jq -r .content_hash guide-to-review.json)
jq -n --arg expected_hash "$guide_hash" \
  '{kind:"theme", ref:"ransomware", expected_hash:$expected_hash}' > guide-save.json
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/from-guide" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  --data-binary @guide-save.json -o saved-guide-package.json
guide_package_id=$(jq -r .id saved-guide-package.json)

# Read the original plan. This theme has a planning hunt with no query examples.
curl -fsS "$INSIGHT_URL/api/hunt-packages/$guide_package_id" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o original-package.json
jq '.guide_items | {guide_hash, hunts}' original-package.json

# Compare the latest explicit review with evidence visible now. This read creates no capture.
curl -fsS "$INSIGHT_URL/api/hunt-packages/$guide_package_id/guide-changes" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o guide-changes.json
jq '.item_changes' guide-changes.json
old_guide_hash=$(jq -r .before.content_hash guide-changes.json)
current_guide_hash=$(jq -r .after.content_hash guide-changes.json)
previous_snapshot_id=$(jq -r .before.snapshot_id guide-changes.json)
curl -fsS --get "$INSIGHT_URL/api/hunt-packages/$guide_package_id/guide-changes/compare" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode "from_hash=$old_guide_hash" --data-urlencode "to_hash=$current_guide_hash"

# Obtain and review the current guide. expected_hash refuses unseen movement between these steps.
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/theme/ransomware" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode "expected_hash=$current_guide_hash" -o current-guide-to-review.json
jq -n --arg expected_hash "$current_guide_hash" --arg previous_snapshot_id "$previous_snapshot_id" \
  '{expected_hash:$expected_hash, previous_snapshot_id:$previous_snapshot_id}' > guide-review.json
curl -fsS -X POST "$INSIGHT_URL/api/hunt-packages/$guide_package_id/guide-reviews" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  --data-binary @guide-review.json
```

For `available: false`, stop: a legacy package has no saved baseline. A `409` means content, review revision
or package state changed, or history is full; read and review current state before retrying. Hidden or
missing sources and unknown hashes give the same `404`. Visible rejection/supersession can appear as a
historical removal, not an active IOC recommendation. Reads reauthorize all retained source dependencies.
Same-hash explicit re-reviews retain separate clocks; hash lookup picks the newest matching revision.
[Limits, membership scope and migration](GUIDE_CHANGES.md).

### Hunt guide previews and downloads

Coverage is a separate read-only projection; it does not change the guide JSON or file formats.
Its counts describe shown static examples and cap reasons, with local readiness explicitly unassessed.
Read the full ranked list in pages, retaining the first page's content hash to detect changed evidence:

```bash
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/actor/G0016/coverage" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'limit=25' -o guide-coverage.json
coverage_hash=$(python -c 'import json; print(json.load(open("guide-coverage.json"))["content_hash"])')
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/actor/G0016/coverage" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'offset=25' --data-urlencode 'limit=25' \
  --data-urlencode "expected_hash=$coverage_hash"
```

Follow `next_offset` until it is null. A `409` means restart with the current first page. Every read checks
current access; hidden and missing subjects both return `404`. [Complete coverage contract](HUNT_GUIDE_COVERAGE.md).

Every guide includes `id`, `schema_version`, `content_hash`, `build_commit`, `attack_release` and
`valid_until`. Default JSON uses `insight-hunt-guide-2`, with typed `hunts`. To require the content you
reviewed, first obtain version 2 JSON, then send its hash on the file read:

```bash
curl -fsS "$INSIGHT_URL/api/hunt-guides/theme/ransomware?format=json&version=2" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o hunt-preview.json
guide_hash=$(python -c 'import json; print(json.load(open("hunt-preview.json"))["content_hash"])')
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/theme/ransomware" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'format=md' --data-urlencode "expected_hash=$guide_hash" -o hunt-guide.md
```

Review `hunt-preview.json` before the file request. A `409` means the current visible content changed;
fetch and review JSON again. Hidden or missing subjects remain `404`. Successful JSON and file responses
are `no-store` and carry `X-Insight-Guide-Hash`. The hash identifies semantic content, not identical bytes
across formats or a right to access an older version. [Review window and workspace behavior](THREAT_HUNT.md#guide-identity-and-checked-downloads-r15).

Read the schema with the same authenticated READ permission and a key carrying `read-intel`. This request
returns the contract; it reads no intelligence, writes no audit event and imports nothing:

```bash
curl -fsS "$INSIGHT_URL/api/hunt-guides/schema" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o insight-hunt-guide-2.schema.json
```

For one transition release, clients expecting the old JSON fields can request version 1 explicitly:

```bash
curl -fsS "$INSIGHT_URL/api/hunt-guides/theme/ransomware?format=json&version=1" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o hunt-guide-v1.json
legacy_hash=$(python -c 'import json; print(json.load(open("hunt-guide-v1.json"))["content_hash"])')
curl -fsS --get "$INSIGHT_URL/api/hunt-guides/theme/ransomware" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'format=json' --data-urlencode 'version=1' \
  --data-urlencode "expected_hash=$legacy_hash" -o hunt-guide-v1-checked.json
```

Version 1 retains its old nested shapes and has no `hunts` field. It uses a separate hash, so do not use
`legacy_hash` for a version 2 JSON or file request. Version 1 with Markdown/PDF returns `422`. A change to
only a typed criterion, requirement or guardrail changes the version 2 hash and requires a new review.
[Field reference, offline rendering and compatibility](HUNT_GUIDE_SCHEMA.md).

Actor/software responses also include `catalog_sources`, separate from imported report evidence.
Items contain `{source_id, title, url, publisher, published_at, linked}`; unknown publisher/date fields
are empty strings. Link state reflects only current reports and associations within your TLP limit.
Other kinds return an empty array. [Full field semantics and workspace linking](HUNT_GUIDE_SOURCES.md).

Actor guides include up to six telemetry-family playbooks and static Defender KQL, Splunk SPL, Elastic EQL
and Security Onion Hunt examples. Version 2 puts their exact text in `hunts[].detections`; both file
formats derive their playbook display from the same typed records. Legacy JSON keeps `sections[].queries`.
R19 adds `telemetry_family` and `template_matches` with the subject/template IDs, exact or parent/child
relation, and pinned data-component witnesses. These explain selection, not actor attribution.
Every hunt is `unverified_planning`, every example is `unverified`, and required-data availability is
`not_assessed`. No schema or template membership claims silver/gold verification.
In version 2, inspect `hunts[].effort` for authored level, minute bounds, useful skills and suggested roles.
An unrated planning outline has `effort: null`; an old document may omit it. These values also print in
Markdown/PDF and affect the reviewed content hash. Workspace level/time filters only change the view;
API exports and package creation still use the complete guide.

Choose dates, indexes and required log mappings in your own tool before using an example. For a catalog
actor, use a returned reference such as `actor/G1054` with the same `format=json`, `md` or `pdf` routes below.

Every kind's JSON also has an ordered `techniques` array. Read its `report_ids`, `reason`, `tactics` and
catalog counts to see why a method ranked where it did. It includes methods beyond the twelve detailed
entries in the preview. A `has_playbook` flag describes starter availability, not verification or execution.
The examples below request the same array without any extra parameter.

These reads work with a session carrying READ or a key with `read-intel`. They respect both the key and instance
sharing ceilings. The guide uses saved metadata and fixed advice; it neither contacts a source nor runs a
hunt. It is not saved as a product or package. Each successful generation records `hunt.guide` in the audit.

Use `INSIGHT_URL` and `INSIGHT_API_KEY` as described above. Search returns up to 50 choices per kind, after
filtering. Omit `kind` to request all nine lists. Use a returned `ref` for the download; the theme example
below is built in. For reports, search covers title, source and body.

```bash
curl -fsS --get "$INSIGHT_URL/api/hunt-guides" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'kind=industry' --data-urlencode 'q=banking'
curl -fsS -o sector-hunt.md "$INSIGHT_URL/api/hunt-guides/industry/finance?format=md" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -o sector-hunt.pdf "$INSIGHT_URL/api/hunt-guides/industry/finance?format=pdf" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS "$INSIGHT_URL/api/hunt-guides/industry/finance" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.techniques[:12] | .[] | {id, catalog_groups, catalog_group_total, report_ids, reason}'
curl -fsS --get "$INSIGHT_URL/api/hunt-guides" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'kind=theme' --data-urlencode 'q=ransom'
curl -fsS --get "$INSIGHT_URL/api/hunt-guides" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" \
  --data-urlencode 'kind=document' --data-urlencode 'q=FBI'
curl -fsS "$INSIGHT_URL/api/hunt-guides/theme/ransomware?format=json" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -o hunt-guide.md "$INSIGHT_URL/api/hunt-guides/theme/ransomware?format=md" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -o hunt-guide.pdf "$INSIGHT_URL/api/hunt-guides/theme/ransomware?format=pdf" \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
```

The FBI search only finds reports already added to your workspace; it does not add or query a feed. Other
`kind` values are `actor`, `cve`, `exploit`, `software`, `indicator` and `campaign`. Use IDs from choices, and
URL-encode a path reference if needed. Hidden/missing subjects return the same `404`; invalid formats or
oversized inputs return `422`. Refining `q` can find choices outside the first 50. Guide content is bounded
to 20 reports, 100 eligible indicators and 12 techniques; limit notes explain omitted data. Review the
sharing label and source terms before passing the file to another person.

The **Sector / Industry** guide uses the existing category keys. Leave `q` empty to browse all 15.
It combines cited group background with related current reports added in the last 30 days, explaining
whether each report mentions the sector or has an explicit group link. The guide does not claim every
listed technique or report describes an attack on that sector. Save it as a draft package from the workspace
with **Save as hunt package**; publishing remains a separate action.

Industry group order uses catalog source, latest visible linked-report date and catalog update date.
Technique counts include every eligible sector group, including those outside the five displayed groups;
analyst records matched to the same ATT&CK group count once. Report tags retain priority, followed by the
most common exact catalog methods for that sector. Counts describe saved associations, not attack rates
or query verification. [Ordering, missing dates and privacy](THREAT_HUNT.md#sector-evidence-order-r11)

### Products (cases)

The workspace keeps products under **Threat Hunt → Saved intelligence reports**: intelligence in progress,
with evidence and working notes
([ADR 0029](adr/0029-cases.md), [ADR 0036](adr/0036-intelligence-products.md)). It takes the strictest label of
what it holds and keeps it when items are removed. An archived (closed) case answers `409` to changes until it
is reopened.

```bash
# Start a product and add its evidence: a report and an indicator; note what you asked for
CASE_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/cases" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"title": "Edge appliance exploitation", "tlp": "GREEN",
  "product_type": "assessment", "audience": "CISO and SOC leads"}' | jq -r .id)
REPORT_ITEM=$(curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/items" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"kind\": \"document\", \"target_id\": \"$DOC_ID\"}" | jq -r .id)
ITEM_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/items" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"kind\": \"indicator\", \"target_id\": \"$ENTITY_ID\"}" | jq -r .id)
curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/notes" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"text": "Asked the network team for firewall logs."}'
# Write the product: the bottom line, the analysis, a key judgement with its evidence, and a gap
curl -fsS -X PATCH "$INSIGHT_URL/api/cases/$CASE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"bluf": "Expect more edge appliance exploitation this quarter.",
  "summary": "Two crews exploited the same gateway flaw in November."}'
JUDGEMENT_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/judgements" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"statement\": \"The crews will keep exploiting edge appliances.\",
  \"likelihood\": \"very-likely\", \"confidence\": \"moderate\", \"evidence\": [\"$REPORT_ITEM\", \"$ITEM_ID\"]}" | jq -r .id)
curl -fsS -X PATCH "$INSIGHT_URL/api/cases/$CASE_ID/judgements/$JUDGEMENT_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"confidence": "high", "position": 1}'
GAP_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/gaps" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"question": "Which of our gateways are exposed?"}' | jq -r .id)
curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/gaps/$GAP_ID/rfi" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Publish version 1, read it back, and download it as a PDF, Markdown and STIX
curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/publish" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS "$INSIGHT_URL/api/cases/$CASE_ID/product?version=1" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '{bluf, judgements}'
curl -fsS -OJ "$INSIGHT_URL/api/cases/$CASE_ID/export?format=pdf&version=1" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -OJ "$INSIGHT_URL/api/cases/$CASE_ID/export?format=md&version=1" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -OJ "$INSIGHT_URL/api/cases/$CASE_ID/export?format=stix&version=1" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Products in progress, one with its evidence, judgements and versions, and what happened to it
curl -fsS "$INSIGHT_URL/api/cases?status=open" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.cases[] | {id, title, version}'
curl -fsS "$INSIGHT_URL/api/cases/$CASE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '{items, judgements, versions}'
curl -fsS "$INSIGHT_URL/api/cases/$CASE_ID/timeline" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq -r '.events[] | "\(.at)\t\(.action)\t\(.actor)"'
# Remove a judgement, a gap or an item (the label stays), archive with a note, reopen, delete
curl -fsS -X DELETE "$INSIGHT_URL/api/cases/$CASE_ID/judgements/$JUDGEMENT_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/cases/$CASE_ID/gaps/$GAP_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/cases/$CASE_ID/items/$ITEM_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/close" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"note": "Published as version 1; no more collection planned."}'
curl -fsS -X POST "$INSIGHT_URL/api/cases/$CASE_ID/reopen" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/cases/$CASE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

### Requirements and requests for information

The questions your intelligence work answers ([ADR 0032](adr/0032-intelligence-requirements.md)): priority
intelligence requirements (`pir`), narrower requirements under one (`ir`, with `parent_id`), and requests for
information (`rfi`). Criteria say which reports address a requirement: a `term` in the text, a `cve` it
mentions, a `technique` tagged on it, or a `group` or `campaign` linked to it. Matches are counted on read, only
from reports the caller may see. Like a case, a requirement takes the strictest label of its text, criteria
and cited reports, and keeps it when they are removed. A retired requirement answers `409` to changes.

```bash
# A PIR, with what makes a report relevant to it
REQ_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/requirements" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"kind": "pir", "question": "Are ransomware groups exploiting our edge devices?",
  "stakeholder": "CISO", "priority": "high", "tlp": "GREEN", "criteria": [{"kind": "cve", "value": "CVE-2024-3400"}]}' | jq -r .id)
CRITERION_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/requirements/$REQ_ID/criteria" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"kind": "group", "value": "G0016"}' | jq -r .id)
# Open requirements with their coverage, then one with its matching reports
curl -fsS "$INSIGHT_URL/api/requirements?status=open" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.requirements[] | {id, kind, question, recent_matches, quiet}'
curl -fsS "$INSIGHT_URL/api/requirements/$REQ_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.matches[] | {title, because}'
# Which open requirements one report addresses
curl -fsS "$INSIGHT_URL/api/documents/$DOC_ID/requirements" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.requirements[] | {question, because}'
# Cite a report as evidence, record the current answer, change the priority
EVIDENCE_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/requirements/$REQ_ID/evidence" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"document_id\": \"$DOC_ID\", \"note\": \"Confirms exploitation.\"}" | jq -r .id)
curl -fsS -X POST "$INSIGHT_URL/api/requirements/$REQ_ID/answer" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"answer": "Yes: two crews since October."}'
curl -fsS -X PATCH "$INSIGHT_URL/api/requirements/$REQ_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"priority": "medium"}'
# Remove a criterion or a citation (the label stays), retire, reopen, delete
curl -fsS -X DELETE "$INSIGHT_URL/api/requirements/$REQ_ID/criteria/$CRITERION_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/requirements/$REQ_ID/evidence/$EVIDENCE_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X POST "$INSIGHT_URL/api/requirements/$REQ_ID/retire" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X POST "$INSIGHT_URL/api/requirements/$REQ_ID/reopen" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -fsS -X DELETE "$INSIGHT_URL/api/requirements/$REQ_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

**A hunt or response tool asks a question.** For a new credential, explicitly grant `admin` for RFI
submission and `read-intel` to read its answer. `admin` also permits the existing analyst write surface;
use it only for a trusted REST integration. A migrated legacy `read-feedback` key keeps its narrower old
intake until expiry or rotation. The new `read-feedback` scope itself reads sightings and never writes.
`external_ref` is the tool's own reference.

```bash
RFI_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/rfis" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"question": "Is 203.0.113.70 known C2?", "requester": "Hunt team",
  "priority": "high", "tlp": "AMBER", "external_ref": "hunt-42"}' | jq -r .id)
curl -fsS "$INSIGHT_URL/api/requirements/$RFI_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '{status, answer, answered_at}'
```

### Sightings

A hunt tool reports a known indicator it saw in its own data ([ADR 0035](adr/0035-sightings.md)). Each place
it was seen counts as a completely reliable source in the indicator's confidence, ageing from when it was last
seen. Give the writer `write-sightings`; add `read-feedback` only if it also needs to read sightings.

```bash
# Seen 12 times in the east office, while running a hunt package
SIGHTING_ID=$(curl -fsS -X POST "$INSIGHT_URL/api/sightings" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"value\": \"203.0.113.70\", \"first_seen\": \"2026-11-20T08:15:00Z\",
  \"last_seen\": \"2026-11-21T17:40:00Z\", \"count\": 12, \"where\": \"East office proxy\", \"observer\": \"Shift\",
  \"hunt_package_id\": \"$PKG_ID\", \"external_ref\": \"hunt-42\", \"tlp\": \"AMBER\"}" | jq -r .id)
# Sightings of one indicator, and its confidence with them
curl -fsS "$INSIGHT_URL/api/sightings?entity_id=$ENTITY_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.sightings[] | {value, where, count, last_seen}'
curl -fsS "$INSIGHT_URL/api/entities/$ENTITY_ID/confidence" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.sources[] | select(.kind == "sighting")'
# Remove one reported by mistake (needs read-write access)
curl -fsS -X DELETE "$INSIGHT_URL/api/sightings/$SIGHTING_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

### Confidence and source reliability

Grade each source A (completely reliable) to F (cannot be judged) and each report 1 (confirmed) to 6 (cannot
be judged); Insight combines the grades, agreement between sources and age into a confidence score from 0 to
100 for each indicator ([ADR 0033](adr/0033-confidence-and-source-reliability.md)). IP addresses lose half
their weight every 30 days by default; hashes do not age.

```bash
# What each source adds, and how often its indicators are rejected
curl -fsS "$INSIGHT_URL/api/source-ratings" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.sources[] | {source_name, reliability, reports, unique_indicators, rejected}'
# Grade a source, and age its network indicators faster
curl -fsS -X PUT "$INSIGHT_URL/api/source-ratings" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"source_name": "CISA advisories", "reliability": "A"}'
curl -fsS -X PUT "$INSIGHT_URL/api/source-ratings" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"source_name": "Paste feed", "reliability": "D", "half_life_days": 7}'
# Mark a report as confirmed by other sources
curl -fsS -X PUT "$INSIGHT_URL/api/documents/$DOC_ID/credibility" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"credibility": 1}'
# An indicator's confidence and the sources behind it
curl -fsS "$INSIGHT_URL/api/entities/$ENTITY_ID/confidence" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '{score, band, sources: [.sources[] | {source_name, reliability, weight}]}'
```

### Infrastructure pivots (explicit outbound approval)

Enable **Use crt.sh** in Settings first. This synthetic domain must already have an accepted indicator in a
current CLEAR report. Use an unlimited read-write key for POST; GET also accepts read-only or limited keys.
The POST explicitly approves sharing the domain with crt.sh. A fresh cache is reused for 24 hours.

```sh
curl -sS -X POST "$INSIGHT_URL/api/pivots/crtsh" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"value":"example.com","approved":true}'
curl -sS -G "$INSIGHT_URL/api/pivots" --data-urlencode 'value=example.com' \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
```

Configure your approved CIRCL credentials on the host and enable **Use CIRCL passive DNS** in Settings.
This synthetic domain must already have an accepted indicator in a current CLEAR report. POST requires an
unlimited read-write key; GET also accepts read-only or limited keys. Never send provider credentials to
these routes. The POST explicitly approves sharing this value with CIRCL; active resolution is disabled.

```sh
curl -sS -X POST "$INSIGHT_URL/api/pivots/circl" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"value":"example.com","approved":true}'
curl -sS -G "$INSIGHT_URL/api/pivots" --data-urlencode 'value=example.com' \
  -H "Authorization: Bearer $INSIGHT_API_KEY"
```

Both routes recheck current accepted CLEAR evidence. The GET never contacts a provider.
[Operator guide and provider limits](INFRASTRUCTURE_PIVOTS.md).

### Sources and enrichment (outbound internet)

Sync imports an enabled curated or operator-defined feed. In **Sources → Your sources**, enter the HTTPS
feed URL, select the TLP label and choose the publisher's reuse rule. The subscription starts off. Switch it
on before syncing it or setting a schedule. Changing the endpoint requires a fresh switch-on. Each source
has an `op-` key you can look up with an API key that may see its label.

```sh
curl -sS "$INSIGHT_URL/api/operator-sources" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.[] | {key, name, kind, tlp, reuse, enabled}'
```

For a TAXII 2.1 source, use the server's API root and the exact collection ID. An authenticated server
can use a host environment variable such as `INSIGHT_SOURCE_PARTNER`, containing a bearer token or
`user:password`. The request body sent from the signed-in browser contains only the variable name:

```json
{"kind":"taxii","name":"Partner collection","url":"https://partner.example.org/taxii/","collection_id":"reviewed","credential_env":"INSIGHT_SOURCE_PARTNER","tlp":"GREEN","reuse":"metadata"}
```

Omit `credential_env` for an anonymous collection. Read `configured` in the definition to check availability.
Once switched on, a manual or scheduled sync resumes after the last successful import. A failed page leaves
the previous resume point in place. [TAXII collection polling](TAXII.md)

A browser integration can create the same subscription with `POST /api/operator-sources` and a body such as
`{"name":"Partner advisories","url":"https://partner.example.org/advisories.xml","tlp":"GREEN","reuse":"metadata"}`.
Use the signed-in session's `X-CSRF-Token` for writes. Scripts with an unlimited read-write key may sync an
enabled source by its key. A TLP-limited key can read its visible sources, their schedules and permitted
history. [Source API](API.md#sources-and-enrichment)

```sh
# Registry and the last 5 runs of each source: cisa-kev, cisa-csaf, sans-isc, ncsc
curl -sS "$INSIGHT_URL/api/sources" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.[] | {key, name, last_run: .runs[0]}'
# Run one source now (read-write key). 409: another sync is running; 502: the source failed (recorded as a run)
curl -sS -X POST "$INSIGHT_URL/api/sources/cisa-kev/sync" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Run every source in turn (read-write key); each result says success or error, and one failure does not stop the rest
curl -sS -X POST "$INSIGHT_URL/api/sources/sync-all" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.results[] | {key, status}'
# How often each source syncs by itself (0: only when asked, the default)
curl -sS "$INSIGHT_URL/api/schedules" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Recent background jobs (scheduled syncs, alerts, automatic CVE lookups) and how they went
curl -sS "$INSIGHT_URL/api/jobs?limit=5" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.[] | {kind, key, status, message}'
# Look up a CVE that a report mentions (provider: epss or nvd; read-write key). Cached. One request per provider
# window (NVD 6.5 s, or 0.7 s with a key; EPSS 1 s) across all callers and automatic lookups: 429 says how long to wait
curl -sS -X POST "$INSIGHT_URL/api/enrichment/epss/CVE-2023-34362" -H "Authorization: Bearer $INSIGHT_API_KEY"
# This POST authorizes sharing the address with GreyNoise. Set IP to a reviewed public IPv4 in a CLEAR report.
curl -sS -X POST "$INSIGHT_URL/api/enrichment/greynoise/$IP" -H "Authorization: Bearer $INSIGHT_API_KEY"
# This GET reads only the cached result and its timestamp.
curl -sS "$INSIGHT_URL/api/ips/$IP/greynoise" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Optional, with your own INSIGHT_SHODAN_KEY: send the same reviewed CLEAR address to Shodan (ADR 0031), then read the cache
curl -sS -X POST "$INSIGHT_URL/api/enrichment/shodan/$IP" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '{ports, vulns, org, attribution}'
curl -sS "$INSIGHT_URL/api/ips/$IP/shodan" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Censys Platform: private sign-in mode, host PAT, and one reviewed CLEAR IPv4/IPv6. May use account credits.
# This body explicitly approves disclosing the IP to Censys. The key must be unlimited and read-write.
curl -sS -X POST "$INSIGHT_URL/api/enrichment/censys/$IP" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d '{"approved":true}' | jq '{services, network_name, attribution}'
# Read the last eligible private cache result; this makes no external request.
curl -sS "$INSIGHT_URL/api/ips/$IP/censys" -H "Authorization: Bearer $INSIGHT_API_KEY"
# The CVEs in your reports, most urgent first (ransomware, known exploited, likely attacked, critical, high), and why
curl -sS "$INSIGHT_URL/api/cves?days=30&limit=10" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '.cves[] | {cve, label, reason, cvss: .cvss.score, epss: .epss.probability}'
# Read the cached CVSS and EPSS scores without contacting anyone (404 unless a report you can see mentions the CVE)
curl -sS "$INSIGHT_URL/api/cves/CVE-2023-34362/scores" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '{cvss: .nvd.score, severity: .nvd.severity, epss: .epss.probability, percentile: .epss.percentile}'
# Reports about a subject, best match first (every word must match; quotes keep a phrase together)
curl -sS -G "$INSIGHT_URL/api/search" --data-urlencode 'q="initial access" broker' \
  -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.results[] | {title, score, snippet}'
# What a report links to, and what is two steps away (indicators, reports, techniques, groups, actors, campaigns)
curl -sS "$INSIGHT_URL/api/graph?node=report:$DOC_ID&depth=2" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq '{nodes: [.nodes[] | {type, label}], edges: (.edges | length)}'
```

Turning a schedule on or off is for a signed-in browser session (the *Sources* tab, or the cookie jar of §2.2)
or the host's CLI, never an API key (`403`):

```sh
curl -sS -b "$JAR" -X PUT "$INSIGHT_URL/api/schedules/cisa-kev" -H "X-CSRF-Token: $CSRF" \
  -H 'Content-Type: application/json' -d '{"interval_minutes": 1440, "at": "00:00"}'   # daily at midnight UTC
insight schedule all --every 24h --at 00:00     # on the host: every source daily at 00:00 UTC (off: only when asked)
```

Enrichment answers `422` for a malformed or unknown CVE (`Import a report mentioning this CVE first`), `429`
within 6.5 s of the previous lookup, and `502` when the provider fails. A refused request (`422`) does not start
the 6.5 s window. TLP-limited keys cannot use enrichment (`403`).

### Workspace

```sh
# Counters (current revisions only; a TLP-limited key counts only what it can see)
curl -sS "$INSIGHT_URL/api/stats" -H "Authorization: Bearer $INSIGHT_API_KEY"
# The latest 200 audit events, with who acted: operator, api-key:<key id>, cli, connector:<source>, system
curl -sS "$INSIGHT_URL/api/audit" -H "Authorization: Bearer $INSIGHT_API_KEY" | jq '.[0:3]'
# Organisation watch terms (not for TLP-limited keys)
curl -sS "$INSIGHT_URL/api/watch-terms" -H "Authorization: Bearer $INSIGHT_API_KEY"
# Load the synthetic demo reports (idempotent; the cookie jar of §2.2). Do not use on a production instance
curl -sS -b "$JAR" -X POST "$INSIGHT_URL/api/demo" -H "X-CSRF-Token: $CSRF"   # browser session only (API keys: 403)
```

## 5. Recipes

### 5.1 Feed a SIEM or firewall on a schedule

Create a `read-blocklist` key limited to what the device may hold:

```bash
make api-key-create NAME=siem SCOPE=read-blocklist MAX_TLP=GREEN TOKEN_FILE=/data/siem.key
```

Fetch one blocklist per kind per run. Every 15 minutes for two kinds uses 8 of the 30 requests per hour.

```bash
#!/usr/bin/env bash
# Cron: */15 * * * * /opt/siem/pull-insight-blocklists.sh   (INSIGHT_URL and INSIGHT_API_KEY from a protected env file)
set -euo pipefail
for kind in ip domain; do
  out=/var/lib/siem/insight-$kind.txt
  curl -sS --fail-with-body --retry 3 "$INSIGHT_URL/api/iocs/blocklist?kind=$kind" \
    -H "Authorization: Bearer $INSIGHT_API_KEY" -o "$out.tmp"
  mv "$out.tmp" "$out"   # the firewall only ever reads a complete file
done
```

The blocklist holds only values an analyst judged **malicious** (a verdict, recorded in the reader or with
`POST /api/entities/{id}/assessment`), with an accepted mention and no warning flag, until the verdict expires.
That is the safe input for a blocking control. **Accepted is not a verdict:** it means Insight copied the value
correctly, and a report can name an indicator as a victim, a test address or a counter-example.

For context in searches and alerts rather than blocking, pull the full export instead (every 5 minutes uses
12 of the 30 requests per hour, so run one or the other at that rate):

```bash
#!/usr/bin/env bash
# Cron: */5 * * * * /opt/siem/pull-insight-iocs.sh   (INSIGHT_URL and INSIGHT_API_KEY from a protected env file)
set -euo pipefail
out=/var/lib/siem/insight-iocs.json
curl -sS --fail-with-body --retry 3 \
  "$INSIGHT_URL/api/iocs/export?review_status=accepted&evidence=false" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -o "$out.tmp"
mv "$out.tmp" "$out"     # the SIEM only ever reads a complete file
```

`--retry` also waits out `429` responses (curl honours `Retry-After`). Each IOC in the export carries its
`verdict` and `flags`, so the SIEM can weigh a `malicious` indicator differently from an `unknown` one and skip
flagged values.

### 5.2 Ingest a text file

`jq -Rs` turns the file into a JSON string safely (quotes, newlines, any characters):

```sh
printf 'Observed beaconing to 198.51.100.23 and CVE-2024-3400 exploitation.\nTLP:AMBER\n' > report.txt
jq -Rs --arg title "Incident 2026-014" --arg source "IR team" \
  '{title: $title, source_name: $source, tlp: "AMBER", body: .}' report.txt \
  | curl -sS "$INSIGHT_URL/api/documents" -H "Authorization: Bearer $INSIGHT_API_KEY" \
      -H 'Content-Type: application/json' -d @- | jq '{id, created, tlp, entity_count}'
rm -f report.txt
```

Reports up to 200,000 characters and 2,000 indicator mentions are accepted; split longer ones.

### 5.3 Page through every report

```sh
offset=0
while :; do
  page=$(curl -sS "$INSIGHT_URL/api/documents?offset=$offset&limit=200" -H "Authorization: Bearer $INSIGHT_API_KEY")
  count=$(echo "$page" | jq length)
  echo "$page" | jq -r '.[] | "\(.created_at)\t\(.tlp)\t\(.title)"'
  [ "$count" -lt 200 ] && break
  offset=$((offset + 200))
done
```

### 5.4 Accept every indicator in a report

```sh
curl -sS "$INSIGHT_URL/api/documents/$DOC_ID" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  | jq -r '.observations[] | select(.review_status == "unreviewed") | .id' \
  | while read -r obs; do
      curl -sS "$INSIGHT_URL/api/observations/$obs/review" -H "Authorization: Bearer $INSIGHT_API_KEY" \
        -H 'Content-Type: application/json' -d '{"status": "accepted"}'; echo
    done
```

Review before accepting in bulk: rejected mentions are how analysts keep wrong extractions out of exports.

### 5.5 Back off on 429 in your own code

```sh
insight_get() {   # usage: insight_get /api/path  ->  prints the body; waits out rate limits
  local path=$1 headers body status wait
  headers=$(mktemp); body=$(mktemp)
  for attempt in 1 2 3 4 5; do
    status=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$INSIGHT_URL$path" \
      -H "Authorization: Bearer $INSIGHT_API_KEY")
    [ "$status" != 429 ] && break
    wait=$(sed -n 's/^[Rr]etry-[Aa]fter: *\([0-9]*\).*/\1/p' "$headers"); sleep "${wait:-5}"
  done
  cat "$body"; rm -f "$headers" "$body"
  [ "$status" -lt 400 ]
}
insight_get /api/stats
```

### 5.6 Python

```python
import os

import httpx

client = httpx.Client(
    base_url=os.environ['INSIGHT_URL'],
    headers={'Authorization': f'Bearer {os.environ["INSIGHT_API_KEY"]}'},
    timeout=30,
)
stats = client.get('/api/stats').raise_for_status().json()
export = client.get('/api/iocs/export', params=[('kind', 'ip'), ('kind', 'domain'), ('max_tlp', 'GREEN')])
export.raise_for_status()
print(stats['documents'], 'reports;', export.json()['counts']['iocs'], 'IP/domain IOCs up to GREEN')
print('read budget left:', client.get('/api/stats').headers['ratelimit'])
```

`params` as a list of pairs repeats a parameter and encodes `+` for you.

### Software catalog and explicit links

Use existing report, analyst actor and campaign IDs for `DOC_ID`, `ACTOR_ID` and `CAMPAIGN_ID`. Searching or
reading candidates never creates a link. Software use by an actor/campaign is a separate analyst decision.

```bash
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/software?q=Cobalt&limit=20&offset=0"
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" "$INSIGHT_URL/api/software/S0154"
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/software/S0154/documents?limit=20&offset=0"
curl -sS -X POST -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d "{\"document_id\":\"$DOC_ID\",\"note\":\"Checked the source\",\"tlp\":\"GREEN\"}" \
  "$INSIGHT_URL/api/software/S0154/documents"
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" "$INSIGHT_URL/api/documents/$DOC_ID/software"
curl -sS -X DELETE -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/software/S0154/documents/$DOC_ID"
curl -sS -X POST -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"target_kind":"software","target_id":"S0154","tlp":"GREEN"}' \
  "$INSIGHT_URL/api/actors/$ACTOR_ID/links"
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" "$INSIGHT_URL/api/actors/$ACTOR_ID/links"
curl -sS -X DELETE -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/actors/$ACTOR_ID/links/software/S0154"
curl -sS -X POST -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"target_kind":"software","target_id":"S0154","tlp":"GREEN"}' \
  "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links"
curl -sS -H "Authorization: Bearer $INSIGHT_API_KEY" "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links"
curl -sS -X DELETE -H "Authorization: Bearer $INSIGHT_API_KEY" \
  "$INSIGHT_URL/api/campaigns/$CAMPAIGN_ID/links/software/S0154"
```

## 6. Troubleshooting

| Response | Cause | Fix |
| --- | --- | --- |
| `401 Invalid or expired API key` | Typo, expired, revoked or rotated key | `make api-key-status`; rotate if needed. Check for a missing `Bearer ` |
| `401 Sign in required` | No `Authorization: Bearer` header, or the session ended (8 h, sign-out, new password) | Send the key, or sign in again |
| `403 This API key is read-only` or missing scope | The key does not grant this action | Check `insight api-key show --key-id KEY_ID`; create a separate key with only the required scope |
| `403 Not available to TLP-limited API keys` | Audit log or enrichment with a `MAX_TLP` key | Use an unlimited key (`make api-key-rotate MAX_TLP=RED TOKEN_FILE=/data/next.key` lifts the limit) |
| `403 Invalid CSRF token` | Session write without `X-CSRF-Token` | Fetch it from `/api/session` (section 2.2) |
| `403 Your role does not allow this` | The person's role, or the key's (`read`: viewer, `read-write`: analyst), is below the route's | Ask an admin for the role (`insight users role` on the host); [roles](API.md#roles) |
| `403 Forbidden` (plain text) | `Origin` header does not match the site | Call the API from scripts, not another website; behind a proxy set `INSIGHT_TRUSTED_PROXIES` |
| `404 Report not found` for a report you know exists | It is above the key's `MAX_TLP` | Expected: the key may not see it |
| `400 Invalid host header` | URL host not in `INSIGHT_ALLOWED_HOSTS` | Add the host name you use |
| `413 Request too large` | Body over 2 MB | Split the report |
| `422 ... cannot be stored here` / `Refused: the text carries a TLP:RED marking` | Report above `INSIGHT_MAX_TLP` (or the key's limit) | Do not store it here, or reword a marking that only mentions the label |
| `429` | Budget used up | Wait `Retry-After` seconds (recipe 5.5). Sign-in: a wrong password after 30 failures per minute (the right one still signs in) |
| `502` | The external source or provider failed | Retry later; `GET /api/sources` shows the recorded error |
| `503` on sign-in | MFA on, no authenticator app paired | `make mfa-enable` (pairs it) or `make mfa-disable` |

## Actor activity and software Navigator

Use a real campaign ID from your workspace. Linking is a deliberate, audited decision and may raise the
campaign's sharing label permanently. These examples need your own values; the timeline never infers links.

```bash
GROUP_REF=G0016
CAMPAIGN_ID=replace-with-your-campaign-id
curl -sS "$INSIGHT_URL/api/actors/$GROUP_REF/timeline?days=365&limit=100" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS "$INSIGHT_URL/api/actors/$GROUP_REF/campaigns" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS -X POST "$INSIGHT_URL/api/actors/$GROUP_REF/campaigns" -H "Authorization: Bearer $INSIGHT_API_KEY" \
  -H 'Content-Type: application/json' -d "{\"campaign_id\":\"$CAMPAIGN_ID\",\"note\":\"Analyst reviewed association\",\"tlp\":\"GREEN\"}"
curl -sS -X DELETE "$INSIGHT_URL/api/actors/$GROUP_REF/campaigns/$CAMPAIGN_ID" -H "Authorization: Bearer $INSIGHT_API_KEY"
curl -sS -OJ "$INSIGHT_URL/api/software/S0154/navigator" -H "Authorization: Bearer $INSIGHT_API_KEY"
```

The guide JSON and Markdown downloads include the same timeline. Software layers are catalog context;
actor software-only techniques have zero score, leaving existing group/report scores unchanged.

## Review actor name candidates

Inspect a catalog group's candidates before approving one. This example selects the exact current RedMike
candidate for Salt Typhoon; it retains the catalog's partial-overlap relation. Use the current `revision`
from the response, including `0` for an unreviewed candidate.

```sh
curl -fsS "$INSIGHT_URL/api/actors/G1045/alias-candidates" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" | jq .

# Replace CANDIDATE_ID with the candidate.id you just reviewed.
# This example assumes its current revision is 0.
curl -fsS -X POST "$INSIGHT_URL/api/actors/G1045/alias-candidates/CANDIDATE_ID" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"decision":"approved","expected_revision":0,"tlp":"GREEN","reason":"Reviewed the catalog sources"}'

# Read the current revision first; reject to stop using an approved name.
curl -fsS -X POST "$INSIGHT_URL/api/actors/G1045/alias-candidates/CANDIDATE_ID" \
  -H "Authorization: Bearer $INSIGHT_API_KEY" -H 'Content-Type: application/json' \
  -d '{"decision":"rejected","expected_revision":1,"tlp":"GREEN","reason":"Do not use this overlap in our matching"}'
```

A stale revision returns `409`; reload the review and read it before submitting a new decision. A hidden
review or removed source candidate returns `404`. The decision does not merge identities, create report
links or add query evidence. [Details and sharing rules](ACTOR_ALIAS_REVIEW.md).
