# ADR 0053: Named, scoped API keys and bounded rotation overlap

- Status: Accepted
- Date: 2026-12-08
- Migration: `0036`, after `0035`
- Extends: [ADR 0012](0012-single-api-key-and-rate-limits.md), ADR 0014 and
  [ADR 0046](0046-sso-sign-in-and-roles.md)

## Context

One shared credential makes independent integrations hard to revoke. The maintainer requested named keys,
owners, scopes, expiry, source IP restrictions, rotation overlap and an activity view. Insight still has one
analyst and a read-only public view. This change adds no accounts, recipient groups, tenancy or AI feature.

An existing `read-write` key can call both REST writes and the read-only MCP transport. Giving that old key
explicit `mcp` and write scopes would contradict the new invariant; immediately removing either access would
break the required migration compatibility. Migration therefore needs a narrow, visible exception for the
original credential, with no way to mint or prolong that exception.

## Decision

### Credentials and ownership

Keep the existing random `insk_<id>_<secret>` format and constant-time SHA-256 comparison. The database stores
only a token hash. Names and owner labels are bounded to 100 characters and reject control characters. Owners are
labelled `person` or `service`; ownership never grants a role and has no relationship to the people table.
Creation, rotation and revocation remain host CLI operations. The browser and API cannot mint a key.

Extend `api_keys` with `owner_kind`, `owner`, JSON text `scopes`, JSON text `source_networks`, `family_id`,
`retire_at` and nullable `legacy_access`. No new table or dependency is needed. JSON data is validated at
creation and again on every authentication. Unknown, empty or malformed scopes fail closed. The safe
default for new keys is `read-intel` alone; expiry remains required, 1–365 days, default 90 days.

### Private credential delivery

Creation and rotation require `--token-file FILE`. Host operations return no printable payload. A separate
presentation step prints only selected fields from safe inventory and activity records after the transaction
commits. A plaintext token or its hash is never part of stdout, stderr or exception diagnostics. The selected
file contains just the token and a newline. It is a deliberate transfer artifact for the client's secret
store, not part of Insight's database or recoverable inventory.

Reserve a new file before opening the write transaction, with exclusive creation, mode 0600 and no symlink
following. Walk parent components through directory descriptors without following symlinks; reject parent
traversal, stdout aliases, existing names and platforms without POSIX permission semantics. Never silently
fall back to printing. A Docker operator chooses a new path in the data volume, such as `/data/siem.key`.

Persist the whole token and the directory entry before committing the key transaction. Check that the
chosen name still identifies the opened, single-link, owner-only regular file. Keep its descriptor open
through the database commit. A failed write or durability check rolls back creation and rotation, including
retirement of the previous credential. Incomplete-delivery cleanup truncates only that descriptor and never
unlinks a pathname another process might have replaced. An empty reserved file can remain; if cleanup also
fails, it can contain an unusable token. No token or raw database/file exception is logged.

There is no atomic commit across a filesystem and a database. Once delivery is durable, preserve the file
even when commit raises: a lost acknowledgement can mean the key is already active and its predecessor was
retired. Removing that file would destroy recovery. A rejected commit keeps the old key valid and leaves
an unused private token file; a successful commit followed by an error leaves a usable replacement file.
A killed process has the same uncertainty. Check inventory before retrying and retain the file until the
key state is established. The command's failure guidance says so.
Operators move the file into the client's secret store and remove transfer copies. This conservative
delivery change replaces the old stdout contract, including when command output is redirected or logged.

### Scope matrix

Scopes are additive; there is no implicit wildcard. They narrow the existing route permission and role
checks, TLP limit, body bounds, Origin check and rate limits. Routes missing from the permission table remain
refused. `web/key_permissions.py` records the resulting matrix for every registered protected route.

| Scope | Routes it permits, subject to all existing checks |
| --- | --- |
| `read-intel` | Existing intelligence `GET`/`HEAD` routes, including exports and configuration reads; excludes blocklist, sightings, audit and TAXII |
| `read-blocklist` | `GET /api/iocs/blocklist` only |
| `taxii` | Existing read-only `/taxii2/` routes only |
| `mcp` | The exact `POST /mcp` read-only transport only |
| `write-sightings` | `POST /api/sightings` only; no deletion, RFI submission or implied read access |
| `read-feedback` | `GET /api/sightings` only; no implied write access |
| `admin` | Existing key-eligible analyst writes and `GET /api/audit`; no implied access to other read scopes |

Despite its name, `admin` is an API scope, never a person's admin role. The key role is capped at analyst.
It grants no people actions, key management, demo insertion or changes to operator sources or schedules.
Existing browser-only actions and the ban on audit/enrichment/watch terms for TLP-limited keys stay intact.
This is the conservative choice: the scope does not weaken a pre-existing session-only control.

The presence of `mcp` with either `write-sightings` or `admin` is invalid at creation, rotation and
authentication. MCP still has only its fixed read tools. A REST writer and an outside MCP reader need
separate credentials. Current `--access` aliases map to explicit scoped grants: `read` to all five read
scopes; `read-feedback` to those read scopes except `mcp`, plus `write-sightings`; `read-write` to those read
scopes except `mcp`, plus `admin` and `write-sightings`. The aliases never create legacy grants.

### Source IP restrictions

An optional allowlist accepts at most 32 literal IPv4/IPv6 addresses or networks. Host names, wildcard
strings and CIDRs with host bits set are refused. Unknown or absent peer addresses fail a restricted key.
The check uses `request.client`, after Insight's existing trusted-proxy middleware. It never reads
`Forwarded` or `X-Forwarded-For` itself; an untrusted peer cannot spoof an allowed address. An address-family
mismatch, including an IPv4-mapped IPv6 address against an IPv4 entry, is refused conservatively.

### Rotation, revocation and auditing

Each newly created key starts an independent rotation family. Rotation carries its name, owner, scopes,
TLP ceiling and source networks unless the host operator explicitly changes them. The default overlap is
zero. An explicit overlap is bounded to 24 hours and to the original credential's expiry. Repeated rotation
cannot extend a predecessor's deadline. Only the current, unrotated, unexpired credential can be rotated.

Revoking any member ends every non-revoked credential in its family, including overlapping predecessors,
without affecting other integrations. With several active families, an omitted key ID is refused instead
of guessing which integration to change. Revocation and retirement are checked on the next request.

Rotation and revocation serialize on the permanent family-root row, including calls made with different
generations' public IDs. A no-op update acquires that transaction lock on both SQLite and PostgreSQL, then
the selected key is refreshed before its state is checked. A completed revoke cannot be undone by a
rotation that read stale state, and concurrent rotations of the same generation cannot both succeed.

Creation, rotation and revocation record `api_key.create`, `api_key.rotate` and `api_key.revoke` in the same
transaction. `api_key.use` records valid credential use at most once every five minutes, together with
`last_used_at`. It means credential authentication succeeded, even if later route authorization refuses the
action. Tokens and hashes never enter these events or the operational views. Existing writes still record
the key's public ID as their audit actor and retain their existing action-specific events.

Settings adds an admin-only paged inventory and up to 50 recent actions for a selected key, including
lifecycle events from its rotation family. Every callback rechecks `Permission.API_KEYS`. The service DTOs
omit token hashes, tokens, report text, intelligence audit
details and object IDs. These are operational metadata reads, so no intelligence TLP service is added. The
UI adds no HTTP route and no public API exception. Existing `PROTECTED` and GREEN-key sweeps still apply;
the GREEN MCP sweep uses a separate explicit `mcp` credential.

### Upgrade and downgrade

Migration `0036` preserves the original token hash, access, expiry, revocation and last-use values. It gives
existing rows `legacy_access=access`, `scopes=[]`, owner `person:operator` and `family_id=id`. This migration-
only compatibility grant keeps exactly the old boundary, including read-only MCP on an old write key.
Settings and CLI inventory label it **Legacy**. Every new key has explicit scopes and no `legacy_access`.

Rotation of a legacy key requires an explicit scope choice and produces only a scoped replacement. It does
not copy the compatibility grant. If the old integration mixed MCP and REST writes, create two independent
keys and use an explicit overlap to change clients before the original retires. A new RFI writer needs an
explicit `admin` scope; migrated `read-feedback` keys keep their old RFI intake until they expire or rotate.

Downgrading to `0035` revokes and audits every scoped credential and every legacy credential in rotation
overlap before dropping the new columns. Old code cannot represent those restrictions; silently forgetting
them would expand access. An untouched legacy original stays as it was. A later re-upgrade cannot revive
revoked credentials. Operators should back up before migration and issue replacement keys if they roll back.

## Validation

Tests cover all seven scopes against every protected route through real middleware, and explicit REST,
TAXII and MCP requests; TLP hiding and labelled write refusal; untrusted proxy-header spoofing; isolated
key budgets; independent revocation; expiry and overlap bounds; repeated rotations; migration of all three
old access levels; concurrent rotation/revocation on both databases; fail-closed downgrade; safe metadata
and audit events; CLI operations; and admin, viewer,
analyst and stale-session UI behavior. The release fixture includes a scoped service key with an IP range.
No security gate or dependency lock is weakened.
