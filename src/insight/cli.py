"""Command line: ``init``, ``serve``, ``migrate``, ``backup``, ``export-iocs``, ``api-key``, ``mfa`` and more.

The threat guide commands (TIP 2.10) live in :mod:`insight.cli_threats`.
"""

from __future__ import annotations

import argparse
import logging
import os
import secrets
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__
from ._listener import bind_context

if TYPE_CHECKING:
    from .models import SessionFactory

API_KEY_ACTIONS = ('create', 'rotate', 'revoke', 'status', 'list', 'show', 'audit')
MFA_ACTIONS = ('setup', 'reset', 'status')
#: ``insight schedule SOURCE --every ...``: how often a source syncs by itself, in minutes.
SCHEDULE_EVERY = {'off': 0, '1h': 60, '2h': 120, '6h': 360, '24h': 1440}
#: Attempts to type the first code when enrolling an authenticator app.
MFA_ENROL_ATTEMPTS = 3

#: How IOC export fields are named on the command line, for error messages that match what the user typed.
EXPORT_OPTIONS = {
    'q': '--query',
    'status': '--status',
    'tlp': '--tlp',
    'include_superseded': '--include-superseded',
    'kinds': '--kind',
    'review_statuses': '--review-status',
    'max_tlp': '--max-tlp',
    'document_ids': '--document',
    'include_evidence': '--no-evidence',
    'defang': '--defang',
}
EXPORT_EXAMPLES = """\
export-iocs examples:
  insight export-iocs iocs.json                      all indicators except rejected mentions
  insight export-iocs share.json --max-tlp GREEN --review-status accepted --defang --no-evidence
  insight export-iocs hashes.json --kind md5 --kind sha1 --kind sha256 --kind sha512
  insight export-iocs report.json --document DOCUMENT_ID
  insight export-stix bundle.json --max-tlp GREEN --review-status accepted
  In Docker, write under /data, e.g. /data/iocs.json. Guide: docs/IOC_EXPORT.md

api-key examples (tokens go to new private files; command output has no credential):
  insight api-key create --name siem --scope taxii --max-tlp GREEN --token-file siem.key
  insight api-key create --name outside-agent --scope mcp --expires-days 30 --token-file agent.key
  insight api-key list                               key metadata and last use, never tokens
  insight api-key show --key-id KEY_ID
  insight api-key audit --key-id KEY_ID
  insight api-key rotate --key-id KEY_ID --overlap-seconds 3600 --token-file next.key
  insight api-key revoke --key-id KEY_ID              also ends that key's rotation overlap
  With no scope given, a new key gets read-intel only. An MCP key cannot have a write scope.
  In Docker: use a new --token-file /data/NAME.key in the data volume. Guide: docs/API.md

mfa (sign-in second factor: a code from an authenticator app; on by default):
  insight mfa setup       pair an app: shows a secret for it, then asks for one code to confirm
  insight mfa status      whether MFA is on (INSIGHT_MFA) and whether an app is paired
  insight mfa reset       forget the paired app (e.g. a lost phone; needs shell access to the host)
  MFA is switched on and off with INSIGHT_MFA=on|off in .env. With Docker: make mfa-enable / make mfa-disable
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='insight',
        description='Insight local intelligence workspace',
        epilog=EXPORT_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument(
        'command',
        choices=[
            'init',
            'serve',
            'migrate',
            'backup',
            'export-iocs',
            'export-stix',
            'api-key',
            'mfa',
            'schedule',
            'notify',
            'import-stix',
            'import-pdf',
            'delete-report',
            'attack-backfill',
            'exploit-backfill',
            'threat-library-sync',
            'industries',
            'threat-profile',
            'threat-guide',
            'rule-add',
            'misp-export',
            'misp-import',
            'users',
        ],
        nargs='?',
        default='serve',
        help=(
            'init: create .env | serve: run (default) | migrate: upgrade the database | backup DEST | '
            'export-iocs DEST: write a JSON IOC export | export-stix DEST: write a STIX 2.1 bundle | '
            'api-key ACTION: manage named scoped API keys | '
            'mfa ACTION: pair the sign-in authenticator app | '
            'schedule [SOURCE|all --every off|1h|2h|6h|24h]: show or set scheduled syncs | '
            'notify [list|add|enable|disable|remove]: manage alert destinations | '
            'import-stix FILE: import a STIX 2.1 JSON bundle | '
            'import-pdf FILE: add a local PDF advisory (see import-pdf --help) | '
            'delete-report ID --reason TEXT: delete one report for legal or retention reasons | '
            'attack-backfill: tag the ATT&CK techniques written in reports stored before 0.7.0 | '
            'exploit-backfill: note public-exploit mentions in reports stored before 0.9.0 | '
            'threat-library-sync: fetch the full pinned threat library | industries | '
            'threat-profile INDUSTRY: the top ten groups | threat-guide REF DEST: write a threat guide | '
            'rule-add FILE: store a YARA, Sigma, Suricata or Snort rule | '
            'misp-export / misp-import: exchange a MISP event (see command --help) | '
            'users ACTION: people who sign in and their roles (see users --help)'
        ),
    )
    parser.add_argument(
        'destination',
        nargs='?',
        help='backup and export commands: new file to write | api-key: create, rotate, revoke, status, '
        'list, show or audit | mfa: setup, reset or status | schedule: a source key, or all '
        '| delete-report: a report ID '
        '| threat-profile: an industry key | threat-guide: a group (G0016) or actor ID '
        '| rule-add: a rule file',
    )
    # Not ``target``: ``notify --target`` uses that name (dest), and a positional would overwrite it.
    parser.add_argument(
        'output', nargs='?', metavar='FILE', help='threat-guide: the file to write (must not exist)'
    )
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', default=8080, type=int)
    export = parser.add_argument_group(
        'export-iocs and export-stix options',
        'Values are case-insensitive. The file is created owner-only (0600) and never overwritten.',
    )
    export.add_argument(
        '--kind',
        action='append',
        metavar='KIND',
        help='indicator type: cve url domain ip cidr email md5 sha1 sha256 sha512 (repeatable; default: all)',
    )
    export.add_argument(
        '--review-status',
        action='append',
        metavar='REVIEW',
        help='review state of each mention: unreviewed accepted rejected '
        '(repeatable; default: unreviewed and accepted)',
    )
    export.add_argument(
        '--max-tlp',
        metavar='LABEL',
        help='include only reports at or below this label: CLEAR GREEN AMBER AMBER+STRICT RED '
        '(default: no limit). With api-key create/rotate: the most restrictive label the key may read '
        'or write (default: no limit beyond INSIGHT_MAX_TLP; rotate keeps the current one)',
    )
    export.add_argument(
        '--defang', action='store_true', help='write hxxps://example[.]com style values, titles and evidence'
    )
    export.add_argument(
        '--no-evidence',
        action='store_true',
        help='leave out the report text around each indicator (recommended when sharing)',
    )
    export.add_argument(
        '--document',
        action='append',
        metavar='ID',
        help='only this report (repeatable; a report ID from the workspace or GET /api/documents)',
    )
    export.add_argument(
        '--query', default='', metavar='TEXT', help='only reports matching this inbox search text'
    )
    export.add_argument(
        '--status', metavar='TRIAGE', help='only reports with this triage status: new reviewing reviewed'
    )
    export.add_argument(
        '--tlp', metavar='LABEL', help='only reports with exactly this label (for a ceiling use --max-tlp)'
    )
    export.add_argument(
        '--include-superseded', action='store_true', help='also include superseded revisions of synced items'
    )
    parser.add_argument(
        '--every',
        choices=list(SCHEDULE_EVERY),
        help='schedule: how often the source syncs by itself while `insight serve` runs (off: when asked)',
    )
    parser.add_argument(
        '--at',
        metavar='HH:MM',
        help='schedule: the time of day (UTC) the syncs start from, e.g. 00:00 (default: within a minute)',
    )
    removal = parser.add_argument_group(
        'delete-report options',
        'Deletes the report, its observations and notes, and indicators no other report mentions (with their '
        'verdicts). Take a backup first: there is no undo.',
    )
    removal.add_argument(
        '--reason',
        metavar='TEXT',
        help='delete-report: why, e.g. a ticket number (required; kept in the audit log)',
    )
    removal.add_argument('--yes', action='store_true', help='delete-report: do not ask for confirmation')
    threats = parser.add_argument_group(
        'threat guide options',
        'threat-profile and threat-guide also take --max-tlp; rule-add takes --kind, --name and --tlp '
        "(the rule's own label, default AMBER).",
    )
    threats.add_argument(
        '--format',
        default='md',
        metavar='FORMAT',
        help='threat-guide: md json navigator sweep-csv sweep-json',
    )
    threats.add_argument(
        '--include-named',
        action='store_true',
        help='threat-guide: the sweep list also takes indicators from reports that only name the group '
        '(default: only reports linked to it)',
    )
    threats.add_argument(
        '--days', type=int, default=90, help='threat-profile: count reports from the last N days'
    )
    threats.add_argument(
        '--link',
        action='append',
        default=[],
        metavar='REF',
        help='rule-add: G0016, T1059.001, document:ID, cve:CVE-YYYY-NNNN or malware:NAME; repeatable',
    )
    threats.add_argument('--licence', default='', help="rule-add: the rule's licence, e.g. DRL-1.1")
    threats.add_argument(
        '--source-url', default='', metavar='URL', help='rule-add: where the rule came from (https)'
    )
    notify = parser.add_argument_group('notify options')
    notify.add_argument('--style', choices=['chat', 'json', 'email'], help='notify add: destination type')
    notify.add_argument(
        '--secret-out', type=Path, metavar='FILE', help='notify add: new private JSON signing key file'
    )
    notify.add_argument('--target', metavar='ID', help='notify enable/disable/remove: ID from notify list')
    keys = parser.add_argument_group('api-key and destination options')
    keys.add_argument(
        '--name',
        metavar='NAME',
        help='api-key create/rotate or notify add: a label for this key or destination',
    )
    keys.add_argument(
        '--access',
        choices=['read', 'read-feedback', 'read-write'],
        help='compatibility scope profiles: read = all read scopes; read-feedback = reads and sightings, '
        'without MCP; read-write = reads and analyst writes, without MCP. Prefer explicit --scope.',
    )
    keys.add_argument(
        '--expires-days', type=int, default=90, metavar='DAYS', help='create/rotate: 1-365 (default: 90)'
    )

    keys.add_argument('--key-id', help='show/audit/rotate/revoke: public key ID from api-key list')
    keys.add_argument(
        '--token-file', type=Path, metavar='FILE', help='create/rotate: required new private credential file'
    )
    keys.add_argument(
        '--scope', action='append', metavar='SCOPE', help='key scope; repeat for several scopes'
    )
    keys.add_argument('--owner', help='accountable person or service label (default: operator)')
    keys.add_argument(
        '--owner-kind', choices=['person', 'service'], help='owner label type (default: person)'
    )
    keys.add_argument(
        '--allow-ip', action='append', metavar='IP_OR_CIDR', help='allowed source IP; repeatable'
    )
    keys.add_argument(
        '--clear-source-ips', action='store_true', help='rotate: explicitly remove IP restrictions'
    )
    keys.add_argument(
        '--overlap-seconds', type=int, default=0, help='rotate: 0-86400; default 0 stops old keys now'
    )
    keys.add_argument('--offset', type=int, default=0, help='list/status: skip this many keys')
    keys.add_argument('--limit', type=int, default=25, help='list/status/audit: rows to show, 1-100')

    return parser


def init_env(path: Path) -> bool:
    """Create ``path`` with fresh credentials (mode 0600). Returns ``False`` if it already exists."""
    try:
        # Exclusive creation: never overwrite credentials.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, 'w', encoding='utf-8') as file:
        file.write(
            f'INSIGHT_PASSWORD={secrets.token_urlsafe(18)}\n'
            f'INSIGHT_SESSION_SECRET={secrets.token_urlsafe(48)}\n'
        )
    return True


def configure_logging(level: int = logging.INFO) -> None:
    """Send Insight's own log records (sign-ins, migrations, TLP raises) to stderr.

    Uvicorn only configures its own loggers; without this, INFO records from ``insight.*`` were dropped and
    only warnings reached the console through Python's last-resort handler.
    """
    logger = logging.getLogger('insight')
    if not any(getattr(h, 'insight_handler', False) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)-8s %(name)s: %(message)s'))
        handler.insight_handler = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False


def load_env_file() -> None:
    from dotenv import load_dotenv  # Only needed for server-side commands.

    # Explicit path: a bare load_dotenv() searches upward from *this module's* directory, which for a
    # regular (non-editable) install is site-packages, so ./.env would silently be ignored.
    # Existing environment variables take precedence over the file (override=False).
    load_dotenv(Path.cwd() / '.env', override=False)


def migrate() -> str:
    """Apply pending migrations to the configured database; returns a status line."""
    from .config import database_url_from_env  # Deferred: keep `insight --version`/`init` lightweight.
    from .migrations import current_revision, head_revision, upgrade
    from .models import database

    load_env_file()
    configure_logging()
    engine, _ = database(database_url_from_env(), migrate=False)
    try:
        before = current_revision(engine)
        database_url = engine.url.render_as_string(hide_password=True)
        upgrade(engine, session_secret=os.environ.get('INSIGHT_SESSION_SECRET'))
        after = current_revision(engine)
    finally:
        engine.dispose()
    if before == after:
        return f'{database_url}: already at revision {after} (head {head_revision()}).'
    return f'{database_url}: upgraded {before or "unversioned"} -> {after}.'


def backup(destination: Path) -> str:
    """Consistent online copy of the SQLite database (safe while the server is running)."""
    import sqlite3  # Deferred imports keep `insight --version`/`init` lightweight.

    from sqlalchemy import make_url

    from .config import database_url_from_env

    load_env_file()
    url = make_url(database_url_from_env())
    if url.get_backend_name() != 'sqlite' or not url.database or url.database == ':memory:':
        raise ValueError('insight backup supports SQLite files only; use pg_dump for PostgreSQL.')
    source_path = Path(url.database)
    if not source_path.is_file():
        raise ValueError(f'No database at {source_path}')
    # Exclusive create: never overwrite an existing backup.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.close(fd)
        # VACUUM INTO creates a consistent snapshot of live records. Unlike a page-for-page copy, the
        # destination never contains free pages that might still hold data deleted before an upgrade.
        source_uri = source_path.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(source_uri, uri=True)) as source:
            source.execute('VACUUM INTO ?', (str(destination.resolve()),))
        with closing(sqlite3.connect(destination.resolve().as_uri() + '?mode=ro', uri=True)) as target:
            status = target.execute('PRAGMA integrity_check').fetchone()[0]
            if status != 'ok':
                raise ValueError(f'Backup integrity check failed: {status}')
    except BaseException as exc:
        destination.unlink(missing_ok=True)
        if isinstance(exc, sqlite3.Error):
            raise ValueError(f'SQLite could not complete the backup: {exc}') from None
        raise
    return f'Backed up {source_path} to {destination} (integrity ok).'


def export_iocs(destination: Path, filters: Mapping[str, Any], *, stix: bool = False) -> str:
    """Write an audited, owner-only IOC export or STIX bundle, refusing to overwrite existing files."""
    import json  # Deferred imports keep `insight --version`/`init` lightweight.

    from pydantic import ValidationError

    from . import services
    from .config import parse_max_tlp
    from .schemas import IocExportQuery, validation_message

    try:
        query = IocExportQuery.model_validate(dict(filters))
    except ValidationError as exc:
        raise ValueError(validation_message(exc, EXPORT_OPTIONS)) from exc
    with _current_database() as sessions:
        if stix:
            instance_limit = parse_max_tlp(os.environ.get('INSIGHT_MAX_TLP', ''))
            query = query.model_copy(
                update={'max_tlp': services.stricter_limit(query.max_tlp, instance_limit)}
            )
        try:  # Exclusive create: never overwrite an existing file.
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise ValueError(
                f'{destination} already exists; exports never overwrite, choose a new name'
            ) from exc
        except OSError as exc:
            raise ValueError(
                f'cannot create {destination}: {exc.strerror or exc}. Choose a writable directory '
                '(in Docker: /data).'
            ) from exc
        written = False
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as file, sessions.begin() as db:
                services.set_actor(db, 'cli')
                result = services.export_stix(db, query) if stix else services.export_iocs(db, query)
                json.dump(result, file, ensure_ascii=False, indent=2)
                file.write('\n')
                file.flush()  # Surface write errors before the audit event is committed.
            written = True
        except OSError as exc:
            raise ValueError(f'could not write {destination}: {exc.strerror or exc}') from exc
        finally:
            if not written:
                destination.unlink(missing_ok=True)
    if stix:
        return f'Exported {_plural(len(result.get("objects", [])), "STIX object")} to {destination}.'
    return export_summary(result, destination)


@contextmanager
def _current_database() -> Iterator[SessionFactory]:
    """The configured database, which must exist and be at the current schema (never migrated from here)."""
    from sqlalchemy import make_url

    from .config import database_url_from_env
    from .migrations import current_revision, head_revision
    from .models import database

    load_env_file()
    database_url = database_url_from_env()
    url = make_url(database_url)
    if url.get_backend_name() == 'sqlite' and (
        not url.database or url.database == ':memory:' or not Path(url.database).is_file()
    ):
        raise ValueError(
            f'No database at {url.database or "(in-memory)"}; run `insight migrate` or start Insight first'
        )
    engine, sessions = database(database_url, migrate=False)
    try:
        if current_revision(engine) != head_revision():
            raise ValueError('The database schema is not current; run `insight migrate` first.')
        yield sessions
    finally:
        engine.dispose()


def api_key(
    action: str,
    *,
    name: str | None,
    access: str | None,
    expires_days: int,
    max_tlp: str | None = None,
    key_id: str | None = None,
    scopes: Sequence[str] | None = None,
    owner_kind: str | None = None,
    owner: str | None = None,
    source_networks: Sequence[str] | None = None,
    overlap_seconds: int = 0,
    offset: int = 0,
    limit: int = 25,
    token_file: Path | None = None,
) -> None:
    """Manage named keys on the host; the command presents metadata and returns no credential payload."""
    from .cli_api_keys import format_summary, manage_api_key

    with _current_database() as sessions:
        manage_api_key(
            sessions,
            action,
            present=lambda summary: print(format_summary(summary)),
            name=name,
            access=access,
            expires_days=expires_days,
            max_tlp=max_tlp,
            key_id=key_id,
            scopes=scopes,
            owner_kind=owner_kind,
            owner=owner,
            source_networks=source_networks,
            overlap_seconds=overlap_seconds,
            offset=offset,
            limit=limit,
            token_file=token_file,
        )


def _mfa_switch() -> bool:
    """``INSIGHT_MFA`` as the server reads it (``.env`` and the environment); ``ValueError`` if invalid."""
    from .config import parse_mfa

    try:
        return parse_mfa(os.environ.get('INSIGHT_MFA', ''))
    except RuntimeError as exc:
        raise ValueError(str(exc)) from exc


def schedule(source: str | None, every: str | None, at: str | None = None) -> str:
    """Show every source's schedule, after setting ``source`` (a key, or ``all``) to ``every`` if given.

    Raises ``ValueError`` for an unknown source or a missing ``--every``. Audited as ``schedule.update`` by
    ``cli``.
    """
    from datetime import UTC, datetime

    from . import services
    from .config import parse_max_tlp
    from .source_registry import SOURCES, in_use

    ceiling = parse_max_tlp(os.environ.get('INSIGHT_MAX_TLP', ''))
    labels = {minutes: name for name, minutes in SCHEDULE_EVERY.items()}
    with _current_database() as sessions, sessions.begin() as db:
        switches = services.source_switches(db)
        enabled = {s.key: in_use(s, switches) for s in SOURCES.values()}
        operator = services.list_operator_sources(db, max_tlp=ceiling)
        enabled.update({s.key: s.enabled for s in operator})
        unconfigured = {s.key for s in operator if not s.configured}
        if source is not None:
            if every is None:
                raise ValueError(f'say how often: --every {"|".join(SCHEDULE_EVERY)}')
            if source != 'all' and source not in enabled:
                raise ValueError(f'unknown source {source!r}; use all or one of: {", ".join(enabled)}')
            keys = (
                [
                    k
                    for k, on in enabled.items()
                    if on and (not SCHEDULE_EVERY[every] or k not in unconfigured)
                ]
                if source == 'all'
                else [source]
            )
            now = datetime.now(UTC)
            starts_at = services.time_of_day(at, now) if at else None
            services.set_actor(db, 'cli')
            for key in keys:
                is_on = enabled[key]
                if key.startswith('op-'):
                    is_on = services.get_operator_source(db, key, lock=True, max_tlp=ceiling).enabled
                if SCHEDULE_EVERY[every] and not is_on:
                    if source == 'all':
                        continue
                    raise ValueError(f'{key} is switched off; switch it on in Settings › Sources first')
                services.set_schedule(
                    db, key, SCHEDULE_EVERY[every], at=now, starts_at=starts_at, max_tlp=ceiling
                )
        stored = services.list_schedules(db)
        lines = []
        for key, on in enabled.items():
            s = stored.get(key)
            if key in unconfigured:
                state = f'every {labels[s.interval_minutes]}' if s is not None and s.enabled else 'off'
                lines.append(f'{key}: {state}; source credentials are not configured')
            elif s is not None and s.enabled and s.next_run_at:
                when = s.next_run_at[:16].replace('T', ' ')
                lines.append(f'{key}: every {labels[s.interval_minutes]}; next sync {when} UTC')
            elif not on:
                lines.append(f'{key}: switched off (Insight does not contact it)')
            else:
                lines.append(f'{key}: off (syncs only when asked)')
    lines.append('Scheduled syncs run inside `insight serve` while INSIGHT_RUN_JOBS is on (the default).')
    return '\n'.join(lines)


def mfa(action: str, read_code: Callable[[str], str] | None = None) -> str:
    """Pair (interactively), reset or describe the sign-in authenticator app; raises ``ValueError``.

    Pairing is separate from the switch that requires a code at sign-in (``INSIGHT_MFA``, on by default; the
    Makefile's ``mfa-enable``/``mfa-disable`` set it). ``read_code`` asks for the code the app shows (default:
    ``input``, looked up per call).
    """
    from . import services, totp
    from .config import MIN_SECRET_LENGTH

    read = read_code or input
    with _current_database() as sessions:
        switch_on = _mfa_switch()
        with sessions() as db:
            paired = services.mfa_paired(db)
        if action == 'status':
            state = 'on' if switch_on else 'off'
            app = 'An authenticator app is paired' if paired else 'No authenticator app is paired'
            if switch_on and not paired:
                effect = 'sign-in is LOCKED until an app is paired (make mfa-enable, or insight mfa setup)'
            elif switch_on:
                effect = 'sign-in needs the password and a code from the app'
            else:
                effect = 'sign-in needs the password only (make mfa-enable turns MFA on)'
            return f'MFA is {state} (INSIGHT_MFA={state}). {app}: {effect}.'
        if action == 'reset':
            with sessions.begin() as db:
                services.set_actor(db, 'cli')
                removed = services.reset_mfa(db)
            if not removed:
                return 'No authenticator app was paired; nothing to reset.'
            if switch_on:
                return (
                    'Authenticator app forgotten. MFA is still on, so sign-in is locked until you pair a new '
                    'app (make mfa-enable, or insight mfa setup) or turn MFA off (make mfa-disable).'
                )
            return 'Authenticator app forgotten. MFA is off: sign-in needs the password only.'
        if paired:
            return (
                'An authenticator app is already paired; keeping it. To pair a different one: '
                'insight mfa reset, then insight mfa setup.'
            )
        session_secret = os.environ.get('INSIGHT_SESSION_SECRET', '')
        if len(session_secret) < MIN_SECRET_LENGTH:
            raise ValueError(f'Set INSIGHT_SESSION_SECRET ({MIN_SECRET_LENGTH}+ characters) before pairing')
        secret = totp.generate_secret()
        grouped = ' '.join(secret[i : i + 4] for i in range(0, len(secret), 4))
        print(
            'Add Insight to your authenticator app (Google Authenticator, Microsoft Authenticator, '
            '1Password, Aegis, Bitwarden, ...):\n'
            f'  Secret key (enter manually, type "time-based"): {grouped}\n'
            f'  Or this URI (paste it, or turn it into a QR code locally): {totp.provisioning_uri(secret)}\n'
            'Keep the secret private: anyone who has it can generate codes.'
        )
        for _ in range(MFA_ENROL_ATTEMPTS):
            step = totp.matching_step(secret, read('Code shown by the app: '))
            if step is not None:
                with sessions.begin() as db:
                    services.set_actor(db, 'cli')
                    services.pair_mfa(db, secret, step, session_secret=session_secret)
                if switch_on:
                    return 'Authenticator app paired. MFA is on: sign-in asks for the password and a code.'
                return (
                    'Authenticator app paired. MFA is still off until INSIGHT_MFA=on '
                    '(make mfa-enable sets it and restarts Insight).'
                )
            print("That code does not match; check the phone's clock and try the next code.", file=sys.stderr)
    raise ValueError('no matching code; no authenticator app was paired (nothing was saved)')


def attack_backfill() -> str:
    """Tag the ATT&CK technique IDs written in reports stored before technique tagging existed (0.7.0).

    Safe to run again: reports that already have technique rows are left alone. Audited as
    ``technique.backfill`` by ``cli``.
    """
    from . import services

    with _current_database() as sessions, sessions.begin() as db:
        services.set_actor(db, 'cli')
        reports, added = services.backfill_techniques(db)
    return f'Read {_plural(reports, "report")} without technique tags; added {_plural(added, "tag")}.'


def exploit_backfill() -> str:
    """Note public-exploit mentions (proof of concept, Metasploit, Exploit-DB) near CVEs in reports stored
    before TIP 3.3. Safe to run again: only new signals are added. Audited as ``exploit.backfill`` by ``cli``.
    """
    from . import services

    with _current_database() as sessions, sessions.begin() as db:
        services.set_actor(db, 'cli')
        reports, added = services.backfill_exploit_signals(db)
    return f'Read {_plural(reports, "report")} with a CVE; added {_plural(added, "exploit signal")}.'


def delete_report(document_id: str, reason: str, confirm: Callable[[str], bool] | None = None) -> str:
    """Delete one report (``services.delete_document``), after ``confirm`` agrees to the summary it is shown.

    Raises ``ValueError`` for an unknown ID or a missing reason. Audited as ``document.delete`` by ``cli``.
    """
    from . import services

    if not reason.strip():
        raise ValueError('say why: --reason "ticket 1234: retention period ended"')
    with _current_database() as sessions:
        with sessions() as db:
            preview = services.deletion_preview(db, document_id)
        if preview is None:
            raise ValueError(f'no report with ID {document_id}')
        summary = (
            f'{preview.title}\n'
            f'  TLP:{preview.tlp} · {preview.source_name} · added {preview.created_at[:10]}\n'
            f'  {_plural(preview.observations, "observation")} and {_plural(preview.notes, "note")} '
            'are deleted with it'
        )
        if preview.revisions:
            summary += f'; {_plural(preview.revisions, "other revision")} of this item stay'
        if confirm is not None and not confirm(summary):
            return 'Cancelled; nothing was deleted.'
        try:
            with sessions.begin() as db:
                services.set_actor(db, 'cli')
                result = services.delete_document(db, document_id, reason)
        except LookupError as exc:
            raise ValueError(str(exc)) from exc
    lines = [
        f'Deleted report {document_id}: {_plural(result.observations, "observation")}, '
        f'{_plural(result.notes, "note")}, {_plural(result.entities, "indicator")} no other report mentions '
        f'and {_plural(result.verdicts, "verdict")} on them. Audited as document.delete.',
    ]
    if result.now_current:
        lines.append(f'Revision {result.now_current} of the same item is current again.')
    if preview.source_key:
        lines.append(
            f'It came from the {preview.source_key} source: if the publisher still lists the item and the '
            'feed changes, the next sync adds it again.'
        )
    lines.append('Backups taken before now still contain the report; apply your retention policy to them.')
    return '\n'.join(lines)


def _plural(count: int, noun: str) -> str:
    return f'{count} {noun}' if count == 1 else f'{count} {noun}s'


def export_summary(result: Mapping[str, Any], destination: Path) -> str:
    """The line ``insight export-iocs`` prints: what was written and at which label to handle it."""
    counts = result['counts']
    defanged = ', defanged' if result['defanged'] else ''
    line = (
        f'Exported {_plural(counts["iocs"], "IOC")} ({_plural(counts["mentions"], "mention")}) from '
        f'{_plural(counts["documents"], "report")} to {destination} (TLP:{result["tlp"]}{defanged}). '
        'Handle the file according to that label.'
    )
    if not counts['iocs']:
        line += (
            ' Nothing matched the filters (rejected mentions and superseded revisions are left out by'
            ' default; --review-status accepted needs accepted mentions).'
        )
    return line


def serve(host: str, port: int) -> None:
    load_env_file()
    configure_logging()
    import uvicorn

    # Never classify a name as loopback and then let a hosts-file or DNS answer choose another address.
    host = '127.0.0.1' if host.lower() == 'localhost' else host
    # This context reaches the in-process factory, but cannot be forged by a launcher environment value.
    with bind_context(host):
        uvicorn.run(
            'insight.main:create_app',
            factory=True,
            host=host,
            port=port,
            workers=1,
            proxy_headers=False,
            log_level='info',
        )


def export_filters(args: argparse.Namespace) -> dict[str, Any]:
    """``IocExportQuery`` fields from the command line; TLP labels and kinds are case-insensitive here."""
    filters: dict[str, Any] = {
        'q': args.query,
        'status': args.status.lower() if args.status else None,
        'tlp': args.tlp.upper() if args.tlp else None,
        'max_tlp': args.max_tlp.upper() if args.max_tlp else None,
        'include_superseded': args.include_superseded,
        'defang': args.defang,
        'include_evidence': not args.no_evidence,
    }
    if args.kind:
        filters['kinds'] = [kind.lower() for kind in args.kind]
    if args.review_status:
        filters['review_statuses'] = [status.lower() for status in args.review_status]
    if args.document:
        filters['document_ids'] = args.document
    return filters


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ['import-pdf']:
        from .cli_pdf import run_pdf

        try:
            print(run_pdf(argv[1:]))
        except (ValueError, OSError, RuntimeError) as exc:
            print(f'PDF import failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if argv[:1] in (['misp-export'], ['misp-import']):
        from .cli_misp import run_misp

        try:
            print(run_misp(argv[0], argv[1:]))
        except (ValueError, OSError) as exc:
            print(f'MISP exchange failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if argv[:1] == ['users']:
        from .cli_users import run_users

        try:
            print(run_users(argv[1:]))
        except ValueError as exc:
            print(f'Users: {exc}', file=sys.stderr)
            return 1
        except (EOFError, KeyboardInterrupt):
            print('\nCancelled; nothing was changed.', file=sys.stderr)
            return 1
        return 0
    args = build_parser().parse_args(argv)
    if args.command in ('misp-export', 'misp-import', 'import-pdf', 'users'):
        print(f'usage: insight {args.command} [OPTIONS]; place options after the command', file=sys.stderr)
        return 2
    if args.command == 'init':
        if not init_env(Path('.env')):
            print('.env already exists; refusing to overwrite existing credentials.', file=sys.stderr)
            return 1
        print('Created .env. Read INSIGHT_PASSWORD there to sign in. Keep this file private.')
        return 0
    if args.command == 'migrate':
        try:
            print(migrate())
        except ValueError as exc:
            print(f'Migration: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'import-stix':
        from sqlalchemy.exc import IntegrityError

        from . import services
        from .config import parse_max_tlp
        from .stix_import import MAX_BUNDLE_BYTES

        if not args.destination:
            print('usage: insight import-stix FILE', file=sys.stderr)
            return 2
        try:
            with Path(args.destination).open('rb') as source:
                data = source.read(MAX_BUNDLE_BYTES + 1)
            with _current_database() as sessions, sessions.begin() as db:
                services.set_actor(db, 'cli')
                result = services.import_stix(
                    db, data, max_tlp=parse_max_tlp(os.getenv('INSIGHT_MAX_TLP', ''))
                )
            print(
                f'Imported {result["reports"]} report(s), {result["created"]} new revision(s). '
                f'SHA-256 {result["bundle_sha256"]}'
            )
        except IntegrityError:
            print('Concurrent import; retry once', file=sys.stderr)
            return 1
        except (OSError, ValueError, RuntimeError) as exc:
            print(f'Import failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'backup':
        if not args.destination:
            print('usage: insight backup DEST', file=sys.stderr)
            return 2
        try:
            print(backup(Path(args.destination)))
        except (ValueError, FileExistsError) as exc:
            print(f'Backup failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command in ('export-iocs', 'export-stix'):
        if not args.destination:
            print(f'usage: insight {args.command} DEST [options]; see `insight --help`', file=sys.stderr)
            return 2
        try:
            print(
                export_iocs(Path(args.destination), export_filters(args), stix=args.command == 'export-stix')
            )
        except (ValueError, FileExistsError, RuntimeError) as exc:
            print(f'Export failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'api-key':
        from sqlalchemy.exc import SQLAlchemyError

        if args.destination not in API_KEY_ACTIONS:
            print(f'usage: insight api-key {{{",".join(API_KEY_ACTIONS)}}} [options]', file=sys.stderr)
            return 2
        if args.destination == 'create' and not args.name:
            print(
                'usage: insight api-key create --name NAME --token-file FILE [--scope SCOPE]', file=sys.stderr
            )
            return 2
        try:
            if args.clear_source_ips and args.allow_ip:
                raise ValueError('Do not combine --clear-source-ips and --allow-ip')
            if args.clear_source_ips and args.destination != 'rotate':
                raise ValueError('Use --clear-source-ips only when rotating')
            api_key(
                args.destination,
                name=args.name,
                access=args.access,
                key_id=args.key_id,
                scopes=args.scope,
                owner_kind=args.owner_kind,
                owner=args.owner,
                source_networks=[] if args.clear_source_ips else args.allow_ip,
                overlap_seconds=args.overlap_seconds,
                offset=args.offset,
                limit=args.limit,
                token_file=args.token_file,
                expires_days=args.expires_days,
                max_tlp=args.max_tlp.upper() if args.max_tlp else None,
            )
        except ValueError as exc:
            print(f'API key: {exc}', file=sys.stderr)
            return 1
        except (OSError, SQLAlchemyError):
            print(
                'API key: could not complete the private file and database operation. '
                'Check the key inventory before retrying with a new token-file path. '
                'Keep any private token file until the key state is known; '
                'the new key may already be active.',
                file=sys.stderr,
            )
            return 1
        return 0
    if args.command == 'mfa':
        if args.destination not in MFA_ACTIONS:
            print(f'usage: insight mfa {{{",".join(MFA_ACTIONS)}}}', file=sys.stderr)
            return 2
        try:
            print(mfa(args.destination))
        except ValueError as exc:
            print(f'MFA: {exc}', file=sys.stderr)
            return 1
        except (EOFError, KeyboardInterrupt):
            print('\nCancelled; no authenticator app was paired (nothing was saved).', file=sys.stderr)
            return 1
        return 0
    if args.command == 'notify':
        from .cli_notify import manage_destination

        try:
            with _current_database() as sessions:
                print(
                    manage_destination(
                        sessions,
                        args.destination or 'list',
                        name=args.name,
                        style=args.style,
                        target_id=args.target,
                        max_tlp=args.max_tlp,
                        secret_out=args.secret_out,
                    )
                )
        except (EOFError, KeyboardInterrupt):
            print('Cancelled.', file=sys.stderr)
            return 1
        except FileExistsError:
            print('Alert destination: the key file already exists. Choose a new file.', file=sys.stderr)
            return 1
        except (OSError, ValueError) as exc:
            print(f'Alert destination: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'schedule':
        try:
            print(schedule(args.destination, args.every, args.at))
        except ValueError as exc:
            print(f'Schedule: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'attack-backfill':
        print(attack_backfill())
        return 0
    if args.command == 'exploit-backfill':
        print(exploit_backfill())
        return 0
    if args.command == 'delete-report':
        if not args.destination or not args.reason:
            print('usage: insight delete-report ID --reason TEXT [--yes]', file=sys.stderr)
            return 2
        try:
            print(delete_report(args.destination, args.reason, None if args.yes else _ask_to_delete))
        except ValueError as exc:
            print(f'Delete report: {exc}', file=sys.stderr)
            return 1
        except (EOFError, KeyboardInterrupt):
            print('\nCancelled; nothing was deleted.', file=sys.stderr)
            return 1
        return 0
    if args.command in THREAT_COMMANDS:
        return _threat_command(args)
    serve(args.host, args.port)
    return 0


THREAT_COMMANDS = ('threat-library-sync', 'industries', 'threat-profile', 'threat-guide', 'rule-add')


def _threat_command(args: argparse.Namespace) -> int:
    from . import cli_threats

    max_tlp = args.max_tlp.upper() if args.max_tlp else None
    usage = {
        'threat-profile': 'insight threat-profile INDUSTRY [--max-tlp LABEL] [--days N]',
        'threat-guide': (
            'insight threat-guide REF DEST [--format md|json|navigator|sweep-csv|sweep-json] '
            '[--include-named]'
        ),
        'rule-add': 'insight rule-add FILE --kind yara|sigma [--name N] [--link REF] [--tlp LABEL]',
    }
    if args.command in usage and (
        not args.destination or (args.command == 'threat-guide' and not args.output)
    ):
        print(f'usage: {usage[args.command]}', file=sys.stderr)
        return 2
    try:
        if args.command == 'threat-library-sync':
            print(cli_threats.threat_library_sync())
        elif args.command == 'industries':
            print(cli_threats.industries(max_tlp))
        elif args.command == 'threat-profile':
            print(cli_threats.threat_profile(args.destination, max_tlp, args.days))
        elif args.command == 'threat-guide':
            print(
                cli_threats.threat_guide(
                    args.destination, Path(args.output), args.format, max_tlp, args.include_named
                )
            )
        else:
            kind = (args.kind or [''])[0].lower()
            tlp = args.tlp.upper() if args.tlp else 'AMBER'
            print(
                cli_threats.rule_add(
                    Path(args.destination),
                    kind,
                    args.name or '',
                    args.link,
                    tlp,
                    args.licence,
                    args.source_url,
                )
            )
    except ValueError as exc:
        print(f'{args.command}: {exc}', file=sys.stderr)
        return 1
    return 0


def _ask_to_delete(summary: str) -> bool:
    print(f'This deletes, with no undo:\n  {summary}')
    return input('Type delete to go ahead: ').strip().lower() == 'delete'


if __name__ == '__main__':
    sys.exit(main())
