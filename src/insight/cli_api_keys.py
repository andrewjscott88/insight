"""Host-only API-key management. Credentials go only to a protected file, never command output."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from . import key_scopes, services
from .credential_output import private_token_file
from .models import SessionFactory


@dataclass(frozen=True, slots=True)
class CommandSummary:
    """Presentation data only: no credential, digest or database model can enter the output boundary."""

    action: str
    keys: tuple[services.ApiKeyView, ...] = ()
    total: int | None = None
    offset: int = 0
    events: tuple[services.ApiKeyActivity, ...] = ()
    revoked_id: str | None = None


def _describe(key: services.ApiKeyView) -> str:
    access = key.legacy_access or key_scopes.access_for_scopes(frozenset(key.scopes))
    label = {'read': 'read-only', 'read-feedback': 'read and sightings', 'read-write': 'read-write'}.get(
        access, 'invalid grant'
    )
    visibility = f'TLP:{key.max_tlp} and below' if key.max_tlp else 'every label stored'
    scopes = f'legacy {key.legacy_access}' if key.legacy_access is not None else ','.join(key.scopes)
    return (
        f'{key.key_id} "{key.name}" ({label}; sees {visibility}; expires {key.expires_at[:10]}); '
        f'{key.status}; owner {key.owner_kind}:{key.owner}; scopes {scopes}; '
        f'source IPs {",".join(key.source_networks) or "any"}'
    )


def format_summary(summary: CommandSummary) -> str:
    """Render only explicitly selected operational fields, never a generic object representation."""
    if summary.action in ('status', 'list', 'show'):
        if not summary.keys:
            return 'No active API key. Use `insight api-key create --name NAME --token-file FILE`.'
        lines = []
        for key in summary.keys:
            used = f'{key.last_used_at[:19]} (recorded every 5 minutes)' if key.last_used_at else 'never'
            prefix = 'Active API key' if key.status == 'active' else 'API key'
            lines.append(f'{prefix} {_describe(key)}; created {key.created_at[:19]}, last used {used}.')
            if key.retire_at:
                lines.append(f'  Rotation overlap ends {key.retire_at}.')
        if summary.total is not None:
            lines.append(
                f'Showing {len(summary.keys)} of {summary.total} keys; '
                f'offset {summary.offset}. Use --offset to page.'
            )
        return '\n'.join(lines)
    if summary.action == 'audit':
        return '\n'.join(f'{e.created_at} {e.action} {e.actor}' for e in summary.events) or 'No key activity.'
    if summary.action == 'revoke':
        if summary.revoked_id is None:
            return 'No active API key; nothing to revoke.'
        return f'Revoked API key {summary.revoked_id} and its overlap keys. Other keys keep working.'
    verb = 'Created' if summary.action == 'create' else 'Rotated to'
    return (
        f'{verb} API key {_describe(summary.keys[0])}.\n'
        'Saved the credential to the new private file named by --token-file. '
        'The database stores only a hash.\n'
        'Transfer that file securely to the client, then remove the copy you no longer need.\n'
        'Send it as the header  Authorization: Bearer <key>'
    )


def manage_api_key(
    sessions: SessionFactory,
    action: str,
    *,
    present: Callable[[CommandSummary], None],
    name: str | None = None,
    access: str | None = None,
    expires_days: int = 90,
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
    """Perform a host-only operation, then present safe metadata; never return a printable payload."""
    issuing = action in ('create', 'rotate')
    if issuing and token_file is None:
        raise ValueError('Use --token-file FILE to save the new credential in a private file')
    if not issuing and token_file is not None:
        raise ValueError('Use --token-file only when creating or rotating a key')
    output = private_token_file(token_file) if token_file is not None else nullcontext()
    with output as destination, sessions.begin() as db:
        services.set_actor(db, 'cli')
        if action in ('status', 'list', 'show'):
            if action == 'show' and key_id is None:
                raise ValueError('Choose the key with --key-id')
            if key_id is not None:
                keys: tuple[services.ApiKeyView, ...] = (services.api_key_info(db, key_id),)
                total = None
            else:
                page = services.api_key_page(db, offset=offset, limit=limit)
                keys, total = page.keys, page.total
            summary = CommandSummary(action, keys=keys, total=total, offset=offset)
        elif action == 'audit':
            if key_id is None:
                raise ValueError('Choose the key with --key-id')
            events = services.api_key_activity(db, key_id, limit=limit)
            summary = CommandSummary(action, events=events)
        elif action == 'revoke':
            key_row = services.revoke_api_key(db, key_id)
            summary = CommandSummary(action, revoked_id=key_row.key_id if key_row is not None else None)
        elif action == 'create':
            if overlap_seconds:
                raise ValueError('Use --overlap-seconds only when rotating')
            key_row, token = services.create_api_key(
                db,
                name=name or '',
                access=access,
                scopes=scopes,
                owner_kind=owner_kind or 'person',
                owner='operator' if owner is None else owner,
                source_networks=source_networks or (),
                expires_days=expires_days,
                max_tlp=max_tlp,
            )
            summary = CommandSummary(action, keys=(services.api_key_info(db, key_row.key_id),))
        elif action == 'rotate':
            key_row, token = services.rotate_api_key(
                db,
                key_id=key_id,
                name=name,
                access=access,
                scopes=scopes,
                owner_kind=owner_kind,
                owner=owner,
                source_networks=source_networks,
                overlap_seconds=overlap_seconds,
                expires_days=expires_days,
                max_tlp=max_tlp,
            )
            summary = CommandSummary(action, keys=(services.api_key_info(db, key_row.key_id),))
        else:
            raise ValueError('Unknown API key action')
        if issuing:
            if destination is None:
                raise ValueError('Creating or rotating a key requires --token-file')
            destination.store(token)
    present(summary)
