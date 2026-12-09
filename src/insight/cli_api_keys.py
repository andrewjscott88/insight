"""Host-only API-key management. Tokens are printed once; inventory and activity never include them."""

from __future__ import annotations

from collections.abc import Sequence

from . import key_scopes, services
from .models import SessionFactory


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


def manage_api_key(
    sessions: SessionFactory,
    action: str,
    *,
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
) -> str:
    """Create, rotate, revoke, list, inspect or audit one independent key; no HTTP management surface."""
    with sessions.begin() as db:
        services.set_actor(db, 'cli')
        if action in ('status', 'list', 'show'):
            if action == 'show' and key_id is None:
                raise ValueError('Choose the key with --key-id')
            if key_id is not None:
                keys: tuple[services.ApiKeyView, ...] = (services.api_key_info(db, key_id),)
                total = 1
            else:
                page = services.api_key_page(db, offset=offset, limit=limit)
                keys, total = page.keys, page.total
            if not keys:
                return 'No active API key. Create one with `insight api-key create --name NAME`.'
            lines = []
            for key in keys:
                used = f'{key.last_used_at[:19]} (recorded every 5 minutes)' if key.last_used_at else 'never'
                prefix = 'Active API key' if key.status == 'active' else 'API key'
                lines.append(f'{prefix} {_describe(key)}; created {key.created_at[:19]}, last used {used}.')
                if key.retire_at:
                    lines.append(f'  Rotation overlap ends {key.retire_at}.')
            if key_id is None:
                lines.append(f'Showing {len(keys)} of {total} keys; offset {offset}. Use --offset to page.')
            return '\n'.join(lines)
        if action == 'audit':
            if key_id is None:
                raise ValueError('Choose the key with --key-id')
            events = services.api_key_activity(db, key_id, limit=limit)
            return '\n'.join(f'{e.created_at} {e.action} {e.actor}' for e in events) or 'No key activity.'
        if action == 'revoke':
            key_row = services.revoke_api_key(db, key_id)
            if key_row is None:
                return 'No active API key; nothing to revoke.'
            return f'Revoked API key {key_row.key_id} and its overlap keys. Other keys keep working.'
        if action == 'create':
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
            verb = 'Created'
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
            verb = 'Rotated to'
        else:
            raise ValueError('Unknown API key action')
        description = _describe(services.api_key_info(db, key_row.key_id))
    return (
        f'{verb} API key {description}.\n'
        'Copy it now: it is shown only once and cannot be recovered (only a hash is stored).\n\n'
        f'{token}\n\nSend it as the header  Authorization: Bearer <key>'
    )
