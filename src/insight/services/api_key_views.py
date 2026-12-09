"""Bounded operational key metadata for the host CLI and the admin-only Settings panel.

No key hash, token, report text or intelligence audit detail leaves these views. These are security
administration reads, not intelligence reads; their caller must require the API_KEYS permission.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import apikeys, key_scopes
from ..models import ApiKey, AuditEvent, now


@dataclass(frozen=True, slots=True)
class ApiKeyView:
    key_id: str
    name: str
    owner_kind: str
    owner: str
    scopes: tuple[str, ...]
    legacy_access: str | None
    max_tlp: str | None
    source_networks: tuple[str, ...]
    created_at: str
    expires_at: str
    last_used_at: str | None
    retire_at: str | None
    status: str


@dataclass(frozen=True, slots=True)
class ApiKeyPage:
    keys: tuple[ApiKeyView, ...]
    total: int
    offset: int


@dataclass(frozen=True, slots=True)
class ApiKeyActivity:
    action: str
    actor: str
    created_at: str


def _view(key: ApiKey) -> ApiKeyView:
    stamp = now()
    status = 'active'
    if key.revoked_at is not None:
        status = 'revoked'
    elif key.expires_at <= stamp:
        status = 'expired'
    elif key.retire_at is not None:
        status = 'retired' if key.retire_at <= stamp else 'rotation overlap'
    try:
        if key.legacy_access is not None and (
            key.legacy_access not in apikeys.ACCESS_LEVELS or key.scopes != '[]'
        ):
            raise ValueError('Invalid legacy grant')
        scopes = tuple(sorted(key_scopes.scopes_from_json(key.scopes))) if key.legacy_access is None else ()
        networks = key_scopes.source_networks_from_json(key.source_networks)
    except (ValueError, TypeError):
        scopes, networks, status = (), (), 'invalid grant'
    return ApiKeyView(
        key.key_id,
        key.name,
        key.owner_kind,
        key.owner,
        scopes,
        key.legacy_access,
        key.max_tlp,
        networks,
        key.created_at,
        key.expires_at,
        key.last_used_at,
        key.retire_at,
        status,
    )


def api_key_page(db: Session, *, offset: int = 0, limit: int = 25) -> ApiKeyPage:
    """Every lifecycle state, newest first; explicitly bounded and paged, with no credential material."""
    if offset < 0 or not 1 <= limit <= 100:
        raise ValueError('Use a nonnegative offset and a limit from 1 to 100')
    rows = db.scalars(
        select(ApiKey).order_by(ApiKey.created_at.desc(), ApiKey.id.desc()).offset(offset).limit(limit)
    )
    total = db.scalar(select(func.count()).select_from(ApiKey)) or 0
    return ApiKeyPage(tuple(_view(key) for key in rows), total, offset)


def api_key_info(db: Session, key_id: str) -> ApiKeyView:
    """One key's safe operational metadata, including revoked and expired keys."""
    key = db.scalar(select(ApiKey).where(ApiKey.key_id == key_id))
    if key is None:
        raise ValueError('No API key has that ID')
    return _view(key)


def api_key_activity(db: Session, key_id: str, *, limit: int = 50) -> tuple[ApiKeyActivity, ...]:
    """Family lifecycle and this key's actions, without intelligence audit details or object IDs."""
    if not 1 <= limit <= 100:
        raise ValueError('Use an activity limit from 1 to 100')
    key = db.scalar(select(ApiKey).where(ApiKey.key_id == key_id))
    if key is None:
        raise ValueError('No API key has that ID')
    family_ids = select(ApiKey.id).where(ApiKey.family_id == key.family_id)
    rows = db.execute(
        select(AuditEvent.action, AuditEvent.actor, AuditEvent.created_at)
        .where(
            or_(
                AuditEvent.object_id.in_(family_ids)
                & AuditEvent.action.in_(('api_key.create', 'api_key.rotate', 'api_key.revoke')),
                AuditEvent.actor == f'api-key:{key.key_id}',
            )
        )
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(limit)
    )
    return tuple(ApiKeyActivity(action, actor, stamp) for action, actor, stamp in rows)
