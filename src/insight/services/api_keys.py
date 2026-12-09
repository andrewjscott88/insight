"""Host-managed credentials: scoped grants, source restrictions, rotation and revocation (ADR 0053)."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import apikeys, key_scopes
from ..models import ApiKey, now, uid
from ..schemas import TLP_LEVELS
from .audit import audit

API_KEY_TOUCH_INTERVAL: Final = timedelta(minutes=5)
MAX_API_KEY_NAME_LENGTH: Final = 100


def active_api_key(db: Session) -> ApiKey | None:
    """Most recently issued active key, for existing callers; management selects a specific key ID."""
    stamp = now()
    return db.scalar(
        select(ApiKey)
        .where(
            ApiKey.revoked_at.is_(None),
            ApiKey.expires_at > stamp,
            (ApiKey.retire_at.is_(None)) | (ApiKey.retire_at > stamp),
        )
        .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
        .limit(1)
    )


def _selected(db: Session, key_id: str | None) -> ApiKey | None:
    if key_id is not None:
        key = db.scalar(select(ApiKey).where(ApiKey.key_id == key_id))
        if key is None:
            raise ValueError('No API key has that ID')
        return key
    # Never silently choose one integration when several families are active.
    keys = list(
        db.scalars(
            select(ApiKey)
            .where(ApiKey.revoked_at.is_(None), ApiKey.expires_at > now(), ApiKey.retire_at.is_(None))
            .order_by(ApiKey.created_at.desc())
            .limit(2)
        )
    )
    if len(keys) > 1:
        raise ValueError('Several API keys are active; choose one with --key-id')
    return keys[0] if keys else None


def _lock_family(db: Session, key: ApiKey) -> None:
    """Serialize lifecycle changes on the permanent original row, including calls using older key IDs.

    A no-op UPDATE holds a write lock on SQLite and the family row lock on PostgreSQL until commit. Unlike
    SELECT FOR UPDATE, it also protects SQLite. Refresh only after acquiring it: an ORM row selected before
    a competing revoke/rotation may now be stale. This lock changes no persisted value or grant.
    """
    locked = db.scalar(
        update(ApiKey)
        .where(ApiKey.id == key.family_id)
        .values(family_id=ApiKey.family_id)
        .returning(ApiKey.id)
        .execution_options(synchronize_session=False)
    )
    if locked is None:
        raise ValueError('The API key has no rotation family; no change was made')
    db.refresh(key)


def _label(value: str, field: str) -> str:
    value = value.strip()
    if not 1 <= len(value) <= MAX_API_KEY_NAME_LENGTH or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f'Key {field} must be 1-{MAX_API_KEY_NAME_LENGTH} characters without control codes')
    return value


def _grant(scopes: Iterable[str] | None, access: str | None) -> frozenset[str]:
    if scopes is not None and access is not None:
        raise ValueError('Choose scopes or the old access profile, not both')
    if scopes is not None:
        return key_scopes.validate_scopes(scopes)
    return key_scopes.scopes_for_access(access) if access is not None else frozenset({'read-intel'})


def create_api_key(
    db: Session,
    *,
    name: str,
    access: str | None = None,
    scopes: Iterable[str] | None = None,
    owner_kind: str = 'person',
    owner: str = 'operator',
    source_networks: Iterable[str] = (),
    expires_days: int = apikeys.DEFAULT_EXPIRY_DAYS,
    max_tlp: str | None = None,
) -> tuple[ApiKey, str]:
    """Issue an independent scoped credential. Only its hash is stored; the token is returned once.

    ``owner`` is an accountable person/service label, never a user account or permission grant. No path
    here can issue the migration-only legacy grant. Existing active credentials remain valid.
    """
    name, owner = _label(name, 'name'), _label(owner, 'owner')
    if owner_kind not in ('person', 'service'):
        raise ValueError('Owner kind must be person or service')
    grant = _grant(scopes, access)
    networks = key_scopes.validate_source_networks(source_networks)
    apikeys.check_expiry_days(expires_days)
    if max_tlp is not None and max_tlp not in TLP_LEVELS:
        raise ValueError(f'TLP limit must be one of: {", ".join(TLP_LEVELS)}')
    if max_tlp == TLP_LEVELS[-1]:
        max_tlp = None
    new = apikeys.generate()
    identifier = uid()
    key = ApiKey(
        id=identifier,
        family_id=identifier,
        key_id=new.key_id,
        token_hash=new.token_hash,
        name=name,
        owner_kind=owner_kind,
        owner=owner,
        access=key_scopes.access_for_scopes(grant),
        scopes=json.dumps(sorted(grant)),
        source_networks=json.dumps(networks),
        legacy_access=None,
        expires_at=(datetime.now(UTC) + timedelta(days=expires_days)).isoformat(),
        max_tlp=max_tlp,
    )
    db.add(key)
    db.flush()
    detail = {
        'key_id': key.key_id,
        'name': name,
        'owner_kind': owner_kind,
        'owner': owner,
        'scopes': sorted(grant),
        'source_networks': list(networks),
        'expires_at': key.expires_at,
        'max_tlp': max_tlp,
    }
    audit(db, 'api_key.create', key.id, json.dumps(detail, sort_keys=True))
    return key, new.token


def _revoke(db: Session, key: ApiKey, reason: str) -> None:
    if key.revoked_at is None:
        key.revoked_at = now()
        audit(
            db, 'api_key.revoke', key.id, json.dumps({'key_id': key.key_id, 'reason': reason}, sort_keys=True)
        )


def rotate_api_key(
    db: Session,
    *,
    key_id: str | None = None,
    name: str | None = None,
    access: str | None = None,
    scopes: Iterable[str] | None = None,
    owner_kind: str | None = None,
    owner: str | None = None,
    source_networks: Iterable[str] | None = None,
    overlap_seconds: int = 0,
    expires_days: int = apikeys.DEFAULT_EXPIRY_DAYS,
    max_tlp: str | None = None,
) -> tuple[ApiKey, str]:
    """Replace the selected credential, allowing at most 24 hours of explicitly requested overlap.

    All restrictions carry forward unless the host operator explicitly changes them. Migrated legacy
    credentials lose the compatibility grant on rotation. They need an explicit scope choice so no
    legacy integration silently loses (or gains) access. Revoking any member revokes its whole family.
    """
    if not 0 <= overlap_seconds <= key_scopes.MAX_OVERLAP_SECONDS:
        raise ValueError(f'Overlap must be between 0 and {key_scopes.MAX_OVERLAP_SECONDS} seconds')
    current = _selected(db, key_id)
    if current is None:
        raise ValueError('No active API key to rotate; create one')
    _lock_family(db, current)
    if current.revoked_at is not None or current.expires_at <= now() or current.retire_at is not None:
        raise ValueError('Only a current, unrotated API key can be rotated')
    if scopes is None and access is None:
        if current.legacy_access is not None:
            raise ValueError('Choose --scope explicitly when rotating a migrated legacy API key')
        scopes = key_scopes.scopes_from_json(current.scopes)
    replacement, token = create_api_key(
        db,
        name=current.name if name is None else name,
        access=access,
        scopes=scopes,
        owner_kind=owner_kind or current.owner_kind,
        owner=current.owner if owner is None else owner,
        source_networks=(
            key_scopes.source_networks_from_json(current.source_networks)
            if source_networks is None
            else source_networks
        ),
        expires_days=expires_days,
        max_tlp=current.max_tlp if max_tlp is None else max_tlp,
    )
    replacement.family_id = current.family_id
    cutoff = min(current.expires_at, (datetime.now(UTC) + timedelta(seconds=overlap_seconds)).isoformat())
    # Repeated rotations never extend an older credential's retirement window.
    for old in db.scalars(
        select(ApiKey).where(
            ApiKey.family_id == current.family_id, ApiKey.id != replacement.id, ApiKey.revoked_at.is_(None)
        )
    ):
        old.retire_at = min(old.retire_at, cutoff) if old.retire_at is not None else cutoff
        if overlap_seconds == 0:
            _revoke(db, old, 'rotated')
    audit(
        db,
        'api_key.rotate',
        current.id,
        json.dumps(
            {
                'key_id': current.key_id,
                'replacement_key_id': replacement.key_id,
                'overlap_until': cutoff,
                'overlap_seconds': overlap_seconds,
            },
            sort_keys=True,
        ),
    )
    return replacement, token


def revoke_api_key(db: Session, key_id: str | None = None) -> ApiKey | None:
    """Revoke one named integration and all its overlap credentials; no effect on other integrations."""
    current = _selected(db, key_id)
    if current is None:
        return None
    _lock_family(db, current)
    rows = list(
        db.scalars(select(ApiKey).where(ApiKey.family_id == current.family_id, ApiKey.revoked_at.is_(None)))
    )
    for key in rows:
        _revoke(db, key, 'revoked')
    return current if rows else None


def verify_api_key(db: Session, token: str, source_ip: str | None = None) -> tuple[ApiKey | None, str]:
    """Verify hash, expiry, rotation cutoff, stored grant and trusted source address; uniform HTTP failure.

    The reason is for server logs only. Successful credential use is recorded and audited at most every
    five minutes. Authorization still separately checks the matched route, its scope, role and TLP limit.
    """
    key_id = apikeys.parse_key_id(token)
    if key_id is None:
        return None, 'malformed'
    key = db.scalar(select(ApiKey).where(ApiKey.key_id == key_id))
    if key is None or not apikeys.token_matches(token, key.token_hash):
        return None, 'unknown'
    if key.revoked_at is not None:
        return None, 'revoked'
    current = datetime.now(UTC)
    if key.expires_at <= current.isoformat():
        return None, 'expired'
    if key.retire_at is not None and key.retire_at <= current.isoformat():
        return None, 'rotated'
    try:
        if key.legacy_access is None:
            key_scopes.scopes_from_json(key.scopes)
        elif key.legacy_access not in apikeys.ACCESS_LEVELS or key.scopes != '[]':
            return None, 'invalid grant'
        networks = key_scopes.source_networks_from_json(key.source_networks)
    except (ValueError, TypeError):
        return None, 'invalid grant'
    if not key_scopes.source_allowed(networks, source_ip):
        return None, 'source address'
    if key.last_used_at is None or key.last_used_at < (current - API_KEY_TOUCH_INTERVAL).isoformat():
        key.last_used_at = current.isoformat()
        original_actor = db.info.get('actor')
        db.info['actor'] = f'api-key:{key.key_id}'
        audit(db, 'api_key.use', key.id, 'Credential checked; recorded at most every five minutes')
        if original_actor is None:
            db.info.pop('actor', None)
        else:
            db.info['actor'] = original_actor
    return key, 'ok'
