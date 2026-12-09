"""Independent credentials and rotation families, without storing recoverable tokens."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import key_scopes, services
from insight.models import ApiKey, AuditEvent


def test_independent_keys_keep_distinct_owners_grants_and_lifetimes(db: Session) -> None:
    """Regression: creating a second integration key used to fail or require retiring the first one."""
    first, token_a = services.create_api_key(
        db, name='Sensor', owner_kind='service', owner='sensor-a', scopes=['write-sightings'], max_tlp='GREEN'
    )
    second, token_b = services.create_api_key(db, name='Agent', owner='analyst', scopes=['mcp'])
    assert first.family_id != second.family_id
    assert first.legacy_access is second.legacy_access is None
    assert services.verify_api_key(db, token_a)[0] is first
    assert services.verify_api_key(db, token_b)[0] is second
    with pytest.raises(ValueError, match='Several API keys'):
        services.rotate_api_key(db)
    with pytest.raises(ValueError, match='Several API keys'):
        services.revoke_api_key(db)
    services.revoke_api_key(db, first.key_id)
    assert services.verify_api_key(db, token_a)[0] is None
    assert services.verify_api_key(db, token_b)[0] is second


def test_new_key_default_is_read_intel_only(db: Session) -> None:
    key, _ = services.create_api_key(db, name='Reader')
    assert key_scopes.scopes_from_json(key.scopes) == {'read-intel'}


@pytest.mark.parametrize('scopes', [['mcp', 'write-sightings'], ['admin', 'mcp']])
def test_invalid_mcp_scope_combination_never_writes_a_key(db: Session, scopes: list[str]) -> None:
    with pytest.raises(ValueError, match='cannot be combined'):
        services.create_api_key(db, name='bad', scopes=scopes)
    assert list(db.scalars(select(ApiKey))) == []
    assert list(db.scalars(select(AuditEvent))) == []


def test_rotation_carries_restrictions_and_overlap_stops_at_its_boundary(db: Session) -> None:
    old, old_token = services.create_api_key(
        db,
        name='Reader',
        scopes=['taxii'],
        owner_kind='service',
        owner='siem',
        source_networks=['192.0.2.0/24'],
        max_tlp='GREEN',
    )
    replacement, token = services.rotate_api_key(db, key_id=old.key_id, overlap_seconds=60)
    assert replacement.family_id == old.family_id
    assert replacement.scopes == old.scopes
    assert replacement.source_networks == old.source_networks
    assert (replacement.owner_kind, replacement.owner, replacement.max_tlp) == ('service', 'siem', 'GREEN')
    assert old.revoked_at is None
    assert services.verify_api_key(db, old_token, '192.0.2.1')[0] is old
    assert services.verify_api_key(db, token, '192.0.2.1')[0] is replacement
    assert services.verify_api_key(db, token, '198.51.100.1') == (None, 'source address')
    old.retire_at = datetime.now(UTC).isoformat()
    assert services.verify_api_key(db, old_token, '192.0.2.1') == (None, 'rotated')
    assert services.verify_api_key(db, token, '192.0.2.1')[0] is replacement


def test_repeat_rotation_cannot_extend_an_older_overlap_and_revoke_ends_family(db: Session) -> None:
    a, token_a = services.create_api_key(db, name='Reader', scopes=['taxii'])
    b, token_b = services.rotate_api_key(db, key_id=a.key_id, overlap_seconds=60)
    first_cutoff = a.retire_at
    c, token_c = services.rotate_api_key(db, key_id=b.key_id, overlap_seconds=300)
    assert a.retire_at == first_cutoff
    unrelated, other = services.create_api_key(db, name='Other', scopes=['read-blocklist'])
    services.revoke_api_key(db, a.key_id)
    for token in (token_a, token_b, token_c):
        assert services.verify_api_key(db, token) == (None, 'revoked')
    assert services.verify_api_key(db, other)[0] is unrelated
    assert a.revoked_at
    assert b.revoked_at
    assert c.revoked_at


def test_overlap_never_outlives_original_expiry(db: Session) -> None:
    key, _ = services.create_api_key(db, name='Reader', scopes=['taxii'])
    key.expires_at = (datetime.now(UTC) + timedelta(seconds=30)).isoformat()
    services.rotate_api_key(db, key_id=key.key_id, overlap_seconds=300)
    assert key.retire_at == key.expires_at


@pytest.mark.parametrize('seconds', [-1, 86401])
def test_overlap_is_bounded_and_validation_is_atomic(db: Session, seconds: int) -> None:
    key, token = services.create_api_key(db, name='Reader', scopes=['taxii'])
    with pytest.raises(ValueError, match='Overlap'):
        services.rotate_api_key(db, key_id=key.key_id, overlap_seconds=seconds)
    assert services.verify_api_key(db, token)[0] is key
    assert len(list(db.scalars(select(ApiKey)))) == 1


def test_bad_rotation_grants_do_not_retire_old_key(db: Session) -> None:
    key, token = services.create_api_key(db, name='Agent', scopes=['mcp'])
    with pytest.raises(ValueError, match='cannot be combined'):
        services.rotate_api_key(db, key_id=key.key_id, scopes=['mcp', 'admin'])
    assert services.verify_api_key(db, token)[0] is key
    assert key.retire_at is None


@pytest.mark.parametrize(
    ('field', 'value'),
    [
        ('scopes', '{}'),
        ('scopes', '[]'),
        ('scopes', '["mcp", "admin"]'),
        ('source_networks', '{}'),
        ('source_networks', '["bad"]'),
    ],
)
def test_invalid_stored_grant_fails_closed(db: Session, field: str, value: str) -> None:
    key, token = services.create_api_key(db, name='Reader', scopes=['read-intel'])
    setattr(key, field, value)
    assert services.verify_api_key(db, token) == (None, 'invalid grant')
    assert key.last_used_at is None


def test_rotation_events_are_attributed_and_operational_views_exclude_secrets(db: Session) -> None:
    services.set_actor(db, 'cli')
    old, old_token = services.create_api_key(db, name='A', scopes=['read-intel'])
    new, new_token = services.rotate_api_key(db, key_id=old.key_id, overlap_seconds=60)
    services.verify_api_key(db, new_token)
    services.audit(db, 'example', 'report-id', 'Hidden report text')
    event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'api_key.rotate')).one()
    assert event.actor == 'cli'
    assert json.loads(event.detail)['replacement_key_id'] == new.key_id
    page = services.api_key_page(db, limit=1)
    assert len(page.keys) == 1
    assert page.total == 2
    rendered = repr(asdict(page)) + repr(services.api_key_activity(db, new.key_id))
    for hidden in (old_token, new_token, old.token_hash, new.token_hash, 'Hidden report text', 'report-id'):
        assert hidden not in rendered
    activity = services.api_key_activity(db, new.key_id)
    assert {e.action for e in activity} >= {'api_key.create', 'api_key.rotate', 'api_key.use'}
    assert services.api_key_info(db, old.key_id).status == 'rotation overlap'
