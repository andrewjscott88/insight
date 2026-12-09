"""0036 preserves original tokens and cannot turn a scoped key into broad access on rollback."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import MetaData, Table, create_engine, select, text
from sqlalchemy.orm import Session

from insight import apikeys, migrations, services
from insight.config import Settings
from insight.main import create_app
from insight.mcp import PROTOCOL_VERSION
from insight.models import ApiKey


@pytest.mark.parametrize('access', apikeys.ACCESS_LEVELS)
def test_migration_keeps_the_original_token_and_current_transport_access(
    empty_database_url: str, access: str
) -> None:
    engine = create_engine(empty_database_url)
    original = apikeys.generate()
    try:
        migrations.upgrade(engine, '0035')
        table = Table('api_keys', MetaData(), autoload_with=engine)
        created = datetime.now(UTC)
        expires = created + timedelta(days=7)
        with engine.begin() as connection:
            connection.execute(
                table.insert().values(
                    id='original-key',
                    key_id=original.key_id,
                    token_hash=original.token_hash,
                    name='Legacy SIEM',
                    access=access,
                    created_at=created if engine.dialect.name == 'postgresql' else created.isoformat(),
                    expires_at=expires if engine.dialect.name == 'postgresql' else expires.isoformat(),
                    max_tlp='GREEN',
                )
            )
        migrations.upgrade(engine)
        with Session(engine) as db:
            key = db.scalars(select(ApiKey)).one()
            assert (key.legacy_access, key.scopes, key.family_id) == (access, '[]', key.id)
            assert key.token_hash == original.token_hash
            assert key.max_tlp == 'GREEN'
            assert services.verify_api_key(db, original.token)[0] is key
            with pytest.raises(ValueError, match='explicitly'):
                services.rotate_api_key(db, key_id=key.key_id)
        settings = Settings(
            database_url=empty_database_url, password='test-password-12345', session_secret='s' * 48
        )
        app = create_app(settings, with_ui=False)
        headers = {'Authorization': f'Bearer {original.token}'}
        with TestClient(app) as client:
            assert client.get('/api/documents', headers=headers).status_code == 200
            assert client.get('/taxii2/', headers=headers).status_code == 200
            mcp = client.post(
                '/mcp',
                headers={
                    **headers,
                    'Accept': 'application/json, text/event-stream',
                    'MCP-Protocol-Version': PROTOCOL_VERSION,
                },
                json={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            )
            assert mcp.status_code == 200
            write = client.post(
                '/api/documents',
                headers=headers,
                json={'title': 'Test', 'body': 'b', 'source_name': 'Fixture', 'tlp': 'GREEN'},
            )
            assert write.status_code == (200 if access == 'read-write' else 403)
            rfi = client.post('/api/rfis', headers=headers, json={'question': 'Known?', 'tlp': 'GREEN'})
            assert rfi.status_code == (403 if access == 'read' else 201)
            assert client.get('/api/audit', headers=headers).status_code == 403
            assert (
                client.put(
                    '/api/schedules/cisa-kev', headers=headers, json={'interval_minutes': 0}
                ).status_code
                == 403
            )
        with Session(engine) as db, db.begin():
            new, _ = services.rotate_api_key(db, key_id=original.key_id, scopes=['mcp'])
            assert new.legacy_access is None
            assert new.scopes == '["mcp"]'
            assert services.verify_api_key(db, original.token) == (None, 'revoked')
    finally:
        engine.dispose()


def test_downgrade_revokes_scoped_keys_instead_of_losing_their_restrictions(empty_database_url: str) -> None:
    engine = create_engine(empty_database_url)
    try:
        migrations.upgrade(engine)
        with Session(engine) as db, db.begin():
            first, token = services.create_api_key(
                db, name='Limited', scopes=['read-blocklist'], source_networks=['192.0.2.1'], max_tlp='GREEN'
            )
            key_id = first.key_id
        migrations.downgrade(engine, '0035')
        with engine.connect() as connection:
            assert connection.execute(text('SELECT revoked_at FROM api_keys')).scalar() is not None
            assert (
                connection.execute(
                    text("SELECT count(*) FROM audit_events WHERE action='api_key.revoke'")
                ).scalar()
                == 1
            )
        migrations.upgrade(engine)
        with Session(engine) as db:
            assert services.verify_api_key(db, token, '192.0.2.1') == (None, 'revoked')
            assert services.api_key_info(db, key_id).status == 'revoked'
    finally:
        engine.dispose()
