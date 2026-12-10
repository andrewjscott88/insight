"""Guide hashes are integrity references; real middleware and current evidence still decide access."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from io import BytesIO
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import func, select

from insight import services
from insight.build_info import BUILD_COMMIT
from insight.hunt_guide_identity import PREVIEW_LIFETIME, SCHEMA_VERSION
from insight.models import AuditEvent
from insight.schemas import ActorInput, ActorLinkInput
from insight.threat_library import library

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_metadata_and_matching_hash_download_share_current_no_store_identity(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: unchanged evidence must keep its digest and make that identity visible in every format."""
    reader = key(app, access='read', max_tlp='GREEN')
    preview = client.get('/api/hunt-guides/theme/ransomware', headers=reader)
    assert preview.status_code == 200, preview.text
    guide = preview.json()
    assert UUID(guide['id']).version == 5
    assert guide['schema_version'] == SCHEMA_VERSION
    assert guide['build_commit'] == BUILD_COMMIT
    assert guide['attack_release'] == library().attack_version
    created = datetime.fromisoformat(guide['created_at'])
    expires = datetime.fromisoformat(guide['valid_until'])
    assert expires - created == PREVIEW_LIFETIME
    assert preview.headers['cache-control'] == 'no-store'
    assert preview.headers['x-insight-guide-hash'] == guide['content_hash']
    assert 'etag' not in preview.headers
    response = client.get(
        '/api/hunt-guides/theme/ransomware',
        params={'format': format, 'expected_hash': guide['content_hash']},
        headers=reader,
    )
    assert response.status_code == 200, response.text
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['x-insight-guide-hash'] == guide['content_hash']
    assert 'etag' not in response.headers
    if format == 'json':
        current = response.json()
        assert current['content_hash'] == guide['content_hash']
        assert current['id'] == guide['id']
        content = response.text
    elif format == 'pdf':
        content = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
    else:
        content = response.text
    for field in ('id', 'schema_version', 'content_hash', 'build_commit', 'attack_release'):
        assert guide[field] in content


def test_moved_evidence_returns_409_with_current_hash_and_no_success_audit(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: a requested prior content hash must not silently download a different guide."""
    reader = key(app, access='read', max_tlp='GREEN')
    preview = client.get('/api/hunt-guides/actor/G0016', headers=reader)
    assert preview.status_code == 200
    old_hash = preview.json()['content_hash']
    doc = ingest(app, 'Fresh report', 'PRIVATE-REPORT-BODY T1059.008', 'GREEN')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc))
        before = db.scalar(
            select(func.count()).select_from(AuditEvent).where(AuditEvent.action == 'hunt.guide')
        )
    stale = client.get(
        '/api/hunt-guides/actor/G0016', params={'format': 'md', 'expected_hash': old_hash}, headers=reader
    )
    assert stale.status_code == 409
    assert stale.headers['cache-control'] == 'no-store'
    assert 'content-disposition' not in stale.headers
    assert 'etag' not in stale.headers
    assert set(stale.json()['detail']) == {'message', 'current_hash'}
    assert 'PRIVATE-REPORT-BODY' not in stale.text
    assert 'Fresh report' not in stale.text
    assert doc not in stale.text
    with app.state.session_factory() as db:
        after = db.scalar(
            select(func.count()).select_from(AuditEvent).where(AuditEvent.action == 'hunt.guide')
        )
        assert after == before
    current = client.get('/api/hunt-guides/actor/G0016', headers=reader)
    assert current.status_code == 200
    assert current.json()['content_hash'] != old_hash
    assert stale.json()['detail']['current_hash'] == current.json()['content_hash']
    assert current.json()['id'] == preview.json()['id']


@pytest.mark.parametrize('expected', ['', '0' * 63, '0' * 65, 'A' * 64, 'z' * 64])
def test_invalid_expected_hash_is_rejected_by_real_parameter_validation(
    app: FastAPI, client: TestClient, expected: str
) -> None:
    response = client.get(
        '/api/hunt-guides/theme/ransomware',
        params={'expected_hash': expected},
        headers=key(app, access='read', max_tlp='GREEN'),
    )
    assert response.status_code == 422


def test_hash_never_grants_access_to_hidden_or_missing_subjects(app: FastAPI, client: TestClient) -> None:
    with app.state.session_factory.begin() as db:
        hidden = services.create_actor(db, ActorInput(name='SECRET-HIDDEN-ACTOR', tlp='AMBER'))
        hidden_id = hidden.id
        previous = services.hunt_guide(db, 'actor', hidden_id, max_tlp='AMBER')
    reader = key(app, access='read', max_tlp='GREEN')
    known = client.get(
        f'/api/hunt-guides/actor/{hidden_id}',
        params={'format': 'md', 'expected_hash': previous.content_hash},
        headers=reader,
    )
    absent = client.get(
        '/api/hunt-guides/actor/missing',
        params={'format': 'md', 'expected_hash': previous.content_hash},
        headers=reader,
    )
    assert known.status_code == absent.status_code == 404
    assert known.json() == absent.json() == {'detail': 'Hunt guide choice not found'}
    assert 'SECRET-' not in known.text


def test_lowered_instance_ceiling_cannot_replay_a_private_hash(app: FastAPI, client: TestClient) -> None:
    """Regression: a once-valid hash must not bypass a newly stricter instance sharing limit."""
    secret = ingest(app, 'SECRET-OLD-REPORT', 'PRIVATE-OLD-BODY T1059.008', 'AMBER')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=secret))
    reader = key(app, access='read', max_tlp='AMBER')
    preview = client.get('/api/hunt-guides/actor/G0016', headers=reader)
    assert preview.status_code == 200
    assert preview.json()['tlp'] == 'AMBER'
    app.state.settings = replace(app.state.settings, max_tlp='GREEN')
    refused = client.get(
        '/api/hunt-guides/actor/G0016',
        params={'format': 'pdf', 'expected_hash': preview.json()['content_hash']},
        headers=reader,
    )
    assert refused.status_code == 409
    assert secret not in refused.text
    assert 'SECRET-' not in refused.text
    current = client.get('/api/hunt-guides/actor/G0016', headers=reader)
    assert current.status_code == 200
    assert current.json()['tlp'] == 'CLEAR'
    assert secret not in current.text
    assert 'SECRET-' not in current.text
    assert refused.json()['detail']['current_hash'] == current.json()['content_hash']
