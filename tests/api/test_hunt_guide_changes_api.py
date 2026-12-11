"""Authenticated guide capture/compare/review routes through the complete security middleware."""

from __future__ import annotations

from dataclasses import replace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from insight.models import AuditEvent, Document, HuntGuideSnapshot

from .test_hunt_packages_api import doc, key


def save(client: TestClient, identifier: str) -> tuple[str, str]:
    preview = client.get(f'/api/hunt-guides/document/{identifier}')
    assert preview.status_code == 200, preview.text
    digest: str = preview.json()['content_hash']
    response = client.post(
        '/api/hunt-packages/from-guide',
        json={
            'kind': 'document',
            'ref': identifier,
            'expected_hash': digest,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()['id'], digest


def test_save_compare_and_explicit_review_leave_reads_without_snapshot_writes(
    app: FastAPI, authed: TestClient
) -> None:
    report_id = doc(authed, 'T1059.001. review-source.example.net.')
    package_id, digest = save(authed, report_id)
    base = f'/api/hunt-packages/{package_id}'
    with app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    response = authed.get(f'{base}/guide-changes')
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    current = response.json()
    assert current['available']
    assert not current['content_changed']
    assert current['before']['revision'] == 1
    assert current['after']['revision'] is None
    compared = authed.get(f'{base}/guide-changes/compare', params={'from_hash': digest, 'to_hash': digest})
    assert compared.status_code == 200, compared.text
    assert compared.json()['before']['revision'] == compared.json()['after']['revision'] == 1
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 1
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    payload = {'expected_hash': digest, 'previous_snapshot_id': current['before']['snapshot_id']}
    reviewed = authed.post(f'{base}/guide-reviews', json=payload)
    assert reviewed.status_code == 201, reviewed.text
    assert reviewed.json()['revision'] == 2
    assert authed.post(f'{base}/guide-reviews', json=payload).status_code == 409
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 2
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide.review')))
        assert len(events) == 2
        assert {event.actor for event in events} == {'operator'}


def test_hashes_never_authorize_hidden_sources_missing_packages_or_other_packages(
    app: FastAPI, client: TestClient, authed: TestClient
) -> None:
    report_id = doc(authed, 'T1059.001. PRIVATE-COMPARISON-MARKER.', tlp='GREEN')
    package_id, digest = save(authed, report_id)
    other = authed.post(
        '/api/hunt-packages', json={'title': 'Legacy', 'hypothesis': 'No capture', 'tlp': 'GREEN'}
    )
    assert other.status_code == 201
    legacy = authed.get(f'/api/hunt-packages/{other.json()["id"]}/guide-changes')
    assert legacy.status_code == 200
    assert not legacy.json()['available']
    with app.state.session_factory.begin() as db:
        db.execute(update(Document).where(Document.id == report_id).values(tlp='AMBER'))
    headers = key(app, 'read', 'GREEN')
    replies = []
    for target in (package_id, other.json()['id'], 'missing'):
        response = client.get(
            f'/api/hunt-packages/{target}/guide-changes/compare',
            headers=headers,
            params={'from_hash': digest, 'to_hash': digest},
        )
        assert response.status_code == 404, response.text
        assert 'PRIVATE-COMPARISON-MARKER' not in response.text
        replies.append(response.json())
    assert replies[0] == replies[1] == replies[2] == {'detail': 'Saved guide comparison is unavailable'}
    assert client.get(f'/api/hunt-packages/{package_id}/guide-changes', headers=headers).json() == replies[0]


def test_readers_cannot_capture_and_writers_must_meet_instance_ceiling(
    app: FastAPI, client: TestClient, authed: TestClient
) -> None:
    report_id = doc(authed, 'T1059.001.', tlp='AMBER')
    package_id, digest = save(authed, report_id)
    status = authed.get(f'/api/hunt-packages/{package_id}/guide-changes').json()
    create = {'kind': 'document', 'ref': report_id, 'expected_hash': digest}
    review = {'expected_hash': digest, 'previous_snapshot_id': status['before']['snapshot_id']}
    headers = key(app, 'read', 'AMBER')
    assert client.post('/api/hunt-packages/from-guide', json=create, headers=headers).status_code == 403
    denied = client.post(f'/api/hunt-packages/{package_id}/guide-reviews', json=review, headers=headers)
    assert denied.status_code == 403
    headers = key(app, 'read-write', 'AMBER')
    app.state.settings = replace(app.state.settings, max_tlp='GREEN')
    for path, payload in (
        ('/api/hunt-packages/from-guide', create),
        (f'/api/hunt-packages/{package_id}/guide-reviews', review),
    ):
        response = client.post(path, json=payload, headers=headers)
        assert response.status_code == 404, response.text
    assert client.get(f'/api/hunt-packages/{package_id}/guide-changes', headers=headers).status_code == 404


def test_hash_preconditions_validation_and_csrf_are_required(authed: TestClient) -> None:
    report_id = doc(authed, 'T1059.001.')
    missing = authed.post('/api/hunt-packages/from-guide', json={'kind': 'document', 'ref': report_id})
    assert missing.status_code == 422
    payload = {'kind': 'document', 'ref': report_id, 'expected_hash': '0' * 64}
    assert authed.post('/api/hunt-packages/from-guide', json=payload).status_code == 409
    payload['expected_hash'] = 'invalid'
    assert authed.post('/api/hunt-packages/from-guide', json=payload).status_code == 422
    authed.headers.pop('X-CSRF-Token')
    assert authed.post('/api/hunt-packages/from-guide', json=payload).status_code == 403
