"""Alias review crosses the real authentication, role, scope, TLP and CSRF boundaries."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services

from .test_threat_guides_api import key

PATH = '/api/actors/G1045/alias-candidates'


def test_explicit_review_api_controls_matching_and_rejects_stale_or_forged_decisions(
    app: FastAPI, client: TestClient
) -> None:
    headers = key(app)
    rows = client.get(PATH, headers=headers).json()['candidates']
    candidate = next(row['candidate']['id'] for row in rows if row['candidate']['name'] == 'RedMike')
    route = f'{PATH}/{candidate}'
    payload = {'decision': 'approved', 'expected_revision': 0, 'tlp': 'GREEN'}
    for changed in (
        {**payload, 'relation': 'same-cluster'},
        {**payload, 'name': 'Invented name'},
        {**payload, 'expected_revision': -1},
        {**payload, 'decision': 'automatic'},
    ):
        assert client.post(route, headers=headers, json=changed).status_code == 422
    assert client.get('/api/actors', headers=headers, params={'q': 'RedMike'}).json()['groups'] == []
    approved = client.post(route, headers=headers, json=payload)
    assert approved.status_code == 200, approved.text
    assert approved.json()['revision'] == 1
    assert approved.json()['candidate']['relation'] == 'partial-overlap'
    assert client.post(route, headers=headers, json=payload).status_code == 409
    groups = client.get('/api/actors', headers=headers, params={'q': 'RedMike'}).json()['groups']
    assert [group['ref'] for group in groups] == ['G1045']
    assert groups[0]['tlp'] == 'GREEN'
    assert groups[0]['aliases'] == []
    assert groups[0]['alias_relations'][0]['name'] == 'RedMike'
    rejected = client.post(
        route, headers=headers, json={**payload, 'decision': 'rejected', 'expected_revision': 1}
    )
    assert rejected.status_code == 200
    assert client.get('/api/actors', headers=headers, params={'q': 'RedMike'}).json()['groups'] == []
    assert client.get('/api/actors/missing/alias-candidates', headers=headers).status_code == 404
    assert client.post(f'{PATH}/missing', headers=headers, json=payload).status_code == 404


def test_private_review_is_absent_from_every_green_read_and_cannot_be_overwritten(
    app: FastAPI, client: TestClient
) -> None:
    writer = key(app)
    before = client.get(PATH, headers=writer).json()
    candidate = before['candidates'][0]['candidate']['id']
    route = f'{PATH}/{candidate}'
    response = client.post(
        route,
        headers=writer,
        json={
            'decision': 'approved',
            'expected_revision': 0,
            'tlp': 'AMBER',
            'reason': 'PRIVATE-ALIAS-REVIEW',
        },
    )
    assert response.status_code == 200
    with app.state.session_factory.begin() as db:
        services.revoke_api_key(db)
    reader = key(app, access='read', max_tlp='GREEN')
    assert client.get(PATH, headers=reader).json() == before
    for path in (
        '/api/actors/G1045',
        '/api/actors/G1045/guide',
        '/api/actors/G1045/guide?format=md',
        '/api/actors?q=GhostEmperor',
        '/api/industries/telecommunications/actors',
    ):
        result = client.get(path, headers=reader)
        assert result.status_code == 200
        assert 'PRIVATE-ALIAS-REVIEW' not in result.text
    subject = client.get('/api/actors/G1045', headers=reader).json()
    assert subject['alias_relations'] == []
    assert subject['tlp'] == 'CLEAR'
    guide = client.get('/api/actors/G1045/guide', headers=reader).json()
    assert guide['group']['alias_relations'] == []
    assert guide['tlp'] == 'CLEAR'
    markdown = client.get('/api/actors/G1045/guide?format=md', headers=reader).text
    assert 'Approved name match:' not in markdown
    matched = client.get('/api/actors?q=GhostEmperor', headers=reader).json()
    assert 'G1045' not in {group['ref'] for group in matched['groups']}
    profile = client.get('/api/industries/telecommunications/actors', headers=reader).json()
    assert profile['tlp'] == 'CLEAR'
    assert all(entry['alias_relations'] == [] for entry in profile['actors'])
    payload = {'decision': 'rejected', 'expected_revision': 0, 'tlp': 'GREEN'}
    assert client.post(route, headers=reader, json=payload).status_code == 403
    with app.state.session_factory.begin() as db:
        services.revoke_api_key(db)
    limited = key(app, max_tlp='GREEN')
    assert client.post(route, headers=limited, json=payload).status_code == 404


def test_browser_alias_review_requires_csrf(client: TestClient, login: Callable[..., str]) -> None:
    login(client)
    response = client.post(
        f'{PATH}/candidate',
        headers={'X-CSRF-Token': 'wrong'},
        json={'decision': 'approved', 'expected_revision': 0, 'tlp': 'CLEAR'},
    )
    assert response.status_code == 403
