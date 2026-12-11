"""Alias review crosses the real authentication, role, scope, TLP and CSRF boundaries."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from typing import Any, Literal

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event, select

from insight import services
from insight.models import ActorAliasDecision, AuditEvent
from insight.schemas import ActorAliasDecisionInput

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


@pytest.mark.parametrize('existing', [False, True])
@pytest.mark.parametrize(('winner_tlp', 'expected_status'), [('GREEN', 409), ('AMBER', 404)])
def test_concurrent_review_conflicts_respect_the_winners_current_visibility(
    app: FastAPI,
    client: TestClient,
    existing: bool,
    winner_tlp: Literal['GREEN', 'AMBER'],
    expected_status: int,
) -> None:
    """Regression: a review hidden after the first read leaked through the losing write's 409 response."""
    headers = key(app, max_tlp='GREEN')
    candidate = client.get(PATH, headers=headers).json()['candidates'][0]['candidate']['id']
    route = f'{PATH}/{candidate}'
    sessions = app.state.session_factory
    if existing:
        with sessions.begin() as db:
            services.record_actor_alias_decision(
                db,
                'G1045',
                candidate,
                ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='CLEAR'),
            )
    payload = {
        'decision': 'rejected',
        'expected_revision': int(existing),
        'tlp': 'GREEN',
        'reason': 'Losing review',
    }
    writing, resume = Event(), Event()
    engine = sessions.kw['bind']

    def pause_alias_write(
        _conn: Any, _cursor: Any, statement: str, _params: Any, _context: Any, _many: bool
    ) -> None:
        if not writing.is_set() and statement.startswith(
            ('INSERT INTO actor_alias_decisions', 'UPDATE actor_alias_decisions')
        ):
            writing.set()
            assert resume.wait(timeout=10), 'concurrent review did not finish'

    event.listen(engine, 'before_cursor_execute', pause_alias_write)
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            request = executor.submit(client.post, route, headers=headers, json=payload)
            try:
                assert writing.wait(timeout=10), 'request did not reach its conditional write'
                with sessions.begin() as db:
                    services.set_actor(db, 'concurrent-reviewer')
                    services.record_actor_alias_decision(
                        db,
                        'G1045',
                        candidate,
                        ActorAliasDecisionInput(
                            decision='approved',
                            expected_revision=int(existing),
                            tlp=winner_tlp,
                            reason='Concurrent winning review',
                        ),
                    )
            finally:
                resume.set()
            response = request.result(timeout=10)
    finally:
        event.remove(engine, 'before_cursor_execute', pause_alias_write)

    assert response.status_code == expected_status, response.text
    repeated = client.post(route, headers=headers, json=payload)
    assert (response.status_code, response.json()) == (repeated.status_code, repeated.json())
    with sessions() as db:
        rows = list(db.scalars(select(ActorAliasDecision)))
        assert len(rows) == 1
        saved = rows[0]
        assert (saved.decision, saved.revision, saved.tlp, saved.reason, saved.actor) == (
            'approved',
            1 + int(existing),
            winner_tlp,
            'Concurrent winning review',
            'concurrent-reviewer',
        )
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'actor.alias.review')))
        assert len(events) == 1 + int(existing)
        assert sum(item.actor == 'concurrent-reviewer' for item in events) == 1


def test_browser_alias_review_requires_csrf(client: TestClient, login: Callable[..., str]) -> None:
    login(client)
    response = client.post(
        f'{PATH}/candidate',
        headers={'X-CSRF-Token': 'wrong'},
        json={'decision': 'approved', 'expected_revision': 0, 'tlp': 'CLEAR'},
    )
    assert response.status_code == 403
