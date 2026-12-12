"""Coverage pages use real authentication, current evidence, and the stricter sharing ceiling."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from insight import services
from insight.hunt_guide import HuntGuide
from insight.hunt_guide_structured import structured_hunts
from insight.models import AuditEvent, Entity
from insight.schemas import ActorInput, ActorLinkInput, CampaignInput, SoftwareLinkInput, ThreatLinkInput
from insight.services import hunt_guides

from .test_threat_guides_api import ingest, key


def test_coverage_pages_keep_all_ranked_techniques_and_do_not_claim_readiness(
    app: FastAPI, client: TestClient
) -> None:
    headers = key(app, access='read', max_tlp='GREEN')
    original = client.get('/api/hunt-guides/actor/G0016', headers=headers).json()
    rows = []
    offset: int | None = 0
    while offset is not None:
        response = client.get(
            '/api/hunt-guides/actor/G0016/coverage',
            params={'offset': offset, 'limit': 25, 'expected_hash': original['content_hash']},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert response.headers['cache-control'] == 'no-store'
        page = response.json()
        assert page['format'] == 'insight-guide-coverage-1'
        assert page['guide_id'] == original['id']
        assert page['content_hash'] == original['content_hash']
        assert response.headers['X-Insight-Guide-Hash'] == original['content_hash']
        assert page['total'] == len(original['techniques'])
        assert page['summary']['techniques_with_examples'] == 2
        assert page['summary']['runnable_here'] is None
        assert page['summary']['readiness'] == 'not_assessed'
        assert len(page['items']) <= 25
        rows.extend(page['items'])
        offset = page['next_offset']
    assert [row['id'] for row in rows] == [row['id'] for row in original['techniques']]
    assert [row['rank'] for row in rows] == list(range(1, len(rows) + 1))
    with app.state.session_factory() as db:
        events = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')).all()
        assert len(events) == 1  # Only the original guide request writes this event.


def test_coverage_exists_for_all_nine_guide_kinds(app: FastAPI, client: TestClient) -> None:
    document = ingest(
        app,
        'Synthetic ransomware telecommunications bulletin',
        'Ransomware telecommunications CVE-2026-12345 public proof of concept. T1059.008.',
        'GREEN',
    )
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G1045', ActorLinkInput(document_id=document))
        services.link_software_report(db, 'S0154', SoftwareLinkInput(document_id=document))
        campaign = services.create_campaign(db, CampaignInput(name='Coverage fixture', tlp='GREEN'))
        services.link_threat(
            db,
            'campaign',
            campaign.id,
            ThreatLinkInput(target_kind='document', target_id=document, tlp='GREEN'),
        )
        entity = db.scalar(select(Entity).where(Entity.value == 'CVE-2026-12345'))
        assert entity is not None
        indicator, campaign_id = entity.id, campaign.id
    cases = (
        ('actor', 'G1045'),
        ('software', 'S0154'),
        ('theme', 'ransomware'),
        ('industry', 'telecommunications'),
        ('document', document),
        ('cve', 'CVE-2026-12345'),
        ('exploit', 'CVE-2026-12345'),
        ('indicator', indicator),
        ('campaign', campaign_id),
    )
    headers = key(app, access='read', max_tlp='GREEN')
    for kind, ref in cases:
        response = client.get(f'/api/hunt-guides/{kind}/{ref}/coverage', headers=headers)
        assert response.status_code == 200, (kind, response.text)
        page = response.json()
        assert page['kind'] == kind
        assert page['ref'] == ref
        assert page['tlp'] == 'GREEN'
        assert page['items'][0]['id'] == 'T1059.008', kind
        assert page['summary']['techniques_with_examples'] == (1 if kind == 'actor' else 0), kind
        assert page['summary']['techniques_with_exact_examples'] == 0
        assert page['summary']['techniques_with_inferred_examples'] == (1 if kind == 'actor' else 0)
        assert page['summary']['runnable_here'] is None


def test_hidden_evidence_cannot_change_public_coverage_or_counts(app: FastAPI, client: TestClient) -> None:
    """Regression: a hidden report tag must not alter a public count, cut reason or pagination hash."""
    headers = key(app, access='read', max_tlp='GREEN')
    path = '/api/hunt-guides/actor/G1045/coverage'
    before = client.get(path, headers=headers).json()
    private = ingest(app, 'HIDDEN-COVERAGE-SOURCE', 'T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G1045', ActorLinkInput(document_id=private))
    response = client.get(path, headers=headers)
    assert response.status_code == 200
    assert response.json() == before
    assert private not in response.text
    assert 'HIDDEN-COVERAGE-SOURCE' not in response.text


def test_missing_and_hidden_coverage_are_identical_before_hash_comparison(
    app: FastAPI, client: TestClient
) -> None:
    with app.state.session_factory.begin() as db:
        ref = services.create_actor(db, ActorInput(name='HIDDEN-COVERAGE-ACTOR', tlp='AMBER')).id
    headers = key(app, access='read')
    app.state.settings = replace(app.state.settings, max_tlp='GREEN')
    hidden = client.get(f'/api/hunt-guides/actor/{ref}/coverage?expected_hash={"0" * 64}', headers=headers)
    missing = client.get('/api/hunt-guides/actor/missing/coverage', headers=headers)
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json() == missing.json() == {'detail': 'Hunt guide choice not found'}


def test_changed_evidence_restarts_pagination(app: FastAPI, client: TestClient) -> None:
    """Regression: continuing with an old hash must not join pages from different evidence sets."""
    headers = key(app, access='read', max_tlp='GREEN')
    path = '/api/hunt-guides/actor/G1045/coverage'
    first = client.get(path, headers=headers).json()
    document = ingest(app, 'New visible method', 'T1059.001', 'GREEN')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G1045', ActorLinkInput(document_id=document))
    response = client.get(
        path, params={'offset': 25, 'expected_hash': first['content_hash']}, headers=headers
    )
    assert response.status_code == 409
    assert response.headers['cache-control'] == 'no-store'
    assert response.json()['detail']['current_hash'] != first['content_hash']
    assert 'items' not in response.json()['detail']
    current = client.get(path, headers=headers).json()
    assert current['summary']['techniques_with_examples'] == 2
    assert current['summary']['techniques_with_exact_examples'] == 1
    assert current['summary']['techniques_with_inferred_examples'] == 1
    assert current['items'][0]['id'] == 'T1059.001'


def test_coverage_uses_the_v2_hash_and_rejects_typed_only_changes_between_pages(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a coverage page must not use stale legacy query counts or a v1 compatibility hash."""
    real = structured_hunts
    revised = False

    def structured(*args: Any, **kwargs: Any) -> HuntGuide:
        guide = real(*args, **kwargs)
        if revised:
            return replace(guide, hunts=(replace(guide.hunts[0], detections=()), *guide.hunts[1:]))
        return guide

    monkeypatch.setattr(hunt_guides, 'structured_hunts', structured)
    headers = key(app, access='read', max_tlp='GREEN')
    path = '/api/hunt-guides/actor/G0016'
    original = client.get(path, headers=headers).json()
    legacy = client.get(path, params={'version': 1}, headers=headers).json()
    incompatible = client.get(
        path + '/coverage', params={'expected_hash': legacy['content_hash']}, headers=headers
    )
    assert incompatible.status_code == 409
    assert incompatible.json()['detail']['current_hash'] == original['content_hash']
    assert 'items' not in incompatible.json()['detail']
    revised = True
    stale = client.get(
        path + '/coverage',
        params={'offset': 25, 'expected_hash': original['content_hash']},
        headers=headers,
    )
    assert stale.status_code == 409
    assert stale.headers['cache-control'] == 'no-store'
    assert 'items' not in stale.json()['detail']
    current = client.get(path, headers=headers).json()
    assert current['content_hash'] != original['content_hash']
    assert (
        client.get(path, params={'version': 1}, headers=headers).json()['content_hash']
        == legacy['content_hash']
    )
    response = client.get(
        path + '/coverage', params={'expected_hash': current['content_hash']}, headers=headers
    )
    assert response.status_code == 200, response.text
    page = response.json()
    assert page['content_hash'] == current['content_hash']
    assert page['summary']['shown_queries'] == sum(len(hunt['detections']) for hunt in current['hunts']) == 4
    assert page['summary']['techniques_with_examples'] == 1
    assert page['summary']['without_exact_bundle'] == 1
    assert page['summary']['runnable_here'] is None
    assert page['summary']['readiness'] == 'not_assessed'


@pytest.mark.parametrize('query', ['offset=-1', 'limit=0', 'limit=101', 'expected_hash=nope'])
def test_invalid_coverage_pages_are_refused(app: FastAPI, client: TestClient, query: str) -> None:
    response = client.get(f'/api/hunt-guides/actor/G0016/coverage?{query}', headers=key(app, access='read'))
    assert response.status_code == 422
