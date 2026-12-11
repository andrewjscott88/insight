"""The real guide route retains sector rank, full-population counts and key-scoped provenance."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services
from insight.schemas import ActorLinkInput, IndustryClaimInput
from insight.threat_library import library

from .test_threat_guides_api import ingest, key


def test_sector_json_counts_all_groups_and_private_evidence_cannot_change_public_identity(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: ranking metadata and checked-download hashes must use only visible sector evidence."""
    reader = key(app, access='read', max_tlp='GREEN')
    path = '/api/hunt-guides/industry/telecommunications'
    baseline = client.get(path, headers=reader)
    assert baseline.status_code == 200
    before = baseline.json()
    hidden = ingest(app, 'PRIVATE sector evidence', 'T1059.008', 'AMBER')
    association = ingest(app, 'PRIVATE sector link', 'T1059.001', 'CLEAR')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G1045', ActorLinkInput(document_id=hidden, tlp='CLEAR'))
        services.link_report(db, 'G1045', ActorLinkInput(document_id=association, tlp='AMBER'))
        services.record_industry_claim(
            db,
            'G1045',
            IndustryClaimInput(
                industry='telecommunications', decision='removed', reason='PRIVATE', tlp='AMBER'
            ),
        )
    response = client.get(path, headers=reader)
    assert response.status_code == 200
    after = response.json()
    assert after['content_hash'] == before['content_hash']
    assert after['techniques'] == before['techniques']
    assert after['sections'] == before['sections']
    assert after['tlp'] == 'CLEAR'
    total = len(library().groups_for('telecommunications'))
    assert len(after['techniques']) > 12
    assert all(item['catalog_group_total'] == total for item in after['techniques'])
    assert all('cited sector groups.' in item['reason'] for item in after['techniques'])
    for secret in (hidden, association, 'PRIVATE'):
        assert secret not in response.text
    assert client.get(path).status_code == 401


def test_finance_and_government_routes_have_distinct_top_methods(app: FastAPI, client: TestClient) -> None:
    reader = key(app, access='read', max_tlp='CLEAR')
    finance = client.get('/api/hunt-guides/industry/finance', headers=reader)
    government = client.get('/api/hunt-guides/industry/government', headers=reader)
    assert finance.status_code == government.status_code == 200
    assert {item['id'] for item in finance.json()['techniques'][:12]} != {
        item['id'] for item in government.json()['techniques'][:12]
    }
