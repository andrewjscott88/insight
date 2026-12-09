"""The full ranking projection uses the authenticated route's real visibility boundary."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


def test_full_ranked_json_keeps_report_provenance_under_the_key_ceiling(
    app: FastAPI,
    client: TestClient,
) -> None:
    """Regression: additive ranking metadata must not disclose hidden report IDs or promote their tags."""
    public = ingest(app, 'Visible network method', 'T1059.008', 'GREEN')
    private = ingest(app, 'HIDDEN-RANKING', 'T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        for ref in (public, private):
            services.link_report(db, 'G1045', ActorLinkInput(document_id=ref))
    headers = key(app, access='read', max_tlp='GREEN')
    response = client.get('/api/hunt-guides/actor/G1045', headers=headers)
    assert response.status_code == 200
    guide = response.json()
    assert guide['tlp'] == 'GREEN'
    assert len(guide['techniques']) > 12
    first = guide['techniques'][0]
    assert first['id'] == 'T1059.008'
    assert first['report_ids'] == [public]
    assert first['evidence_kind'] == 'linked report'
    assert first['tactics'] == ['Execution']
    assert not first['has_playbook']
    assert first['source_url'] == 'https://attack.mitre.org/techniques/T1059/008/'
    assert private not in response.text
    assert 'HIDDEN-RANKING' not in response.text
    assert all(private not in item['report_ids'] for item in guide['techniques'])
    assert client.get('/api/hunt-guides/actor/G1045').status_code == 401
