"""The existing guide API exports catalog metadata without exposing restricted source associations."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services
from insight.models import Document
from insight.schemas import ActorLinkInput
from insight.threat_library import library

from .test_threat_guides_api import ingest, key


def test_json_catalog_reference_state_respects_key_and_instance_ceilings(
    app: FastAPI, client: TestClient
) -> None:
    group = library().groups['G0016']
    reference = group.references[0]
    document_id = ingest(app, 'HIDDEN catalog-source association', 'PRIVATE body', 'CLEAR')
    with app.state.session_factory.begin() as db:
        doc = db.get(Document, document_id)
        assert doc is not None
        doc.source_url = reference.url
        services.link_report(
            db, group.id, ActorLinkInput(document_id=document_id, note='PRIVATE analysis', tlp='AMBER')
        )
    reader = key(app, access='read', max_tlp='GREEN')
    response = client.get(f'/api/hunt-guides/actor/{group.id}', headers=reader)
    assert response.status_code == 200
    payload = response.json()
    assert payload['tlp'] == 'CLEAR'
    assert len(payload['catalog_sources']) == len(group.references) + 1
    source = payload['catalog_sources'][1]
    assert source == {
        'source_id': 'attack:G0016:reference:1',
        'title': ' '.join(reference.name.split()),
        'url': reference.url,
        'publisher': '',
        'published_at': '',
        'linked': False,
    }
    assert 'HIDDEN' not in response.text
    assert 'PRIVATE' not in response.text
    assert document_id not in response.text
    full = client.get(f'/api/hunt-guides/actor/{group.id}', headers=key(app, access='read', max_tlp='AMBER'))
    assert full.status_code == 200
    assert full.json()['tlp'] == 'AMBER'
    assert full.json()['catalog_sources'][1]['linked'] is True
    assert 'PRIVATE' not in full.text
