"""Actual authenticated guide exports keep reference copies and evidence handling separate."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


def test_regression_api_reference_metadata_and_markdown_preserve_copyable_fields(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: fixed source links and schema fields were rewritten in the authenticated export."""
    doc = ingest(app, 'Reviewed evidence', 'bad-hunt-domain.net T1059.001', 'GREEN', accept=True)
    hidden = ingest(app, 'HIDDEN reference evidence', 'hidden-hunt-domain.net', 'AMBER', accept=True)
    with app.state.session_factory.begin() as db:
        for report_id in (doc, hidden):
            services.link_report(db, 'G0069', ActorLinkInput(document_id=report_id))
    reader = key(app, access='read', max_tlp='GREEN')
    response = client.get('/api/hunt-guides/actor/G0069', params={'version': 1}, headers=reader)
    assert response.status_code == 200
    payload = response.json()
    assert payload['tlp'] == 'GREEN'
    assert any('process.command_line' in section['code_identifiers'] for section in payload['sections'])
    assert any(
        'https://attack.mitre.org/techniques/T1059/001/' in section['reference_urls']
        for section in payload['sections']
    )
    typed = client.get('/api/hunt-guides/actor/G0069', headers=reader)
    assert typed.status_code == 200
    assert typed.json()['schema_version'] == 'insight-hunt-guide-2'
    assert typed.json()['tlp'] == 'GREEN'
    assert any(
        'process.command_line' in item['description']
        for hunt in typed.json()['hunts']
        for item in hunt['data_requirements']
    )
    assert doc in typed.text
    assert hidden not in typed.text
    markdown = client.get('/api/hunt-guides/actor/G0069?format=md', headers=reader)
    assert markdown.status_code == 200
    assert '<https://attack.mitre.org/techniques/T1059/001/>' in markdown.text
    assert '`process.command_line`' in markdown.text
    assert 'bad-hunt-domain\\[.\\]net' in markdown.text
    assert doc in markdown.text
    assert hidden not in markdown.text
    assert 'HIDDEN' not in response.text + typed.text + markdown.text
    assert markdown.headers['cache-control'] == 'no-store'
