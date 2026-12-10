"""The API keeps empty actor catalog state and software provenance in every export."""

from __future__ import annotations

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader

from insight import services
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_software_fallback_exports_keep_sources_and_current_reader_ceiling(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: empty group mappings need labelled software checks without private report promotion."""
    hidden = ingest(app, 'Private fallback report', 'T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0055', ActorLinkInput(document_id=hidden, tlp='AMBER'))
    response = client.get(
        f'/api/hunt-guides/actor/G0055?format={format}', headers=key(app, access='read', max_tlp='GREEN')
    )
    assert response.status_code == 200, response.text
    if format == 'pdf':
        pdf = PdfReader(BytesIO(response.content))
        content = '\n'.join(page.extract_text() for page in pdf.pages)
        assert all('TLP:CLEAR' in page.extract_text() for page in pdf.pages)
    else:
        content = response.text
    assert 'No direct techniques are listed for this group' in content
    assert 'Software-derived:' in content
    assert 'S0176' in content
    assert 'Wingbird' in content
    assert hidden not in content
    assert 'Private fallback report' not in content
    assert 'T1059.001' not in content
    assert 'catalog history lists' not in content
    if format == 'json':
        guide = response.json()
        assert guide['summary'].startswith('No direct techniques are listed')
        assert guide['sections'][0]['lines'][0].startswith('No direct techniques are listed')
        assert guide['sections'][0]['lines'][1] == (
            'Software-derived leads use methods of software linked in the catalog. '
            'These links do not show which methods the group used.'
        )
        assert all(line.startswith('Source id: ') for line in guide['sections'][0]['lines'][2:])
        assert guide['techniques']
        for item in guide['techniques']:
            assert 'Software-derived from S0176 (Wingbird).' in item['reason']
            assert item['report_ids'] == []
            assert item['evidence_kind'] == ''
        blocks = [section for section in guide['sections'] if section['queries']]
        assert len(blocks) == 1
        assert len(blocks[0]['queries']) == 4
