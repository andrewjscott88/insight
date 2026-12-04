"""Actor playbooks share the authenticated API's evidence ceiling and complete export formats."""

from __future__ import annotations

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader

from insight import services
from insight.hunt_queries import TEMPLATES
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_actor_playbooks_and_queries_export_under_the_current_key_ceiling(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: actionable queries must not promote actor methods from restricted linked evidence."""
    visible = ingest(app, 'Visible DLL evidence', 'DO-NOT-COPY T1574.001', 'GREEN')
    hidden = ingest(app, 'HIDDEN-POWERSHELL evidence', 'DO-NOT-COPY T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        for ref in (visible, hidden):
            services.link_report(db, 'G1054', ActorLinkInput(document_id=ref))
    response = client.get(
        f'/api/hunt-guides/actor/G1054?format={format}', headers=key(app, access='read', max_tlp='GREEN')
    )
    assert response.status_code == 200, response.text
    if format == 'pdf':
        pdf = PdfReader(BytesIO(response.content))
        content = '\n'.join(page.extract_text() for page in pdf.pages)
        assert all('TLP:GREEN' in page.extract_text() for page in pdf.pages)
    else:
        content = response.text
    assert visible in content
    assert hidden not in content
    assert 'HIDDEN-POWERSHELL' not in content
    assert 'DO-NOT-COPY' not in content
    assert 'T1059.001' not in content
    if format == 'json':
        blocks = [s for s in response.json()['sections'] if s['queries']]
        assert len(blocks) == 4
        assert any('T1574.001' in line for line in blocks[0]['lines'])
        assert all(len(block['queries']) == 4 for block in blocks)
        assert all(
            {q['language'] for q in block['queries']} == {'kql', 'spl', 'elastic-eql', 'security-onion'}
            for block in blocks
        )
        expected = {(query.language, query.text) for template in TEMPLATES for query in template.queries}
        assert all((q['language'], q['text']) in expected for block in blocks for q in block['queries'])
    elif format == 'md':
        assert '```kql\n' in content
        assert '```spl\n' in content
        assert '```elastic-eql\n' in content
        assert '```security-onion\n' in content
    else:
        assert 'Playbook 1' in content
        assert 'DeviceImageLoadEvents' in content
