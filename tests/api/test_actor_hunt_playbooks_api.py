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


@pytest.mark.parametrize(
    ('format', 'version'),
    [('json', None), ('json', 1), ('json', 2), ('md', None), ('pdf', None)],
    ids=['json-default', 'json-v1', 'json-v2', 'md', 'pdf'],
)
def test_actor_playbooks_and_queries_export_under_the_current_key_ceiling(
    app: FastAPI, client: TestClient, format: str, version: int | None
) -> None:
    """Regression: actionable queries must not promote actor methods from restricted linked evidence."""
    visible = ingest(app, 'Visible DLL evidence', 'DO-NOT-COPY T1574.001', 'GREEN')
    hidden = ingest(app, 'HIDDEN-POWERSHELL evidence', 'DO-NOT-COPY T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        for ref in (visible, hidden):
            services.link_report(db, 'G1054', ActorLinkInput(document_id=ref))
    params = {'format': format}
    if version is not None:
        params['version'] = str(version)
    response = client.get(
        '/api/hunt-guides/actor/G1054', params=params, headers=key(app, access='read', max_tlp='GREEN')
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
        guide = response.json()
        assert guide['tlp'] == 'GREEN'
        if version == 1:
            assert guide['schema_version'] == 'insight-hunt-guide-1'
            assert 'hunts' not in guide
            blocks = [section for section in guide['sections'] if section['queries']]
            assert len(blocks) == 4
            assert any('T1574.001' in line for line in blocks[0]['lines'])
            examples = [block['queries'] for block in blocks]
        else:
            assert guide['schema_version'] == 'insight-hunt-guide-2'
            assert not any(section['queries'] for section in guide['sections'])
            hunts = guide['hunts']
            assert len(hunts) == 4
            assert 'T1574.001' in hunts[0]['technique_ids']
            assert any(
                item['kind'] == 'report_tag'
                and item['report_id'] == visible
                and item['technique_id'] == 'T1574.001'
                for item in hunts[0]['evidence']
            )
            examples = [hunt['detections'] for hunt in hunts]
            assert all(hunt['readiness'] == 'unverified_planning' for hunt in hunts)
            assert all(query['verification'] == 'unverified' for queries in examples for query in queries)
        assert all(len(queries) == 4 for queries in examples)
        assert all(
            {query['language'] for query in queries} == {'kql', 'spl', 'elastic-eql', 'security-onion'}
            for queries in examples
        )
        expected = {(query.language, query.text) for template in TEMPLATES for query in template.queries}
        assert all(
            (query['language'], query['text']) in expected for queries in examples for query in queries
        )
    elif format == 'md':
        assert '```kql\n' in content
        assert '```spl\n' in content
        assert '```elastic-eql\n' in content
        assert '```security-onion\n' in content
    else:
        assert 'Playbook 1' in content
        assert 'DeviceImageLoadEvents' in content
