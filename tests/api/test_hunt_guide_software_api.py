"""Software-derived actor planning shares API labels, exports and attributed read audits."""

from __future__ import annotations

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import select

from insight import services
from insight.hunt_guide_software import EMPTY_CATALOG
from insight.models import AuditEvent
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_fallback_exports_keep_software_provenance_and_reader_ceiling(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: planning fallback must stay labeled without copying hidden report evidence."""
    visible = ingest(app, 'Visible method', 'DO-NOT-COPY T1059.008', 'GREEN')
    hidden = ingest(app, 'HIDDEN-QUERY-EVIDENCE', 'DO-NOT-COPY T1059.001', 'AMBER')
    with app.state.session_factory.begin() as db:
        for ref in (visible, hidden):
            services.link_report(db, 'G0088', ActorLinkInput(document_id=ref))
    response = client.get(
        f'/api/hunt-guides/actor/G0088?format={format}', headers=key(app, access='read', max_tlp='GREEN')
    )
    assert response.status_code == 200, response.text
    if format == 'pdf':
        pdf = PdfReader(BytesIO(response.content))
        content = '\n'.join(page.extract_text() for page in pdf.pages)
        assert all('TLP:GREEN' in page.extract_text() for page in pdf.pages)
    else:
        content = response.text
    assert 'No direct techniques are mapped' in content
    assert 'Software-derived' in content
    assert 'S0002' in content
    assert 'Mimikatz' in content
    assert visible in content
    assert hidden not in content
    assert 'HIDDEN-QUERY-EVIDENCE' not in content
    assert 'DO-NOT-COPY' not in content
    if format == 'json':
        guide = response.json()
        assert guide['summary'].startswith(EMPTY_CATALOG)
        assert guide['tlp'] == 'GREEN'
        assert guide['schema_version'] == 'insight-hunt-guide-2'
        assert not any(section['queries'] for section in guide['sections'])
        assert guide['hunts']
        assert not any(hunt['detections'] for hunt in guide['hunts'])
        assert guide['techniques'][0]['id'] == 'T1059.008'
        assert guide['techniques'][0]['report_ids'] == [visible]
        assert guide['techniques'][0]['software_ids'] == []
        assert any(item['software_ids'] == ['S0002'] for item in guide['techniques'])
    with app.state.session_factory() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')).one()
        assert event.actor.startswith('api-key:')
        assert event.detail == f'actor; {format}; TLP:GREEN'
