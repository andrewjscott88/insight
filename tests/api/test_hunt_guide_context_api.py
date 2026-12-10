"""Catalog context travels through real authentication and each existing guide export."""

from __future__ import annotations

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import select

from insight import services
from insight.industries import BY_KEY
from insight.models import AuditEvent
from insight.schemas import IndustryClaimInput
from insight.threat_library import library

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize(('kind', 'ref'), [('actor', 'G0016'), ('software', 'S0154')])
@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_sourced_catalog_context_is_present_in_all_authorized_formats(
    app: FastAPI, client: TestClient, kind: str, ref: str, format: str
) -> None:
    """Regression: descriptions already loaded in the catalog disappeared from guide JSON and downloads."""
    reader = key(app, access='read', max_tlp='CLEAR')
    response = client.get(f'/api/hunt-guides/{kind}/{ref}?format={format}', headers=reader)
    assert response.status_code == 200, response.text
    content = (
        '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        if format == 'pdf'
        else response.text
    )
    normalized = ' '.join(content.split())
    assert f'Source id: attack:{ref}.' in normalized
    assert 'Catalog description:' in normalized
    if kind == 'actor':
        assert 'APT29 is threat group that has been attributed' in normalized
        assert 'Catalog sector claims (MITRE ATT&CK)' in normalized.replace('\\', '').replace('&amp;', '&')
        assert 'Catalog linked software:' in normalized
        assert 'Catalog record updated:' in normalized
        assert '(record date)' in normalized.replace('\\', '')
    else:
        assert 'Cobalt Strike is a commercial, full-featured, remote access tool' in normalized
        assert 'Software first seen: unknown; last seen: unknown.' in normalized
        assert 'Catalog group uses link:' in normalized
    if format == 'json':
        assert response.json()['tlp'] == 'CLEAR'
        why = next(s for s in response.json()['sections'] if s['title'] == 'Why this hunt matters')
        assert all(line.startswith('Source id: ') for line in why['lines'])
    else:
        assert response.headers['cache-control'] == 'no-store'
    with app.state.session_factory() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')).one()
        assert event.actor.startswith('api-key:')
        assert event.object_id == ref
        assert event.detail == f'{kind}; {format}; TLP:CLEAR'


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_restricted_sector_correction_does_not_change_lower_scope_context(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: even an exclusion is restricted metadata; the full guide retains its effective label."""
    group = next(group for group in library().groups.values() if group.claims_for('healthcare'))
    report_id = ingest(app, 'Sector correction reference', 'PUBLISHER-CONTEXT-BODY', 'AMBER')
    with app.state.session_factory.begin() as db:
        correction = services.record_industry_claim(
            db,
            group.id,
            IndustryClaimInput(
                industry='healthcare',
                decision='removed',
                document_id=report_id,
                reason='PRIVATE-CONTEXT-REASON',
                tlp='CLEAR',
            ),
        )
        correction_id = correction.id
    for ceiling in ('CLEAR', 'AMBER'):
        response = client.get(
            f'/api/hunt-guides/actor/{group.id}?format={format}',
            headers=key(app, access='read', max_tlp=ceiling),
        )
        assert response.status_code == 200, response.text
        content = (
            '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
            if format == 'pdf'
            else response.text
        )
        assert 'PUBLISHER-CONTEXT-BODY' not in content
        assert 'PRIVATE-CONTEXT-REASON' not in content
        if ceiling == 'CLEAR':
            assert correction_id not in content
            assert report_id not in content
            assert 'Sector mapping excluded:' not in content
        else:
            assert f'industry-claim:{correction_id}' in content
            assert f'report:{report_id}' in content
            assert f'Sector mapping excluded: {BY_KEY["healthcare"].name}.' in ' '.join(content.split())
        if format == 'json':
            assert response.json()['tlp'] == ceiling
            lines = next(
                s['lines'] for s in response.json()['sections'] if s['title'] == 'Why this hunt matters'
            )
            sector_lines = '\n'.join(line for line in lines if 'Catalog sector claims' in line)
            assert (BY_KEY['healthcare'].name in sector_lines) is (ceiling == 'CLEAR')
        elif format == 'pdf':
            assert all(
                f'TLP:{ceiling}' in page.extract_text() for page in PdfReader(BytesIO(response.content)).pages
            )
        else:
            assert f'TLP:{ceiling}' in content
