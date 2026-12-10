"""Sector ranking projections retain source scope through the authenticated export routes."""

from __future__ import annotations

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader

from insight import services
from insight.schemas import IndustryClaimInput

from .test_threat_guides_api import key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_telecom_rank_and_sector_counts_survive_exports_with_restricted_removal_hidden(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: the key ceiling applies to both the new prevalence fields and group ordering."""
    with app.state.session_factory.begin() as db:
        services.record_industry_claim(
            db,
            'G1045',
            IndustryClaimInput(
                industry='telecommunications', decision='removed', reason='PRIVATE ranking note', tlp='AMBER'
            ),
        )
    for ceiling, total in (('GREEN', 26), ('AMBER', 25)):
        response = client.get(
            f'/api/hunt-guides/industry/telecommunications?format={format}',
            headers=key(app, access='read', max_tlp=ceiling),
        )
        assert response.status_code == 200, response.text
        content = (
            '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
            if format == 'pdf'
            else response.text
        )
        normalized = ' '.join(content.split()).replace('\\', '')
        assert f'all {total} distinct catalog groups' in normalized
        assert 'PRIVATE ranking note' not in normalized
        assert ('Salt Typhoon (G1045)' in normalized) == (ceiling == 'GREEN')
        if format == 'json':
            guide = response.json()
            assert guide['tlp'] == ('CLEAR' if ceiling == 'GREEN' else 'AMBER')
            assert all(item['sector_group_total'] == total for item in guide['techniques'])
            assert all(0 <= item['sector_groups'] <= total for item in guide['techniques'])
        else:
            assert response.headers['cache-control'] == 'no-store'
            assert (
                f'filename="hunt-guide-industry-telecommunications.{format}"'
                in response.headers['content-disposition']
            )
    assert client.get('/api/hunt-guides/industry/telecommunications').status_code == 401


def test_nonindustry_json_keeps_sector_counts_unknown(app: FastAPI, client: TestClient) -> None:
    response = client.get('/api/hunt-guides/actor/G0016', headers=key(app, access='read', max_tlp='GREEN'))
    assert response.status_code == 200
    techniques = response.json()['techniques']
    assert techniques
    assert all(item['sector_groups'] is None and item['sector_group_total'] is None for item in techniques)
