"""Precision and freshness pass through real guide middleware, exports and review preconditions."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader

from insight import services
from insight.hunt_guide import HuntGuide
from insight.models import Document
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


def _plant(app: FastAPI) -> tuple[str, str]:
    public = ingest(
        app,
        'Public precision source',
        'SOURCE-ONLY phrase.\nUnrelated IPs\n8.8.4.4\nIndicators of compromise\n9.9.9.9\n'
        '203.0.113.77\nhttps://learn.microsoft.com/research',
        'CLEAR',
        accept=True,
    )
    hidden = ingest(app, 'HIDDEN excluded source', 'Unrelated IPs:\n9.9.9.9', 'AMBER', accept=True)
    with app.state.session_factory.begin() as db:
        doc = db.get(Document, public)
        assert doc is not None
        doc.created_at = (datetime.now(UTC) - timedelta(days=60)).isoformat()
        for identifier in (public, hidden):
            services.link_report(db, 'G0016', ActorLinkInput(document_id=identifier))
    return public, hidden


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_hunt_downloads_keep_eligible_metadata_and_exclude_source_context(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: an accepted source exclusion or reference URL must not become a hunt indicator."""
    public, hidden = _plant(app)
    response = client.get(f'/api/hunt-guides/actor/G0016?format={format}', headers=key(app, max_tlp='CLEAR'))
    assert response.status_code == 200, response.text
    content = ' '.join(
        (
            response.text
            if format != 'pdf'
            else '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        )
        .replace('\\[', '[')
        .replace('\\]', ']')
        .split()
    )
    assert public in content
    for forbidden in ('SOURCE-ONLY', 'HIDDEN', hidden, '8.8.4.4', '8[.]8[.]4[.]4', '203.0.113.77'):
        assert forbidden not in content
    assert '9.9.9.9' in content if format == 'json' else '9[.]9[.]9[.]9' in content
    assert 'Activity window: unknown' in content
    assert 'half-life: 30 days' in content
    assert 'Retro-hunt only' in content
    assert 'dates added' in content
    assert response.headers['cache-control'] == 'no-store'


@pytest.mark.parametrize('format', ['json', 'csv'])
def test_legacy_sweep_exports_add_metadata_without_renaming_existing_fields(
    app: FastAPI, client: TestClient, format: str
) -> None:
    public, hidden = _plant(app)
    response = client.get(f'/api/actors/G0016/sweep?format={format}', headers=key(app, max_tlp='CLEAR'))
    assert response.status_code == 200, response.text
    if format == 'json':
        payload = response.json()
        assert payload['format'] == 'insight-sweep-v1'
        [indicator] = payload['indicators']
        assert indicator['observed_first_seen'] is indicator['observed_last_seen'] is None
        assert indicator['age_weight'] == 0.25
        assert indicator['reports'] == [public]
    else:
        reader = csv.DictReader(io.StringIO(response.text.split('\n', 1)[1]))
        assert reader.fieldnames is not None
        assert reader.fieldnames[:9] == [
            'kind',
            'value',
            'verdict',
            'verdict_until',
            'first_seen',
            'last_seen',
            'via',
            'tlp',
            'reports',
        ]
        [indicator] = list(reader)
        assert indicator['observed_first_seen'] == indicator['observed_last_seen'] == ''
        assert indicator['age_weight'] == '0.25'
    assert indicator['value'] == '9.9.9.9'
    assert indicator['date_basis'] == 'report_added'
    assert indicator['recommended_use'] == 'retro_hunt_only'
    assert hidden not in response.text


def test_changed_source_age_policy_requires_current_hash_without_second_churn(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: new daily freshness facts must join the existing download precondition."""
    public, _ = _plant(app)
    current = datetime(2026, 12, 12, 12, tzinfo=UTC)
    with app.state.session_factory.begin() as db:
        doc = db.get(Document, public)
        assert doc is not None
        doc.created_at = (current - timedelta(days=29)).isoformat()
    real = services.hunt_guide

    def timed(*args: Any, **kwargs: Any) -> HuntGuide:
        return real(*args, **{**kwargs, 'now': current})

    monkeypatch.setattr(services, 'hunt_guide', timed)
    headers = key(app, max_tlp='CLEAR')
    path = '/api/hunt-guides/actor/G0016'
    preview = client.get(path, headers=headers)
    assert preview.status_code == 200
    digest = preview.json()['content_hash']
    current += timedelta(seconds=30)
    same = client.get(path, params={'format': 'md', 'expected_hash': digest}, headers=headers)
    assert same.status_code == 200
    current += timedelta(days=1)
    changed = client.get(path, params={'format': 'md', 'expected_hash': digest}, headers=headers)
    assert changed.status_code == 409
    assert changed.json()['detail']['current_hash'] != digest
    assert changed.headers['cache-control'] == 'no-store'
    assert '9.9.9.9' not in changed.text


def test_hunt_v1_field_shapes_remain_compatible(app: FastAPI, client: TestClient) -> None:
    _plant(app)
    response = client.get('/api/hunt-guides/actor/G0016?version=1', headers=key(app, max_tlp='CLEAR'))
    assert response.status_code == 200
    payload = response.json()
    assert payload['schema_version'] == 'insight-hunt-guide-1'
    assert 'hunts' not in payload
    assert all(
        set(section) == {'title', 'lines', 'queries', 'reference_urls', 'code_identifiers'}
        for section in payload['sections']
    )
    assert 'Activity window: unknown' in response.text


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_long_indicator_values_cannot_discard_mandatory_age_and_use_guidance(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: clipping a long URL at the line cap silently removed its retro-hunt-only warning."""
    value = 'https://long-r22.net/' + 'a' * 1_300
    identifier = ingest(app, 'Long indicator source', value, 'CLEAR', accept=True)
    with app.state.session_factory.begin() as db:
        doc = db.get(Document, identifier)
        assert doc is not None
        doc.created_at = (datetime.now(UTC) - timedelta(days=90)).isoformat()
        services.link_report(db, 'G0016', ActorLinkInput(document_id=identifier))
    response = client.get(f'/api/hunt-guides/actor/G0016?format={format}', headers=key(app, max_tlp='CLEAR'))
    assert response.status_code == 200, response.text
    if format == 'json':
        section = next(
            section
            for section in response.json()['sections']
            if section['title'] == 'Reviewed indicators to check'
        )
        [content] = [line for line in section['lines'] if line.startswith('url:')]
        assert len(content) <= 1_200
    else:
        content = (
            response.text
            if format == 'md'
            else ' '.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        )
        content = ' '.join(content.split())
    assert 'value too long for this guide; open source report' in content
    assert 'Activity window: unknown' in content
    assert 'Age weight: 0.353553; half-life: 60 days' in content
    assert 'Retro-hunt only' in content
    assert 'a' * 1_000 not in content
