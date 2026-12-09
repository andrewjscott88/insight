"""Every scope across the real REST, TAXII and MCP boundaries; source restrictions and TLP stay in force."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import key_scopes, services
from insight.config import Settings
from insight.main import create_app
from insight.mcp import PROTOCOL_VERSION
from insight.schemas import DocumentInput
from insight.web.key_permissions import KEY_SCOPE_MATRIX
from insight.web.route_permissions import ROUTE_PERMISSIONS


def issue(
    app: FastAPI, scopes: list[str], *, max_tlp: str | None = None, networks: tuple[str, ...] = ()
) -> dict[str, str]:
    with app.state.session_factory.begin() as db:
        _, token = services.create_api_key(
            db, name='Scoped fixture', scopes=scopes, max_tlp=max_tlp, source_networks=networks
        )
    return {'Authorization': f'Bearer {token}'}


@pytest.mark.parametrize('scope', key_scopes.SCOPES)
def test_each_scope_against_every_route(
    app: FastAPI, client: TestClient, scope: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_sync(*_args: object, **_kwargs: object) -> list[object]:
        return []

    monkeypatch.setattr('insight.web.routes.sources.sync_all', no_sync)
    headers = issue(app, [scope])
    for method, template in ROUTE_PERMISSIONS:
        path = re.sub(r'\{[^}]+\}', 'missing', template)
        response = client.request(method, path, headers=headers)
        expected = scope in KEY_SCOPE_MATRIX[(method, template)]
        if expected:
            assert response.status_code not in (401, 403), (scope, method, template, response.text)
        else:
            assert response.status_code == 403, (scope, method, template, response.text)


@pytest.mark.parametrize('scope', key_scopes.SCOPES)
def test_mcp_transport_requires_its_own_read_scope(app: FastAPI, client: TestClient, scope: str) -> None:
    headers = {
        **issue(app, [scope]),
        'Accept': 'application/json, text/event-stream',
        'MCP-Protocol-Version': PROTOCOL_VERSION,
    }
    response = client.post('/mcp', headers=headers, json={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert response.status_code == (200 if scope == 'mcp' else 403)


def test_read_blocklist_does_not_grant_report_or_taxii_access(app: FastAPI, client: TestClient) -> None:
    headers = issue(app, ['read-blocklist'])
    assert client.get('/api/iocs/blocklist?kind=ip', headers=headers).status_code == 200
    assert client.get('/api/documents', headers=headers).status_code == 403
    assert client.get('/taxii2/', headers=headers).status_code == 403


def test_source_restriction_cannot_be_forged_in_forwarded_headers(settings: Settings) -> None:
    app = create_app(replace(settings, trusted_proxies=('10.0.0.2',)), with_ui=False)
    headers = issue(app, ['read-intel'], networks=('192.0.2.0/24',))
    forged = {**headers, 'X-Forwarded-For': '192.0.2.7', 'Forwarded': 'for=192.0.2.7'}
    with TestClient(app, client=('198.51.100.1', 40000)) as client:
        response = client.get('/api/stats', headers=forged)
        assert response.status_code == 401
        assert response.json() == {'detail': 'Invalid or expired API key'}
    with TestClient(app, client=('10.0.0.2', 40000)) as trusted:
        assert trusted.get('/api/stats', headers=forged).status_code == 200
        # A forged first hop does not hide the last untrusted address appended by the trusted proxy.
        refused = {**headers, 'X-Forwarded-For': '192.0.2.7, 198.51.100.1'}
        assert trusted.get('/api/stats', headers=refused).status_code == 401


@pytest.mark.parametrize('scope', ['read-intel', 'taxii', 'mcp', 'read-feedback', 'admin'])
def test_green_scope_cannot_disclose_amber_intelligence(app: FastAPI, client: TestClient, scope: str) -> None:
    with app.state.session_factory.begin() as db:
        hidden, _ = services.ingest(
            db,
            DocumentInput(
                title='Amber unique sentinel', body='203.0.113.77', source_name='Private fixture', tlp='AMBER'
            ),
        )
        hidden_id = hidden.id
    headers = issue(app, [scope], max_tlp='GREEN')
    routes = [
        '/api/documents',
        f'/api/documents/{hidden_id}',
        '/taxii2/insight/collections/reports/objects/',
        '/api/audit',
        '/api/sightings',
    ]
    for route in routes:
        response = client.get(route, headers=headers)
        assert 'Amber unique sentinel' not in response.text
        assert '203.0.113.77' not in response.text
    if scope == 'read-intel':
        assert client.get(f'/api/documents/{hidden_id}', headers=headers).status_code == 404
        assert client.get('/api/documents/missing', headers=headers).status_code == 404
    mcp = client.post(
        '/mcp',
        headers={
            **headers,
            'Accept': 'application/json, text/event-stream',
            'MCP-Protocol-Version': PROTOCOL_VERSION,
        },
        json={
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'search_reports', 'arguments': {'q': 'Amber unique sentinel'}},
        },
    )
    assert 'Private fixture' not in mcp.text


def test_write_sightings_is_separate_from_reads_and_all_other_writes(
    app: FastAPI, client: TestClient
) -> None:
    with app.state.session_factory.begin() as db:
        services.ingest(
            db, DocumentInput(title='Known', body='203.0.113.40', source_name='Test', tlp='GREEN')
        )
        services.ingest(
            db, DocumentInput(title='Hidden', body='203.0.113.41', source_name='Test', tlp='AMBER')
        )
    headers = issue(app, ['write-sightings'], max_tlp='GREEN')
    body = {'value': '203.0.113.40', 'first_seen': datetime.now(UTC).isoformat(), 'tlp': 'GREEN'}
    assert client.post('/api/sightings', headers=headers, json=body).status_code == 201
    assert (
        client.post('/api/sightings', headers=headers, json={**body, 'value': '203.0.113.41'}).status_code
        == 404
    )
    assert client.post('/api/sightings', headers=headers, json={**body, 'tlp': 'AMBER'}).status_code == 403
    assert client.get('/api/sightings', headers=headers).status_code == 403
    assert client.get('/api/documents', headers=headers).status_code == 403
    assert client.post('/api/rfis', headers=headers, json={'question': 'Q?'}).status_code == 403
    assert client.delete('/api/sightings/missing', headers=headers).status_code == 403


def test_unrelated_key_keeps_its_rate_budget_and_access_on_revocation(
    app: FastAPI, client: TestClient
) -> None:
    first = issue(app, ['read-intel'])
    second = issue(app, ['read-intel'])
    first_id = first['Authorization'].split('_')[1]
    assert client.get('/api/stats', headers=first).headers['ratelimit'].startswith('"read";r=299;')
    assert client.get('/api/stats', headers=second).headers['ratelimit'].startswith('"read";r=299;')
    with app.state.session_factory.begin() as db:
        services.revoke_api_key(db, first_id)
    assert client.get('/api/stats', headers=first).status_code == 401
    assert client.get('/api/stats', headers=second).status_code == 200
