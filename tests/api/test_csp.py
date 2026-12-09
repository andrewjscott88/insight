"""CSP uses real middleware, bounded public reports, and no new authority over intelligence."""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from tests.api.test_auth import PROTECTED

from insight.config import Settings
from insight.csp import CSP_REPORT_BYTES, parse_csp
from insight.main import create_app
from insight.models import AuditEvent
from insight.ratelimit import RateLimiter

REPORT = {'csp-report': {'effective-directive': 'script-src-elem', 'blocked-uri': 'inline'}}
REPORT_HEADERS = {'Content-Type': 'application/csp-report'}


def events(app: FastAPI) -> list[AuditEvent]:
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'security.csp')))


@pytest.mark.parametrize('path', ['/login', '/api/documents', '/static/app.css', '/health', '/missing'])
@pytest.mark.parametrize('mode', ['report', 'enforce'])
def test_browser_policy_on_html_api_static_and_errors(settings: Settings, path: str, mode: str) -> None:
    """Regression: the deprecated report-uri advertisement caused ZAP's strict CSP notice gate to fail."""
    app = create_app(dataclasses.replace(settings, csp=parse_csp(mode)), with_ui=False)
    with TestClient(app) as client:
        response = client.get(path)
    name = 'Content-Security-Policy' + ('-Report-Only' if mode == 'report' else '')
    policy = response.headers[name]
    for required in (
        "default-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "script-src-attr 'none'",
        "style-src-attr 'none'",
        'report-to insight-csp',
    ):
        assert required in policy
    assert 'unsafe-inline' not in policy
    assert 'unsafe-eval' not in policy
    assert 'report-uri' not in policy
    assert response.headers['Cross-Origin-Opener-Policy'] == 'same-origin'
    assert response.headers['Cross-Origin-Resource-Policy'] == 'same-origin'
    assert 'camera=()' in response.headers['Permissions-Policy']
    assert response.headers['Reporting-Endpoints'] == 'insight-csp="/csp-report"'


@pytest.mark.parametrize('mode', ['report', 'enforce'])
def test_advertised_reporting_endpoint_accepts_anonymous_modern_reports(
    settings: Settings, mode: str
) -> None:
    app = create_app(dataclasses.replace(settings, csp=parse_csp(mode)), with_ui=False)
    with TestClient(app) as client:
        headers = client.get('/login').headers
        policy_header = 'Content-Security-Policy' + ('-Report-Only' if mode == 'report' else '')
        group, _, quoted_endpoint = headers['Reporting-Endpoints'].partition('=')
        assert f'report-to {group}' in headers[policy_header].split('; ')
        endpoint = json.loads(quoted_endpoint)
        assert endpoint == '/csp-report'
        response = client.post(
            endpoint,
            json=[
                {
                    'type': 'csp-violation',
                    'body': {
                        'effectiveDirective': 'script-src-elem',
                        'blockedURL': 'inline',
                        'disposition': mode,
                        'statusCode': 200,
                        'originalPolicy': 'private-policy-value',
                        'documentURL': 'https://example.org/private-report',
                    },
                }
            ],
            headers={'Content-Type': 'application/reports+json'},
        )
        assert response.status_code == 204
        assert response.content == b''
        assert 'set-cookie' not in response.headers
        assert client.get('/api/documents').status_code == 401
        assert client.post('/api/documents', json={}).status_code == 401
    [event] = events(app)
    assert event.actor == 'public:csp-report'
    assert event.object_id == 'browser-policy'
    assert json.loads(event.detail) == {
        'directive': 'script-src-elem',
        'blocked_type': 'inline',
        'disposition': mode,
        'status': 200,
        'verified': False,
    }


def test_report_mode_is_default_and_nonces_change_for_each_response(client: TestClient) -> None:
    headers = [client.get('/login').headers for _ in range(2)]
    policies = [h['Content-Security-Policy-Report-Only'] for h in headers]
    nonces = [re.findall(r"'nonce-([A-Za-z0-9_-]{43})'", p) for p in policies]
    assert all(len(n) == 2 and len(set(n)) == 1 for n in nonces)
    assert nonces[0] != nonces[1]
    assert all('Content-Security-Policy' not in h for h in headers)


@pytest.mark.parametrize('value', ['off', 'false', 'disabled', 'enfroce', '0'])
def test_invalid_csp_setting_fails_closed(value: str) -> None:
    with pytest.raises(RuntimeError, match='INSIGHT_CSP'):
        parse_csp(value)


@pytest.mark.parametrize('mode', ['', ' REPORT ', 'Enforce'])
def test_csp_setting_is_read_from_environment(settings: Settings, mode: str) -> None:
    configured = Settings.from_env(
        {
            'INSIGHT_PASSWORD': settings.password,
            'INSIGHT_SESSION_SECRET': settings.session_secret,
            'INSIGHT_DATABASE_URL': settings.database_url,
            'INSIGHT_CSP': mode,
        }
    )
    assert configured.csp == parse_csp(mode)


def test_early_boundary_refusals_keep_browser_headers(client: TestClient) -> None:
    """Regression: origin and oversized-body refusals bypassed all response security headers."""
    responses = [
        client.get('/health', headers={'Host': 'evil.example'}),
        client.post('/api/demo', headers={'Origin': 'https://evil.example'}),
        client.post('/csp-report', content=b'x' * (CSP_REPORT_BYTES + 1), headers=REPORT_HEADERS),
    ]
    assert [r.status_code for r in responses] == [400, 403, 413]
    assert all('Content-Security-Policy-Report-Only' in r.headers for r in responses)


def test_anonymous_report_audits_only_a_fixed_non_sensitive_summary(app: FastAPI, client: TestClient) -> None:
    payload = {
        'csp-report': {
            'document-uri': 'https://example.org/report/private?secret=not-for-audit',
            'referrer': 'https://example.org/private',
            'blocked-uri': 'https://secret.example/private',
            'source-file': 'https://example.org/private.js',
            'script-sample': 'secret-source-code',
            'original-policy': "script-src 'nonce-secret-nonce'",
            'effective-directive': 'script-src-elem',
            'status-code': 200,
            'disposition': 'enforce',
        }
    }
    response = client.post('/csp-report', json=payload, headers=REPORT_HEADERS)
    assert response.status_code == 204
    assert response.content == b''
    assert 'set-cookie' not in response.headers
    [event] = events(app)
    assert event.actor == 'public:csp-report'
    assert event.object_id == 'browser-policy'
    assert json.loads(event.detail) == {
        'directive': 'script-src-elem',
        'blocked_type': 'url-or-other',
        'disposition': 'enforce',
        'status': 200,
        'verified': False,
    }
    assert 'secret' not in event.detail
    assert 'private' not in event.detail


def test_reporting_api_format_and_authenticated_actor(app: FastAPI, authed: TestClient) -> None:
    payload = [
        {
            'type': 'csp-violation',
            'age': 0,
            'url': 'https://example.org/',
            'body': {
                'effectiveDirective': 'script-src',
                'blockedURL': 'eval',
                'statusCode': 200,
            },
        }
    ]
    assert (
        authed.post(
            '/csp-report',
            json=payload,
            headers={
                'Content-Type': 'application/reports+json',
            },
        ).status_code
        == 204
    )
    [event] = events(app)
    assert event.actor == 'operator'
    assert json.loads(event.detail)['blocked_type'] == 'eval'


@pytest.mark.parametrize(
    'payload',
    [
        {'csp-report': {}},
        {'csp-report': {'effective-directive': ' '}},
        {'action': 'document.delete', **REPORT},
        {'csp-report': {'actor': 'operator'}},
        {'csp-report': {'status-code': '200'}},
        {'csp-report': {'status-code': True}},
        {'csp-report': {'disposition': 'off'}},
        {'csp-report': {'script-sample': 'x' * 1025}},
        {'csp-report': {'effective-directive': ['script-src']}},
        [],
        None,
    ],
)
def test_invalid_report_writes_nothing(app: FastAPI, client: TestClient, payload: Any) -> None:
    response = client.post('/csp-report', json=payload, headers=REPORT_HEADERS)
    assert response.status_code == 400
    assert events(app) == []


def test_modern_reports_accept_nullable_fields_and_charge_each_record(
    app: FastAPI, client: TestClient
) -> None:
    app.state.csp_report_limiter = RateLimiter(clock=lambda: 0.0)
    report = {
        'type': 'csp-violation',
        'body': {
            'effectiveDirective': 'script-src',
            'sourceFile': None,
            'referrer': None,
            'blockedURL': None,
            'sample': None,
            'lineNumber': None,
            'columnNumber': None,
        },
    }
    headers = {'Content-Type': 'application/reports+json'}
    assert client.post('/csp-report', json=[report] * 8, headers=headers).status_code == 204
    assert len(events(app)) == 8
    # Eight accepted records leave two tokens. Refusing a larger batch writes no partial summary.
    assert client.post('/csp-report', json=[report] * 3, headers=headers).status_code == 429
    assert len(events(app)) == 8
    assert client.post('/csp-report', json=[report], headers=headers).status_code == 204
    assert len(events(app)) == 9
    assert client.post('/csp-report', json=[report], headers=headers).status_code == 429


@pytest.mark.parametrize('count', [0, 9])
def test_modern_batch_size_is_bounded(app: FastAPI, client: TestClient, count: int) -> None:
    report = {'type': 'csp-violation', 'body': {'effectiveDirective': 'script-src'}}
    response = client.post(
        '/csp-report', json=[report] * count, headers={'Content-Type': 'application/reports+json'}
    )
    assert response.status_code == 400
    assert events(app) == []


def test_reports_cannot_open_any_existing_route(client: TestClient) -> None:
    assert client.post('/csp-report', json=REPORT, headers=REPORT_HEADERS).status_code == 204
    for method, path in PROTECTED:
        assert client.request(method, path).status_code == 401, (method, path)
    for path in ('/csp-report/anything', '/csp-report/api/documents'):
        assert client.post(path, json=REPORT, headers=REPORT_HEADERS).status_code == 404


def test_report_size_cap_covers_chunked_bodies_and_signed_in_callers(
    app: FastAPI,
    authed: TestClient,
) -> None:
    def chunks() -> Iterator[bytes]:
        yield b' ' * CSP_REPORT_BYTES
        yield b'x'

    response = authed.post('/csp-report', content=chunks(), headers=REPORT_HEADERS)
    assert response.status_code == 413
    assert events(app) == []


def test_report_rate_limits_are_separate_and_refill(app: FastAPI, client: TestClient) -> None:
    clock = [0.0]
    app.state.csp_report_limiter = RateLimiter(clock=lambda: clock[0])
    assert [
        client.post('/csp-report', json=REPORT, headers=REPORT_HEADERS).status_code for _ in range(11)
    ] == [204] * 10 + [429]
    assert len(events(app)) == 10
    assert client.get('/health').status_code == 200
    clock[0] = 61
    assert client.post('/csp-report', json=REPORT, headers=REPORT_HEADERS).status_code == 204


def test_global_report_budget_bounds_rotating_source_addresses(app: FastAPI) -> None:
    app.state.csp_report_limiter = RateLimiter(clock=lambda: 0.0)
    for number in range(101):
        with TestClient(app, client=(f'192.0.2.{number + 1}', 2345)) as client:
            response = client.post('/csp-report', json=REPORT, headers=REPORT_HEADERS)
            assert response.status_code == (204 if number < 100 else 429)
    assert len(events(app)) == 100


def test_public_report_rejects_other_media_and_foreign_origins(app: FastAPI, client: TestClient) -> None:
    assert client.post('/csp-report', json=REPORT).status_code == 415
    assert (
        client.post(
            '/csp-report',
            json=REPORT,
            headers={
                **REPORT_HEADERS,
                'Origin': 'https://evil.example',
            },
        ).status_code
        == 403
    )
    assert client.get('/csp-report').status_code == 405
    assert events(app) == []
