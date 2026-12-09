"""Default MFA and the admin-only start-up check through the real request boundary."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from tests.conftest import PASSWORD, SECRET, csrf_from

from insight import services, totp
from insight.config import Settings
from insight.main import create_app
from insight.schemas import DocumentInput


def test_default_password_sign_in_fails_closed_until_paired(database_url: str) -> None:
    """Regression: an omitted INSIGHT_MFA previously allowed a password-only session."""
    settings = Settings.from_env(
        {
            'INSIGHT_PASSWORD': PASSWORD,
            'INSIGHT_SESSION_SECRET': SECRET,
            'INSIGHT_DATABASE_URL': database_url,
            'INSIGHT_RUN_JOBS': 'off',
        }
    )
    app = create_app(settings, with_ui=False)
    with TestClient(app, base_url='http://localhost') as client:
        page = client.get('/login')
        assert 'Authentication code' in page.text
        response = client.post('/login', data={'password': PASSWORD, 'csrf_token': csrf_from(page.text)})
        assert response.status_code == 503
        assert client.get('/api/stats').status_code == 401


def test_default_mfa_requires_both_factors_and_refuses_replayed_codes(settings: Settings) -> None:
    protected = dataclasses.replace(
        settings,
        mfa=Settings.from_env(
            {
                'INSIGHT_PASSWORD': PASSWORD,
                'INSIGHT_SESSION_SECRET': SECRET,
                'INSIGHT_DATABASE_URL': 'sqlite://',
            }
        ).mfa,
    )
    app = create_app(protected, with_ui=False)
    secret, step = totp.generate_secret(), totp.time_step()
    with app.state.session_factory.begin() as db:
        services.set_actor(db, 'cli')
        services.pair_mfa(db, secret, step - 1, session_secret=SECRET)
    with TestClient(app, follow_redirects=False) as client:
        csrf = csrf_from(client.get('/login').text)
        data = {'password': PASSWORD, 'csrf_token': csrf}
        assert client.post('/login', data=data).status_code == 401
        data['otp'] = totp.code_at(secret, step)
        assert client.post('/login', data=data).status_code == 303
        assert client.get('/api/session').status_code == 200
    with TestClient(app, follow_redirects=False) as other:
        data['csrf_token'] = csrf_from(other.get('/login').text)
        assert other.post('/login', data=data).status_code == 401
        assert other.get('/api/session').status_code == 401


@pytest.mark.parametrize(('role', 'status'), [('admin', 200), ('analyst', 403), ('viewer', 403), (None, 401)])
def test_self_check_needs_a_current_admin_session(
    app: FastAPI, client: TestClient, person: Callable[..., str], role: str | None, status: int
) -> None:
    if role is not None:
        person(app, client, role)
    response = client.get('/settings/self-check')
    assert response.status_code == status


def test_self_check_names_every_gap_and_help_link_without_intelligence_or_secrets(
    app: FastAPI, authed: TestClient
) -> None:
    with app.state.session_factory.begin() as db:
        services.ingest(
            db,
            DocumentInput(
                title='Private marker', body='Never on settings', source_name='Synthetic', tlp='AMBER'
            ),
        )
    response = authed.get('/settings/self-check')
    assert response.status_code == 200
    for gap in app.state.settings.hardening_gaps():
        assert gap in response.text
    assert response.text.count('rel="noopener noreferrer"') == len(app.state.settings.hardening_gaps())
    assert 'Private marker' not in response.text
    assert PASSWORD not in response.text
    assert SECRET not in response.text
    assert response.headers['cache-control'] == 'no-store'


@pytest.mark.parametrize('access', ['read', 'read-feedback', 'read-write'])
def test_every_api_key_is_refused_the_self_check(app: FastAPI, client: TestClient, access: str) -> None:
    with app.state.session_factory.begin() as db:
        _, token = services.create_api_key(db, name='synthetic', access=access)
    response = client.get('/settings/self-check', headers={'Authorization': f'Bearer {token}'})
    assert response.status_code == 403


def test_public_visitors_cannot_read_the_self_check(settings: Settings) -> None:
    app = create_app(dataclasses.replace(settings, public_view=True, max_tlp='CLEAR'), with_ui=False)
    with TestClient(app) as client:
        assert client.get('/settings/self-check').status_code == 401
