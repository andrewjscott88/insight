"""RM-04: the actual bind, each security flag, and the compiled image mode fail closed."""

from __future__ import annotations

import dataclasses
import logging
import os
from itertools import product

import pytest
from fastapi import FastAPI
from tests.oidc_fixtures import oidc_env

from insight import cli, config
from insight._listener import current_bind
from insight.config import Settings, loopback_bind
from insight.hardening import hardening_checks
from insight.main import create_app
from insight.oidc_settings import OidcSettings

GOOD = {
    'INSIGHT_PASSWORD': 'synthetic-test-password',
    'INSIGHT_SESSION_SECRET': 'synthetic-test-session-secret-which-is-long',
    'INSIGHT_DATABASE_URL': 'sqlite://',
}
BINDS = {
    '127.0.0.1': True,
    '127.21.4.8': True,
    '::1': True,
    '::ffff:127.0.0.1': True,
    'localhost': False,
    'LOCALHOST': False,
    '0.0.0.0': False,
    '::': False,
    '192.0.2.11': False,
    '2001:db8::11': False,
    'insight.example.org': False,
    '': False,
}


@pytest.mark.parametrize('bind', BINDS)
@pytest.mark.parametrize(
    ('hardened', 'mfa', 'cookies', 'dev', 'release'), list(product(('', 'on', 'off'), repeat=5))
)
def test_every_bind_and_flag_combination(
    monkeypatch: pytest.MonkeyPatch, bind: str, hardened: str, mfa: str, cookies: str, dev: str, release: str
) -> None:
    """Regression: non-loopback binds and release images previously admitted open development access."""
    # Empty/on/off are meaningful for MFA, hardening and dev access. The image marker is a boolean.
    monkeypatch.setattr(config, 'RELEASE_IMAGE', release == 'on')
    env = {
        **GOOD,
        'INSIGHT_REQUIRE_HARDENED': hardened,
        'INSIGHT_MFA': mfa,
        'INSIGHT_SECURE_COOKIES': '1' if cookies == 'on' else '0',
        'INSIGHT_DEV_NO_AUTH': dev,
    }
    local = BINDS[bind]
    required = hardened == 'on' or (hardened == '' and not local)
    otp = mfa != 'off'
    open_access = dev == 'on'
    refused = (open_access and (release == 'on' or not local or otp)) or (
        required and (cookies != 'on' or not otp or open_access)
    )
    if refused:
        with pytest.raises(RuntimeError):
            Settings.from_env(env, bind_host=bind)
    else:
        settings = Settings.from_env(env, bind_host=bind)
        assert settings.hardening_required is required
        assert settings.mfa is otp
        assert settings.dev_no_auth is open_access
        assert settings.bind_host == bind
    assert loopback_bind(bind) is local


def test_password_mfa_defaults_on_in_environment_and_direct_construction() -> None:
    assert Settings.from_env(GOOD).mfa
    assert Settings(database_url='sqlite://', password='test', session_secret='test').mfa


def test_actual_cli_bind_wins_over_an_environment_claim(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Settings] = []
    monkeypatch.setattr('dotenv.load_dotenv', lambda *a, **k: None)
    monkeypatch.setattr(os, 'environ', {**GOOD, 'INSIGHT_BIND_HOST': '127.0.0.1'})

    def run(*_args: object, **_kwargs: object) -> None:
        seen.append(create_app(with_ui=False).state.settings)

    monkeypatch.setattr('uvicorn.run', run)
    with pytest.raises(RuntimeError, match='INSIGHT_SECURE_COOKIES'):
        cli.serve('0.0.0.0', 8080)
    assert not seen


def test_an_explicit_code_bind_keeps_the_requested_hardening_choice() -> None:
    with pytest.raises(RuntimeError, match='INSIGHT_SECURE_COOKIES'):
        Settings.from_env(GOOD, bind_host='::')
    settings = Settings.from_env({**GOOD, 'INSIGHT_REQUIRE_HARDENED': 'off'}, bind_host='::')
    assert settings.require_hardened is False
    assert settings.internet_facing()


@pytest.mark.parametrize('claimed_bind', ['', '127.0.0.1', '::1', 'localhost'])
def test_an_asgi_factory_ignores_environment_claims_about_its_listener(
    monkeypatch: pytest.MonkeyPatch, claimed_bind: str
) -> None:
    """Regression: a direct ASGI factory must not use a claimed loopback bind to skip hardening."""
    monkeypatch.setattr(os, 'environ', {**GOOD, 'INSIGHT_BIND_HOST': claimed_bind})
    with pytest.raises(RuntimeError, match='INSIGHT_SECURE_COOKIES'):
        create_app(with_ui=False)


def test_a_direct_factory_cannot_enable_open_access_with_a_loopback_environment_claim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: even an explicit hardening opt-out cannot authorize an unknown open-access bind."""
    monkeypatch.setattr(
        os,
        'environ',
        {
            **GOOD,
            'INSIGHT_BIND_HOST': '127.0.0.1',
            'INSIGHT_DEV_NO_AUTH': 'on',
            'INSIGHT_MFA': 'off',
            'INSIGHT_REQUIRE_HARDENED': 'off',
        },
    )
    with pytest.raises(RuntimeError, match='only allowed on a loopback bind'):
        create_app(with_ui=False)


def test_loopback_cli_context_reaches_the_factory_and_cannot_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[Settings] = []
    monkeypatch.setattr('dotenv.load_dotenv', lambda *a, **k: None)
    monkeypatch.setattr(os, 'environ', GOOD.copy())
    monkeypatch.setattr('uvicorn.run', lambda *a, **k: seen.append(create_app(with_ui=False).state.settings))
    cli.serve('127.0.0.1', 8080)
    assert seen[0].bind_host == '127.0.0.1'
    assert not seen[0].hardening_required
    assert current_bind() == 'unknown'
    with pytest.raises(RuntimeError, match='INSIGHT_SECURE_COOKIES'):
        create_app(with_ui=False)


@pytest.mark.parametrize('alias', ['localhost', 'LOCALHOST'])
def test_localhost_alias_is_literal_before_the_listener_and_security_context(
    monkeypatch: pytest.MonkeyPatch, alias: str
) -> None:
    """Regression: a hostname classified as loopback was resolved later by Uvicorn without that guarantee."""
    seen: list[tuple[object, str]] = []
    monkeypatch.setattr('dotenv.load_dotenv', lambda *a, **k: None)

    def run(*_args: object, **kwargs: object) -> None:
        seen.append((kwargs['host'], current_bind()))

    monkeypatch.setattr('uvicorn.run', run)
    cli.serve(alias, 8080)
    assert seen == [('127.0.0.1', '127.0.0.1')]
    assert current_bind() == 'unknown'


@pytest.mark.parametrize('sso_only', ['on', 'off'])
def test_provider_factor_never_requires_a_local_code_but_password_fallback_does(sso_only: str) -> None:
    env = {**GOOD, **oidc_env(INSIGHT_SSO_ONLY=sso_only), 'INSIGHT_SECURE_COOKIES': '1'}
    settings = Settings.from_env(env, bind_host='0.0.0.0')
    assert settings.mfa
    assert settings.hardening_gaps() == []
    env['INSIGHT_MFA'] = 'off'
    if sso_only == 'off':
        with pytest.raises(RuntimeError, match='INSIGHT_MFA'):
            Settings.from_env(env, bind_host='0.0.0.0')
    else:
        assert Settings.from_env(env, bind_host='0.0.0.0').hardening_gaps() == []


def test_explicit_off_is_logged_on_every_start_even_without_gaps(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    safe = dataclasses.replace(settings, secure_cookies=True, mfa=True, require_hardened=False)
    with caplog.at_level(logging.WARNING, logger='insight.auth'):
        create_app(safe, with_ui=False)
        create_app(safe, with_ui=False)
    assert caplog.text.count('INSIGHT_REQUIRE_HARDENED=off:') == 2


def test_sso_only_never_logs_an_unpaired_local_authenticator(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    oidc = OidcSettings.from_env(oidc_env(INSIGHT_SSO_ONLY='on'))
    safe = dataclasses.replace(
        settings,
        oidc=oidc,
        secure_cookies=True,
        mfa=True,
        bind_host='0.0.0.0',
        trusted_proxies=('127.0.0.1',),
    )
    with caplog.at_level(logging.INFO, logger='insight.auth'):
        app: FastAPI = create_app(safe, with_ui=False)
    assert app.state.settings.password_sign_in is False
    assert 'no authenticator app is paired' not in caplog.text
    assert 'MFA is off' not in caplog.text


def test_every_gap_has_a_fixed_help_link_including_future_gaps(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks = hardening_checks(settings)
    assert [check.message for check in checks] == settings.hardening_gaps()
    assert all(check.href.startswith('https://github.com/andrewjscott88/insight/') for check in checks)
    monkeypatch.setattr(Settings, 'hardening_gaps', lambda _: ['Future check needs attention'])
    assert hardening_checks(settings)[0].href.endswith('#secure-defaults-and-start-up-check')


def test_release_marker_cannot_be_overridden_with_an_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config, 'RELEASE_IMAGE', True)
    with pytest.raises(RuntimeError, match='release image refuses'):
        Settings.from_env(
            {**GOOD, 'INSIGHT_DEV_NO_AUTH': 'on', 'INSIGHT_MFA': 'off', 'INSIGHT_RELEASE_IMAGE': 'off'}
        )
