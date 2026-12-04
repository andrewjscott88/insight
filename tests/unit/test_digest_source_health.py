"""Collection health distinguishes missing setup from failed configured feed checks."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.models import AuditEvent, SourceRun
from insight.services.digests import _checks

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)
KEYED = ('urlhaus', 'threatfox', 'malwarebazaar', 'alienvault-otx')


def test_unconfigured_sources_do_not_count_as_failed_even_with_old_errors(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: missing API keys must not look like outages in the active feed collection."""
    monkeypatch.delenv('INSIGHT_ABUSECH_AUTH_KEY', raising=False)
    monkeypatch.delenv('INSIGHT_OTX_API_KEY', raising=False)
    with session_factory.begin() as db:
        for key in KEYED:
            services.set_source_switch(db, key, True, at=NOW - timedelta(days=1))
            db.add(
                SourceRun(
                    source_key=key,
                    status='failed',
                    message='Missing setup',
                    created_at=services.stamp(NOW - timedelta(days=10)),
                )
            )
        for key in ('cisa-kev', 'cisa-csaf', 'sans-isc', 'ncsc'):
            db.add(
                SourceRun(
                    source_key=key,
                    status='success',
                    message='Checked',
                    created_at=services.stamp(NOW - timedelta(hours=1)),
                )
            )
        db.flush()
        audits = db.scalar(select(func.count()).select_from(AuditEvent))
        result = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert result.coverage_summary == (
            '4 of 4 configured sources checked successfully in the last 24 hours. '
            '4 sources are not configured.'
        )
        assert 'latest check failed' not in ' '.join(result.coverage)
        assert sum('not configured' in line for line in result.coverage) == 4
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == audits
        assert db.scalar(select(func.count()).select_from(SourceRun).where(SourceRun.status == 'failed')) == 4


def test_configured_failures_remain_failures_and_credentials_never_enter_snapshot(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: a configured HTTP or authentication failure cannot be relabelled as missing setup."""
    monkeypatch.setenv('INSIGHT_ABUSECH_AUTH_KEY', 'synthetic-abuse-secret')
    monkeypatch.setenv('INSIGHT_OTX_API_KEY', 'synthetic-otx-secret')
    with session_factory.begin() as db:
        for key in KEYED:
            services.set_source_switch(db, key, True, at=NOW - timedelta(days=1))
            db.add(
                SourceRun(
                    source_key=key,
                    status='failed',
                    message='HTTP 401',
                    created_at=services.stamp(NOW - timedelta(hours=1)),
                )
            )
        db.flush()
        result = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert '4 latest checks failed.' in result.coverage_summary
        assert 'not configured' not in result.coverage_summary
        payload = result.model_dump_json()
        assert 'synthetic-abuse-secret' not in payload
        assert 'synthetic-otx-secret' not in payload


def test_missing_setup_is_explicit_even_before_a_first_check(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: an enabled optional provider with no key and no run must still say not configured."""
    monkeypatch.setenv('INSIGHT_OTX_API_KEY', '   ')
    with session_factory.begin() as db:
        services.set_source_switch(db, 'alienvault-otx', True, at=NOW)
        checks = {row[0]: row for row in _checks(db, services.stamp(NOW))}
        assert checks['alienvault-otx'][3] == 'not-configured'
        services.set_source_switch(db, 'alienvault-otx', False, at=NOW)
        assert 'alienvault-otx' not in {row[0] for row in _checks(db, services.stamp(NOW))}
