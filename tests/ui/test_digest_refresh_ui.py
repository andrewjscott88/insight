"""Digest refresh controls preserve full reporting windows and read-only public previews."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.digest_types import Digest
from insight.models import AuditEvent, DigestEdition, Job
from insight.ui.digest_content import digest_time

pytestmark = pytest.mark.ui
NOW = datetime(2026, 12, 4, 17, 31, tzinfo=UTC)


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


@pytest.mark.parametrize('cadence', ['daily', 'weekly'])
async def test_admin_two_hour_refresh_uses_utc_and_retains_calendar_option(
    ui_env: SimpleNamespace, user: User, cadence: str
) -> None:
    """Regression: refresh frequency must not keep a hidden custom time or weekly day."""
    await user.should_see(marker=f'digest-calendar-{cadence}')
    with user.scope(marker=f'digest-calendar-{cadence}'):
        refresh = user.find(marker=f'digest-refresh-{cadence}').elements.pop()
        time = user.find(kind=ui.input, content='Collection time (24-hour)').elements.pop()
        zone = user.find(kind=ui.input, content='Time zone').elements.pop()
        assert isinstance(refresh, ui.select)
        assert isinstance(time, ui.input)
        assert isinstance(zone, ui.input)
        assert refresh.value == 0
        time.set_value('07:30')
        zone.set_value('America/New_York')
        if cadence == 'weekly':
            day = user.find(kind=ui.select, content='Publish on').elements.pop()
            assert isinstance(day, ui.select)
            day.set_value(6)
        refresh.set_value(120)
        await user.should_see('Collect at 00:00, 02:00 and each even hour in UTC.')
        await user.should_not_see(kind=ui.input, content='Collection time (24-hour)')
        await user.should_not_see(kind=ui.input, content='Time zone')
        await user.should_not_see(kind=ui.select, content='Publish on')
        user.find(kind=ui.switch, content='Publish after scheduled collection').click()
        user.find(marker=f'digest-save-{cadence}').click()
    await user.should_see('Digest schedule saved.')
    with ui_env.app.state.session_factory() as db:
        schedule = next(row for row in services.digest_schedules(db) if row.cadence == cadence)
        assert schedule.enabled
        assert schedule.refresh_minutes == 120
        assert schedule.timezone == 'UTC'
        assert schedule.local_time == '00:00'
        assert schedule.weekday == 0
        assert schedule.next_run_at is not None
        assert datetime.fromisoformat(schedule.next_run_at).hour % 2 == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == 'digest.schedule.update'))
        assert event is not None
        assert event.actor == 'operator'
    await user.open('/')
    await user.should_see(marker=f'digest-refresh-{cadence}')
    with user.scope(marker=f'digest-calendar-{cadence}'):
        refresh = user.find(marker=f'digest-refresh-{cadence}').elements.pop()
        assert isinstance(refresh, ui.select)
        assert refresh.value == 120
        refresh.set_value(0)
        await user.should_see(kind=ui.input, content='Collection time (24-hour)')
        await user.should_see(kind=ui.input, content='Time zone')
        if cadence == 'weekly':
            await user.should_see(kind=ui.select, content='Publish on')
        user.find(marker=f'digest-save-{cadence}').click()
    with ui_env.app.state.session_factory() as db:
        schedule = next(row for row in services.digest_schedules(db) if row.cadence == cadence)
        assert schedule.refresh_minutes == 0


@pytest.mark.parametrize(('cadence', 'days'), [('daily', 1), ('weekly', 7)])
async def test_public_preview_uses_refresh_slot_and_full_reporting_span_without_writes(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, cadence: str, days: int
) -> None:
    """Regression: a weekly two-hour refresh must not preview Monday or a two-hour reporting span."""
    with ui_env.app.state.session_factory.begin() as db:
        for name in ('daily', 'weekly'):
            services.set_digest_schedule(db, name, enabled=False, at=NOW, refresh_minutes=120)
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    preview = services.preview_digest_edition
    observed: dict[str, Digest] = {}

    def capture(*args: Any, **kwargs: Any) -> Digest:
        kwargs['now'] = NOW
        result = preview(*args, **kwargs)
        observed[result.cadence] = result
        return result

    monkeypatch.setattr(services, 'preview_digest_edition', capture)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-edition')
    if cadence == 'weekly':
        visitor.find(marker='digest-weekly').click()
        await visitor.should_see(
            marker='digest-window',
            content=digest_time((NOW.replace(hour=16, minute=0) - timedelta(days=7)).isoformat(), 'UTC'),
        )
    result = observed[cadence]
    end = datetime.fromisoformat(result.window_end)
    assert end == NOW.replace(hour=16, minute=0)
    assert end - datetime.fromisoformat(result.window_start) == timedelta(days=days)
    await visitor.should_not_see(kind=ui.button, content='Save digest schedule')
    await visitor.should_not_see(kind=ui.button, content='Publish latest edition')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0
    assert (await ui_env.client.get('/api/session')).status_code == 401


async def test_manual_weekly_publication_uses_configured_two_hour_slot(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the publish callback must pass the same refresh setting as its preview."""
    with ui_env.app.state.session_factory.begin() as db:
        services.set_digest_schedule(db, 'weekly', enabled=False, at=NOW, refresh_minutes=120)
    publish = services.publish_digest_edition
    preview = services.preview_digest_edition

    def fixed_publish(*args: Any, **kwargs: Any) -> services.DigestEditionView:
        kwargs['now'] = NOW
        return publish(*args, **kwargs)

    def fixed_preview(*args: Any, **kwargs: Any) -> Digest:
        kwargs['now'] = NOW
        return preview(*args, **kwargs)

    monkeypatch.setattr(services, 'publish_digest_edition', fixed_publish)
    monkeypatch.setattr(services, 'preview_digest_edition', fixed_preview)
    await user.open('/')
    await user.should_see(marker='digest-weekly')
    user.find(marker='digest-weekly').click()
    await user.should_see(
        marker='digest-window',
        content=digest_time((NOW.replace(hour=16, minute=0) - timedelta(days=7)).isoformat(), 'UTC'),
    )
    user.find(kind=ui.button, content='Publish latest edition').click()
    await user.should_see('This edition is now published.')
    with ui_env.app.state.session_factory() as db:
        edition = services.list_digest_editions(db, cadence='weekly', max_tlp='CLEAR')[0]
        end = datetime.fromisoformat(edition.window_end)
        assert end == NOW.replace(hour=16, minute=0)
        assert end - datetime.fromisoformat(edition.window_start) == timedelta(days=7)
