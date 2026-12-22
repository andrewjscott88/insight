"""The archive defaults to a short calendar list and keeps exact editions reachable."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy.orm import Session

from insight import services
from insight.models import DigestEdition
from insight.ui.digest_content import digest_time

pytestmark = pytest.mark.ui
MONDAY = datetime(2026, 12, 21, tzinfo=UTC)


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


def _publish(db: Session, cadence: str, hours: int) -> services.DigestEditionView:
    return services.publish_digest_edition(
        db, cadence, max_tlp='CLEAR', now=MONDAY + timedelta(hours=hours), refresh_minutes=120
    )


async def _selector(user: User) -> ui.select:
    await user.should_see(marker='digest-archive-select')
    element = user.find(marker='digest-archive-select').elements.pop()
    assert isinstance(element, ui.select)
    return element


async def test_archive_groups_by_day_and_week_and_preserves_exact_links(ui_env: SimpleNamespace) -> None:
    """Regression: two-hour refreshes must not fill the default list or duplicate the latest edition."""
    with ui_env.app.state.session_factory.begin() as db:
        _publish(db, 'daily', -4)
        sunday = _publish(db, 'daily', -2)
        early = _publish(db, 'daily', 0)
        latest = _publish(db, 'daily', 2)
        _publish(db, 'weekly', -48)
        prior_week = _publish(db, 'weekly', -2)
        _publish(db, 'weekly', 0)
        _publish(db, 'weekly', 24)

    visitor = User(ui_env.client)
    await visitor.open('/')
    daily = await _selector(visitor)
    assert daily.options == {'latest': 'Latest edition', sunday.id: '20 Dec 2026'}
    await visitor.should_see(f'Published {digest_time(latest.published_at, "UTC")}')
    daily.set_value(sunday.id)
    await visitor.should_see(f'Published {digest_time(sunday.published_at, "UTC")}')
    await visitor.should_see(marker='digest-show-all')
    visitor.find(marker='digest-show-all').click()
    await visitor.should_see(marker='digest-all-updates')
    expanded = await _selector(visitor)
    assert expanded.value == sunday.id
    assert isinstance(expanded.options, dict)
    assert len(expanded.options) == 4
    assert expanded.options[early.id] == digest_time(early.window_end, 'UTC')
    expanded.set_value(early.id)
    await visitor.should_see(f'Published {digest_time(early.published_at, "UTC")}')
    await visitor.open(f'/?edition={early.id}')
    linked = await _selector(visitor)
    assert linked.value == early.id
    await visitor.should_see(f'Published {digest_time(early.published_at, "UTC")}')
    await visitor.should_see(marker='digest-weekly')
    visitor.find(marker='digest-weekly').click()
    await visitor.should_see(f'Published {digest_time((MONDAY + timedelta(days=1)).isoformat(), "UTC")}')
    assert (await _selector(visitor)).options == {
        'latest': 'Latest edition',
        prior_week.id: 'Week of 14 Dec 2026',
    }
    await visitor.should_not_see(kind=ui.button, content='Withdraw edition')


async def test_archive_pages_return_to_the_previous_group_boundary(
    ui_env: SimpleNamespace, user: User
) -> None:
    """Regression: one compact page can span more stored rows than there are date options."""
    with ui_env.app.state.session_factory.begin() as db:
        days = [_publish(db, 'daily', -24 * day) for day in range(11)]
        _publish(db, 'daily', -24 * 9 + 2)
        delayed = _publish(db, 'daily', 2)
        row = db.get(DigestEdition, delayed.id)
        assert row is not None
        row.scheduled_for = services.stamp(MONDAY - timedelta(hours=2))
    await user.open('/')
    first = (await _selector(user)).options
    assert len(first) == 10
    assert days[9].id not in first
    latest = f'Published {digest_time(days[0].published_at, "UTC")}'
    await user.should_see(latest)
    await user.should_see(kind=ui.button, content='Older editions')
    user.find(kind=ui.button, content='Older editions').click()
    await user.should_see(kind=ui.button, content='Newer editions')
    assert (await _selector(user)).options == {'latest': 'Latest edition', days[10].id: '11 Dec 2026'}
    await user.should_see(latest)
    user.find(kind=ui.button, content='Newer editions').click()
    await user.should_see(kind=ui.button, content='Older editions')
    assert (await _selector(user)).options == first
