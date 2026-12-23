"""Analysts see honest date/age guidance, and a daily age transition requires a fresh preview."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui.testing.user import User

from insight import services
from insight.hunt_guide import HuntGuide
from insight.schemas import ActorLinkInput, DocumentInput

from .hunt_downloads import record_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


def _plant(ui_env: SimpleNamespace, when: datetime) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title='Visible precision source',
                body='Unrelated IPs\n8.8.4.4\nIndicators of compromise\n9.9.9.9\n203.0.113.77',
                source_name='Fixture',
                tlp='GREEN',
            ),
        )
        doc.created_at = when.isoformat()
        for observation in services.detail(db, doc)['observations']:
            services.set_observation_status(db, observation['id'], 'accepted')
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))


async def _build(user: User) -> None:
    await choose(user, 'hunt-guide-kind', 'actor')
    await choose(user, 'hunt-guide-subject', 'G0016')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Reviewed indicators to check')


async def test_preview_shows_report_window_and_retro_hunt_guidance_without_excluded_values(
    user: User, ui_env: SimpleNamespace
) -> None:
    _plant(ui_env, datetime.now(UTC) - timedelta(days=60))
    await _build(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('9.9.9.9')
        await user.should_see('Activity window: unknown')
        await user.should_see('half-life: 30 days')
        await user.should_see('Retro-hunt only')
        await user.should_see('dates added')
        await user.should_not_see('8.8.4.4')
        await user.should_not_see('203.0.113.77')


async def test_a_daily_age_change_requires_another_review_before_download(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: yesterday's reviewed age weight must not silently pass a current download check."""
    current = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    _plant(ui_env, current - timedelta(days=29))
    real = services.hunt_guide

    def timed(*args: Any, **kwargs: Any) -> HuntGuide:
        return real(*args, **{**kwargs, 'now': current})

    monkeypatch.setattr(services, 'hunt_guide', timed)
    await _build(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Review before use.')
        await user.should_not_see('Retro-hunt only')
    downloads = record_downloads(user, monkeypatch)
    current += timedelta(days=1)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await user.should_see('The guide changed.', retries=50)
    await user.should_see('Indicator selection changed.')
    assert not downloads
    # The warning can arrive before NiceGUI replaces the old preview. Wait for the new text
    # before entering the scope, then verify that it belongs to the refreshed guide.
    await user.should_see('Retro-hunt only')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Retro-hunt only')
