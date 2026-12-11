"""Preview identity is preserved only after current evidence and browser access are rechecked."""

from __future__ import annotations

import asyncio
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.hunt_guide import HuntGuide, to_pdf
from insight.models import AuditEvent
from insight.ui import threat_hunt

from .hunt_downloads import download_text, eventually, record_downloads, wait_for_downloads
from .test_hunt_download_boundaries import build_theme, plant
from .test_threat_hunt import choose
from .test_workspace import record_navigation

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR', **getattr(request, 'param', {})}


async def test_changed_evidence_refreshes_public_preview_before_any_file_is_sent(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a download silently replaced the preview with evidence the reader had not reviewed."""
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    plant(ui_env, 'New current ransomware bulletin', 'CLEAR')
    entered, release = threading.Event(), threading.Event()
    real_file = threat_hunt._guide_file

    def blocked_file(*args: Any, **kwargs: Any) -> tuple[HuntGuide, bytes | None, tuple[str, ...]]:
        entered.set()
        assert release.wait(5), 'test did not release the guide check'
        return real_file(*args, **kwargs)

    monkeypatch.setattr(threat_hunt, '_guide_file', blocked_file)
    downloads = record_downloads(visitor, monkeypatch)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor.find(marker='hunt-guide-markdown').click()
    await eventually(entered.is_set, 'first guide check to start')
    try:
        visitor.find(marker='hunt-guide-pdf').click()
        # Let this callback reach the held per-page lock before the first check can refresh the preview.
        await asyncio.sleep(0)
    finally:
        release.set()
    await visitor.should_see('The guide changed.', retries=50)
    await visitor.should_see('Report selection changed.')
    assert not downloads
    await visitor.should_see('New current ransomware bulletin')
    with visitor.scope(marker='hunt-guide-preview'):
        await visitor.should_see('New current ransomware bulletin')
    visitor.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    assert [item[1] for item in downloads] == ['hunt-guide-theme-ransomware.md']
    assert 'New current ransomware bulletin' in download_text(downloads[0])
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


async def test_expired_preview_requires_new_review_even_when_content_is_unchanged(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a stable hash must not extend a preview beyond its review deadline."""
    real = services.hunt_guide
    first = True

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        nonlocal first
        result = real(*args, **kwargs)
        if first:
            first = False
            expired = datetime.now(UTC) - timedelta(seconds=1)
            result = replace(
                result,
                created_at=(expired - timedelta(hours=1)).isoformat(),
                valid_until=expired.isoformat(),
            )
        return result

    monkeypatch.setattr(services, 'hunt_guide', guide)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    downloads = record_downloads(visitor, monkeypatch)
    visitor.find(marker='hunt-guide-pdf').click()
    await visitor.should_see('The preview review window ended.', retries=50)
    assert not downloads
    visitor.find(marker='hunt-guide-pdf').click()
    await wait_for_downloads(downloads, 1)


@pytest.mark.parametrize('change', ['focus', 'public-off', 'evidence'])
async def test_inflight_render_cannot_deliver_after_focus_access_or_evidence_changes(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Regression: asynchronous rendering must not send an old focus or now-invalid evidence."""
    entered, release = threading.Event(), threading.Event()
    finished = threading.Event()

    def slow_pdf(guide: HuntGuide) -> bytes:
        entered.set()
        assert release.wait(5), 'test did not release the render'
        try:
            return to_pdf(guide)
        finally:
            finished.set()

    monkeypatch.setattr(threat_hunt, 'to_pdf', slow_pdf)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    downloads = record_downloads(visitor, monkeypatch)
    navigation = record_navigation(visitor, monkeypatch)
    visitor.find(marker='hunt-guide-pdf').click()
    await eventually(entered.is_set, 'PDF render to start')
    try:
        if change == 'focus':
            await choose(visitor, 'hunt-guide-subject', 'phishing')
        elif change == 'public-off':
            ui_env.app.state.settings = replace(ui_env.app.state.settings, public_view=False)
        else:
            plant(ui_env, 'Evidence arrived while rendering', 'CLEAR')
    finally:
        release.set()
    await eventually(finished.is_set, 'PDF render to finish')
    if change == 'public-off':
        await eventually(lambda: bool(navigation), 'current access to refuse delivery')
        assert {target for target, _ in navigation} == {'/login'}
    elif change == 'evidence':
        await visitor.should_see('The guide changed.', retries=50)
        await visitor.should_see('Evidence arrived while rendering')
        with visitor.scope(marker='hunt-guide-preview'):
            await visitor.should_see('Evidence arrived while rendering')
    else:
        await visitor.should_see('Choose a focus, then build your guide to see it here.')
        visitor.find(marker='hunt-guide-build').click()
        await visitor.should_see('Threat hunt guide: Phishing')
        visitor.find(marker='hunt-guide-markdown').click()
        await wait_for_downloads(downloads, 1)
        assert [item[1] for item in downloads] == ['hunt-guide-theme-phishing.md']
        return
    assert not downloads


async def test_identical_builds_download_the_preview_creation_time(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a second build clock changed the downloaded artifact despite identical inputs."""
    real = services.hunt_guide
    builds: list[HuntGuide] = []
    start = datetime.now(UTC)

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        assert 'now' not in kwargs, 'downloads must rebuild at the current clock, not preview.created_at'
        kwargs['now'] = start + timedelta(seconds=len(builds))
        result = real(*args, **kwargs)
        builds.append(result)
        return result

    monkeypatch.setattr(services, 'hunt_guide', guide)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    downloads = record_downloads(visitor, monkeypatch)
    visitor.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    assert len(builds) == 3
    assert len({guide.content_hash for guide in builds}) == 1
    content = download_text(downloads[0]).replace(r'\+', '+')
    assert builds[0].created_at in content
    assert builds[1].created_at not in content
    assert builds[0].content_hash in content


@pytest.mark.parametrize('ui_settings', [{'public_view': False, 'max_tlp': 'AMBER+STRICT'}], indirect=True)
@pytest.mark.parametrize('change', ['revoked-session', 'instance-limit'])
async def test_inflight_private_file_is_discarded_after_session_or_ceiling_changes(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Regression: a completed private render must not outlive the caller or instance sharing scope."""
    entered, release = threading.Event(), threading.Event()

    def blocked_pdf(guide: HuntGuide) -> bytes:
        entered.set()
        assert release.wait(5), 'test did not release the render'
        return to_pdf(guide)

    plant(ui_env, 'Private ransomware source', 'AMBER')
    await user.open('/')
    await build_theme(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Private ransomware source')
    monkeypatch.setattr(threat_hunt, 'to_pdf', blocked_pdf)
    downloads = record_downloads(user, monkeypatch)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    user.find(marker='hunt-guide-pdf').click()
    await eventually(entered.is_set, 'private PDF render to start')
    try:
        if change == 'revoked-session':
            object.__setattr__(ui_env.app.state.settings, 'public_view', True)
            with ui_env.app.state.session_factory.begin() as db:
                services.end_all_operator_sessions(db)
        else:
            ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='CLEAR')
    finally:
        release.set()
    await user.should_see('Your access changed. Build the guide again before downloading.', retries=50)
    assert not downloads
    await user.should_see('Choose a focus, then build your guide to see it here.')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_not_see('Private ransomware source')
    with ui_env.app.state.session_factory() as db:
        after = db.scalar(select(func.count()).select_from(AuditEvent))
        # Session revocation has its own audit event; no new guide-preview or file event may be written.
        guide_events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')))
        assert len(guide_events) == 1
        assert all('; preview;' in event.detail for event in guide_events)
        if change == 'instance-limit':
            assert after == before
