"""Authored effort cards filter only the current view and reauthorize every interaction."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.awaitable_response import AwaitableResponse
from nicegui.functions.refreshable import refreshable
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.hunt_effort import HuntEffort
from insight.hunt_guide import GuideSection, HuntGuide
from insight.hunt_guide_hunts import DetectionExample, Hypothesis, PlannedHunt
from insight.hunt_guide_identity import identify
from insight.models import AuditEvent
from insight.ui.workspace import Workspace

from .hunt_downloads import download_text, eventually, record_downloads, wait_for_downloads
from .test_hunt_download_boundaries import build_theme
from .test_threat_hunt import choose
from .test_workspace import record_navigation

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return {'public_view': False, 'max_tlp': 'AMBER+STRICT', **getattr(request, 'param', {})}


def _hunts() -> tuple[PlannedHunt, ...]:
    levels = (
        ('Advanced chain review', HuntEffort('advanced', 120, 180, ('Event links',), ('Threat hunter',))),
        ('Foundation process review', HuntEffort('foundation', 30, 45, ('Process logs',), ('SOC analyst',))),
        ('Intermediate file review', HuntEffort('intermediate', 60, 90, ('File logs',), ('Threat hunter',))),
    )
    hunts = tuple(
        PlannedHunt(
            id=f'fixture:{number}',
            title=title,
            template_id=f'fixture-{number}',
            hypotheses=(Hypothesis(f'Review the saved facts for fixture {number}.'),),
            detections=(
                DetectionExample(
                    id=f'fixture:{number}:kql',
                    title=f'Example {number}',
                    language='kql',
                    text=f'DeviceProcessEvents\n| take {number}',
                ),
            ),
            effort=effort,
        )
        for number, (title, effort) in enumerate(levels, 1)
    )
    return (*hunts, PlannedHunt('outline', 'Unrated evidence outline', (Hypothesis('Choose a question.'),)))


@pytest.fixture
def effort_guides(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    state = SimpleNamespace(changed=False, missing=False, expired=False, mid_read=None, calls=[])
    real = services.hunt_guide

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        state.calls.append(kwargs.get('max_tlp'))
        if state.missing:
            raise LookupError('Fixture no longer available')
        result = real(*args, **kwargs)
        hunts = _hunts()
        if state.changed:
            hunts = (replace(hunts[0], title='Changed chain review'), *hunts[1:])
        result = identify(
            replace(result, hunts=hunts),
            attack_release=result.attack_release,
            build_commit=result.build_commit,
        )
        if state.expired:
            ended = datetime.now(UTC) - timedelta(seconds=1)
            result = replace(
                result, created_at=(ended - timedelta(hours=1)).isoformat(), valid_until=ended.isoformat()
            )
        if state.mid_read is not None:
            callback, state.mid_read = state.mid_read, None
            callback()
        return result

    monkeypatch.setattr(services, 'hunt_guide', guide)
    return state


def _card_titles(user: User) -> list[str]:
    panel = user.find(marker='hunt-effort-cards').elements.pop()
    assert isinstance(panel, ui.column)
    return [
        child.text
        for card in panel.default_slot.children
        if isinstance(card, ui.card)
        for child in card.default_slot.children[:1]
        if isinstance(child, ui.label)
    ]


async def test_authored_cards_filter_sort_copy_and_keep_downloads_complete(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, effort_guides: SimpleNamespace
) -> None:
    await build_theme(user)
    await user.should_see(marker='hunt-effort-panel')
    await user.should_see('Showing 4 of 4 hunts.')
    await user.should_see('30–45 min estimate')
    await user.should_see('Useful skills: Process logs.')
    await user.should_see('Suggested roles: SOC analyst.')
    await user.should_see('Not rated')
    titles = _card_titles(user)
    assert titles == [
        'Playbook 1: Advanced chain review',
        'Playbook 2: Foundation process review',
        'Playbook 3: Intermediate file review',
        'Unrated evidence outline',
    ]
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    await choose(user, 'hunt-effort-order', 'difficulty')
    await user.should_see('Showing 4 of 4 hunts.')
    assert _card_titles(user) == [titles[1], titles[2], titles[0], titles[3]]
    await choose(user, 'hunt-effort-order', 'time')
    await user.should_see('Showing 4 of 4 hunts.')
    assert _card_titles(user) == [titles[1], titles[2], titles[0], titles[3]]
    await choose(user, 'hunt-effort-time', '60')
    await user.should_see('Showing 1 of 4 hunts.')
    assert _card_titles(user) == [titles[1]]
    await user.should_not_see(marker='hunt-query-0')
    await user.should_see(marker='hunt-query-1')
    query = user.find(marker='hunt-query-1').elements.pop()
    assert isinstance(query, ui.expansion)
    query.open()
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    await user.should_see(marker='hunt-query-copy-1')
    user.find(marker='hunt-query-copy-1').click()
    assert copied == ['DeviceProcessEvents\n| take 2']
    await choose(user, 'hunt-effort-level', 'advanced')
    await user.should_see('No hunts match these filters.')
    await choose(user, 'hunt-effort-time', 'all')
    await user.should_see('Showing 1 of 4 hunts.')
    assert _card_titles(user) == [titles[0]]
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    assert all(limit == 'AMBER+STRICT' for limit in effort_guides.calls)
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    markdown = download_text(downloads[0])
    assert all(title in markdown for title in titles)
    assert 'Time estimate: 30–45 min.' in markdown


@pytest.mark.parametrize('change', ['permission', 'read-role', 'budget'])
async def test_refused_filter_clears_existing_cards(
    user: User, monkeypatch: pytest.MonkeyPatch, effort_guides: SimpleNamespace, change: str
) -> None:
    """Regression: an old card list must be cleared even when a read is refused before rebuilding."""
    await build_theme(user)
    await user.should_see(marker='hunt-effort-cards')
    panel = user.find(marker='hunt-effort-cards').elements.pop()
    assert isinstance(panel, ui.column)
    calls = len(effort_guides.calls)
    method = {'permission': 'authorized', 'read-role': 'allowed', 'budget': 'within_public_budget'}[change]
    monkeypatch.setattr(Workspace, method, lambda *_args: False)
    await choose(user, 'hunt-effort-order', 'time')
    await user.should_not_see('Advanced chain review')
    assert not panel.default_slot.children
    assert len(effort_guides.calls) == calls


@pytest.mark.parametrize('change', ['scope', 'mid-read-scope', 'evidence', 'expiry', 'missing'])
async def test_changed_source_or_scope_requires_a_new_review(
    user: User, ui_env: SimpleNamespace, effort_guides: SimpleNamespace, change: str
) -> None:
    """Regression: retained filter callbacks cannot replay stale facts or extend a review window."""
    effort_guides.expired = change == 'expiry'
    await build_theme(user)
    effort_guides.expired = False
    await user.should_see(marker='hunt-effort-cards')
    panel = user.find(marker='hunt-effort-cards').elements.pop()
    assert isinstance(panel, ui.column)

    def lower_limit() -> None:
        ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='CLEAR')

    if change == 'scope':
        lower_limit()
    elif change == 'mid-read-scope':
        effort_guides.mid_read = lower_limit
    elif change == 'evidence':
        effort_guides.changed = True
    elif change == 'missing':
        effort_guides.missing = True
    await choose(user, 'hunt-effort-order', 'time')
    if change in ('scope', 'mid-read-scope'):
        await user.should_see('Your access changed. Build the guide again before filtering.')
    elif change == 'missing':
        await user.should_see('This guide is no longer available. Build a new guide.')
        await user.should_not_see('Advanced chain review')
    else:
        await user.should_see('The guide changed or needs a new review. Build it again before filtering.')
    assert not panel.default_slot.children
    if change == 'evidence':
        await user.should_not_see('Advanced chain review')
        await user.should_see('Changed chain review')


@pytest.mark.parametrize('ui_settings', [{'public_view': True, 'max_tlp': 'CLEAR'}], indirect=True)
async def test_public_filters_remain_clear_and_write_nothing(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, effort_guides: SimpleNamespace
) -> None:
    reader = User(ui_env.client)
    await reader.open('/')
    await build_theme(reader)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    await choose(reader, 'hunt-effort-time', '60')
    await reader.should_see('Showing 1 of 4 hunts.')
    assert all(limit == 'CLEAR' for limit in effort_guides.calls)
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    monkeypatch.setattr(Workspace, 'public', property(lambda _self: False))
    await choose(reader, 'hunt-effort-order', 'time')
    await reader.should_not_see('Foundation process review')


@pytest.mark.parametrize('ui_settings', [{'public_view': True, 'max_tlp': 'CLEAR'}], indirect=True)
async def test_caller_transition_requires_review_even_with_the_same_ceiling(
    user: User, ui_env: SimpleNamespace, effort_guides: SimpleNamespace
) -> None:
    """Regression: a signed-in page cannot reuse its cards after becoming a public visitor."""
    await build_theme(user)
    await user.should_see(marker='hunt-effort-cards')
    panel = user.find(marker='hunt-effort-cards').elements.pop()
    assert isinstance(panel, ui.column)
    with ui_env.app.state.session_factory.begin() as db:
        services.end_all_operator_sessions(db)
    await choose(user, 'hunt-effort-order', 'time')
    await user.should_see('Your access changed. Build the guide again before filtering.')
    assert not panel.default_slot.children
    assert all(limit == 'CLEAR' for limit in effort_guides.calls)


async def test_final_render_bounds_do_not_reappear_as_unbounded_cards(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: card metadata must not resurrect hunts omitted by the shared final section cap."""
    real = services.hunt_guide

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        result = real(*args, **kwargs)
        return identify(
            replace(
                result,
                sections=tuple(
                    GuideSection(f'Context {number}', ('Saved context.',)) for number in range(24)
                ),
                hunts=_hunts(),
            ),
            attack_release=result.attack_release,
        )

    monkeypatch.setattr(services, 'hunt_guide', guide)
    await build_theme(user)
    await user.should_see('Guide size limit')
    await user.should_not_see(marker='hunt-effort-panel')
    await user.should_not_see('Advanced chain review')
    await user.should_not_see(marker='hunt-query-0')


async def test_pending_preview_checks_revocation_before_showing_hunt_cards(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, effort_guides: SimpleNamespace
) -> None:
    """Regression: queued initial renders must deny access when a session ends after the ready message."""
    release = asyncio.Event()
    pending: list[AwaitableResponse] = []
    completed: list[AwaitableResponse] = []
    original_refresh = refreshable.refresh

    def hold_preview(self: Any, *args: Any, **kwargs: Any) -> AwaitableResponse:
        response = original_refresh(self, *args, **kwargs)
        if self.func.__name__ == 'preview':
            pending.append(response)
            render = response.fire_and_forget

            async def delayed() -> None:
                await release.wait()
                await render()
                completed.append(response)

            response.fire_and_forget = delayed
        return response

    monkeypatch.setattr(refreshable, 'refresh', hold_preview)
    try:
        await choose(user, 'hunt-guide-subject', 'ransomware')
        await user.should_see(marker='hunt-guide-build')
        user.find(marker='hunt-guide-build').click()
        await user.should_see('Your guide is ready.')
        await user.should_not_see(marker='hunt-effort-card-1')
        assert pending
        assert not completed
        navigation = record_navigation(user, monkeypatch)
        files = record_downloads(user, monkeypatch)
        reads = len(effort_guides.calls)
        with ui_env.app.state.session_factory.begin() as db:
            services.end_all_operator_sessions(db)
        with ui_env.app.state.session_factory() as db:
            audit_ids = db.scalars(select(AuditEvent.id)).all()
        release.set()
        await eventually(lambda: len(completed) == len(pending), 'all held preview guards to finish')
        assert len(navigation) >= len(completed)
        assert {target for target, _ in navigation} == {'/login'}
        assert not files
        assert len(effort_guides.calls) == reads
        await user.should_not_see(marker='hunt-effort-panel')
        await user.should_not_see(marker='hunt-query-0')
        with ui_env.app.state.session_factory() as db:
            assert db.scalars(select(AuditEvent.id)).all() == audit_ids
    finally:
        release.set()
