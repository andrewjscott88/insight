"""Real hunt file bytes remain current, CLEAR for visitors, and separate from API access."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.models import AuditEvent, Document, HuntPackage
from insight.schemas import DocumentInput

from .hunt_downloads import download_text, eventually, record_downloads, wait_for_downloads
from .test_roles_ui import open_as
from .test_threat_hunt import choose
from .test_workspace import record_navigation

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR', **getattr(request, 'param', {})}


def plant(ui_env: SimpleNamespace, title: str, tlp: str) -> str:
    with ui_env.app.state.session_factory.begin() as db:
        document, _ = services.ingest(
            db,
            DocumentInput(title=title, body='Ransomware encrypts files.', source_name='Synthetic', tlp=tlp),
        )
        return document.id


async def build_theme(reader: User) -> None:
    await choose(reader, 'hunt-guide-subject', 'ransomware')
    await reader.should_see(marker='hunt-guide-build')
    reader.find(marker='hunt-guide-build').click()
    await reader.should_see('Your guide is ready.')
    await reader.should_see('Threat hunt guide: Ransomware')


async def test_public_actor_has_both_files_without_routes_writes_or_api_access(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a public actor guide was visible on screen but its file controls were hidden."""
    visitor = User(ui_env.client)
    await visitor.open('/')
    await choose(visitor, 'hunt-guide-kind', 'actor')
    await visitor.should_see(marker='hunt-guide-query')
    visitor.find(marker='hunt-guide-query').type('MuddyWater')
    await visitor.should_see(marker='hunt-guide-match-G0069')
    visitor.find(marker='hunt-guide-match-G0069').click()
    await visitor.should_see(marker='hunt-guide-build')
    visitor.find(marker='hunt-guide-build').click()
    await visitor.should_see('Threat hunt guide: MuddyWater')
    await visitor.should_see('3. Download your hunt')
    downloads = record_downloads(visitor, monkeypatch)
    routes = tuple(ui_env.app.routes)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    for format in ('md', 'pdf'):
        marker = 'hunt-guide-markdown' if format == 'md' else 'hunt-guide-pdf'
        await visitor.should_see(marker=marker)
        visitor.find(marker=marker).click()
        await wait_for_downloads(downloads, 1 if format == 'md' else 2)
        assert downloads[-1][1] == f'hunt-guide-actor-G0069.{format}'
        text = download_text(downloads[-1])
        assert 'MuddyWater' in text
        assert 'TLP:CLEAR' in text
        assert (await ui_env.client.get(f'/api/hunt-guides/actor/G0069?format={format}')).status_code == 401
    assert tuple(ui_env.app.routes) == routes
    await visitor.should_not_see(marker='hunt-guide-save-package')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert db.scalar(select(func.count()).select_from(HuntPackage)) == 0


@pytest.mark.parametrize('change', ['restricted', 'deleted'])
@pytest.mark.parametrize('format', ['md', 'pdf'])
async def test_public_download_rechecks_subject_and_invalidates_stale_preview(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, change: str, format: str
) -> None:
    """Regression: a stale guide must not export a document which is now hidden or missing."""
    ref = plant(ui_env, 'Synthetic visible advisory', 'CLEAR')
    visitor = User(ui_env.client)
    await visitor.open('/')
    await choose(visitor, 'hunt-guide-kind', 'document')
    await choose(visitor, 'hunt-guide-subject', ref)
    await visitor.should_see(marker='hunt-guide-build')
    visitor.find(marker='hunt-guide-build').click()
    await visitor.should_see('Your guide is ready.')
    downloads = record_downloads(visitor, monkeypatch)
    with ui_env.app.state.session_factory.begin() as db:
        document = db.get(Document, ref)
        assert document is not None
        if change == 'restricted':
            document.tlp = 'AMBER'
        else:
            db.delete(document)
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    marker = 'hunt-guide-markdown' if format == 'md' else 'hunt-guide-pdf'
    await visitor.should_see(marker=marker)
    visitor.find(marker=marker).click()
    await visitor.should_see('This focus is no longer available. Choose another one.', retries=50)
    await visitor.should_see('Choose a focus, then build your guide to see it here.')
    assert downloads == []
    for name in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        button = visitor.find(marker=name).elements.pop()
        assert isinstance(button, ui.button)
        assert not button.enabled
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


@pytest.mark.parametrize('ui_settings', [{'public_view': False, 'max_tlp': 'AMBER+STRICT'}], indirect=True)
async def test_lowered_instance_limit_applies_to_download_and_next_preview(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: lowering the instance ceiling must affect both fresh files and the next preview."""
    plant(ui_env, 'Clear ransomware advisory', 'CLEAR')
    plant(ui_env, 'Private ransomware case', 'AMBER')
    await user.open('/')
    await build_theme(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Private ransomware case')
    ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='CLEAR')
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    stale_preview = user.find(marker='hunt-guide-preview').elements.pop()
    stale_preview.mark('stale-limit-preview')
    user.find(marker='hunt-guide-markdown').click()
    await user.should_see('The guide changed.', retries=50)
    assert not downloads
    await user.should_not_see(marker='stale-limit-preview')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_not_see('Private ransomware case')
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await user.should_see(marker=marker)
        user.find(marker=marker).click()
        await wait_for_downloads(downloads, 1 if marker == 'hunt-guide-markdown' else 2)
        text = download_text(downloads[-1])
        assert 'Clear ransomware advisory' in text
        assert 'Private ransomware case' not in text
        assert 'TLP:CLEAR' in text
    old_preview = user.find(marker='hunt-guide-preview').elements.pop()
    old_preview.mark('old-private-preview')
    user.find(marker='hunt-guide-build').click()
    await user.should_not_see(marker='old-private-preview')
    await user.should_see('Your guide is ready.')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Clear ransomware advisory')
        await user.should_not_see('Private ransomware case')
    with ui_env.app.state.session_factory() as db:
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')))
        assert {event.detail for event in events if '; preview;' not in event.detail} == {
            'theme; md; TLP:CLEAR',
            'theme; pdf; TLP:CLEAR',
        }
        assert all(event.actor == 'operator' for event in events)


@pytest.mark.parametrize('ui_settings', [{'public_view': False, 'max_tlp': 'AMBER+STRICT'}], indirect=True)
async def test_revoked_private_session_only_downloads_fresh_public_evidence(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: public fallback after sign-out must not reuse private guide bytes or add an audit."""
    plant(ui_env, 'Clear ransomware advisory', 'CLEAR')
    plant(ui_env, 'Private ransomware case', 'AMBER')
    await user.open('/')
    await build_theme(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Private ransomware case')
    downloads = record_downloads(user, monkeypatch)
    # Fault-inject a permissive host ceiling to test the caller boundary independently of config validation.
    object.__setattr__(ui_env.app.state.settings, 'public_view', True)
    with ui_env.app.state.session_factory.begin() as db:
        services.end_all_operator_sessions(db)
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    await user.should_see(marker='hunt-guide-markdown')
    stale_preview = user.find(marker='hunt-guide-preview').elements.pop()
    stale_preview.mark('stale-session-preview')
    user.find(marker='hunt-guide-markdown').click()
    await user.should_see('The guide changed.', retries=50)
    assert not downloads
    await user.should_not_see(marker='stale-session-preview')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_not_see('Private ransomware case')
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await user.should_see(marker=marker)
        user.find(marker=marker).click()
        await wait_for_downloads(downloads, 1 if marker == 'hunt-guide-markdown' else 2)
        text = download_text(downloads[-1])
        assert 'Clear ransomware advisory' in text
        assert 'Private ransomware case' not in text
        assert 'TLP:CLEAR' in text
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


async def test_turning_public_view_off_refuses_stale_downloads(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    downloads = record_downloads(visitor, monkeypatch)
    navigation = record_navigation(visitor, monkeypatch)
    ui_env.app.state.settings = replace(ui_env.app.state.settings, public_view=False)
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await visitor.should_see(marker=marker)
        visitor.find(marker=marker).click()
    await eventually(lambda: len(navigation) == 2, 'both refused clicks to redirect')
    assert not downloads
    assert {target for target, _ in navigation} == {'/login'}


async def test_role_change_keeps_reader_downloads_but_refuses_saved_package(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: download rechecks must use current read permission, while saving still requires hunting."""
    reader, person = await open_as(ui_env, 'analyst')
    await build_theme(reader)
    with ui_env.app.state.session_factory.begin() as db:
        services.set_user_role(db, person, 'viewer')
    downloads = record_downloads(reader, monkeypatch)
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await reader.should_see(marker=marker)
        reader.find(marker=marker).click()
    await wait_for_downloads(downloads, 2)
    assert len(downloads) == 2
    reader.find(marker='hunt-guide-save-package').click()
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntPackage)) == 0
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')))
        assert all(event.actor == f'user:{person}' for event in events)
