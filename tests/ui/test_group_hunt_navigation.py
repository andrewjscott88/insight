"""Group pages hand the exact visible actor to the hunt builder without writing a hunt."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.models import AuditEvent, Hunt, HuntPackage, ThreatActor
from insight.schemas import ActorInput, ActorLinkInput, DocumentInput

from .conftest import sign_in

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


async def open_group(reader: User, query: str, result: str, title: str) -> ui.dialog:
    await reader.should_see('Find any group by name')
    reader.find(kind=ui.expansion, content='Find any group by name').elements.pop().open()
    await reader.should_see('Group name or ID')
    reader.find(kind=ui.input, content='Group name or ID').type(query)
    await reader.should_see(kind=ui.button, content=result)
    reader.find(kind=ui.button, content=result).click()
    await reader.should_see(f'Threat guide: {title}')
    return next(
        dialog
        for dialog in reader.find(kind=ui.dialog).elements
        if dialog.props.get('aria-label') == f'Threat guide: {title}'
    )


@pytest.mark.parametrize('signed_in', [False, True], ids=['public', 'operator'])
async def test_group_button_selects_mirrorface_without_creating_a_hunt(
    ui_env: SimpleNamespace, signed_in: bool
) -> None:
    """Regression: opening a known group must carry its exact identity beyond the initial 50 hunt choices."""
    # Fault-inject a wider instance after valid public startup to prove the caller's boundary independently.
    object.__setattr__(ui_env.app.state.settings, 'max_tlp', 'AMBER')
    with ui_env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title='Restricted group briefing',
                body='Private analyst evidence.',
                source_name='Test',
                tlp='AMBER',
            ),
        )
        services.link_report(db, 'G1054', ActorLinkInput(document_id=doc.id, tlp='AMBER'))
    if signed_in:
        await sign_in(ui_env.client)
    reader = User(ui_env.client)
    await reader.open('/')
    if signed_in:
        await reader.should_see(marker='hunt-guide-subject')
        previous = reader.find(marker='hunt-guide-subject').elements.pop()
        assert isinstance(previous, ui.select)
        previous.set_value('ransomware')
        await reader.should_see(marker='hunt-guide-build')
        reader.find(marker='hunt-guide-build').click()
        await reader.should_see('Threat hunt guide: Ransomware')
        reader.find(marker='hunt-guide-save-package').click()
        await reader.should_see('Open saved package')
    with ui_env.app.state.session_factory() as db:
        audits = db.scalar(select(func.count()).select_from(AuditEvent))
    dialog = await open_group(reader, 'MirrorFace', 'G1054 · MirrorFace', 'MirrorFace')
    if signed_in:
        await reader.should_see('Restricted group briefing')
    else:
        await reader.should_not_see('Restricted group briefing')
    await reader.should_see(marker='group-start-hunt')
    reader.find(marker='group-start-hunt').click()
    await reader.should_see(marker='hunt-guide-subject')
    focus = reader.find(marker='hunt-guide-kind').elements.pop()
    subject = reader.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(focus, ui.select)
    assert focus.value == 'actor'
    assert isinstance(subject, ui.select)
    assert subject.value == 'G1054'
    assert isinstance(subject.options, dict)
    assert 'MirrorFace' in subject.options['G1054']
    assert not dialog.value
    assert any(tabs.value == 'cases' for tabs in reader.find(kind=ui.tabs).elements)
    await reader.should_see('Choose a focus, then build your guide to see it here.')
    with reader.scope(marker='hunt-guide-preview'):
        await reader.should_not_see('Threat hunt guide: MirrorFace')
        await reader.should_not_see('Threat hunt guide: Ransomware')
    build = reader.find(marker='hunt-guide-build').elements.pop()
    assert isinstance(build, ui.button)
    assert build.enabled
    for marker in ('hunt-guide-save-package', 'hunt-guide-markdown', 'hunt-guide-pdf'):
        if signed_in or marker != 'hunt-guide-save-package':
            control = reader.find(marker=marker).elements.pop()
            assert isinstance(control, ui.button)
            assert not control.enabled
        else:
            await reader.should_not_see(marker=marker)
    if signed_in:
        save = reader.find(marker='hunt-guide-save-package').elements.pop()
        assert isinstance(save, ui.button)
        assert save.text == 'Save as hunt package'
    if not signed_in:
        reader.find(marker='hunt-guide-build').click()
        await reader.should_see('Threat hunt guide: MirrorFace')
        await reader.should_not_see('Restricted group briefing')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == audits
        assert db.scalar(select(func.count()).select_from(Hunt)) == 0
        assert db.scalar(select(func.count()).select_from(HuntPackage)) == int(signed_in)


@pytest.mark.parametrize('change', ['hidden', 'deleted'])
async def test_group_button_rechecks_an_actor_changed_after_opening(
    ui_env: SimpleNamespace, change: str
) -> None:
    """Regression: a stale group dialog must not send a hidden or deleted actor into the hunt builder."""
    object.__setattr__(ui_env.app.state.settings, 'max_tlp', 'AMBER')
    with ui_env.app.state.session_factory.begin() as db:
        actor = services.create_actor(db, ActorInput(name='Navigation actor', tlp='CLEAR'))
        actor_id = actor.id
    reader = User(ui_env.client)
    await reader.open('/')
    dialog = await open_group(reader, 'Navigation actor', 'Navigation actor (your actor)', 'Navigation actor')
    with ui_env.app.state.session_factory.begin() as db:
        actor = db.get(ThreatActor, actor_id)
        assert actor is not None
        if change == 'hidden':
            actor.tlp = 'AMBER'
        else:
            db.delete(actor)
    await reader.should_see(marker='group-start-hunt')
    reader.find(marker='group-start-hunt').click()
    await reader.should_see('This group is no longer available. Choose another one.')
    subject = reader.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(subject, ui.select)
    assert subject.value is None
    build = reader.find(marker='hunt-guide-build').elements.pop()
    assert isinstance(build, ui.button)
    assert not build.enabled
    assert not dialog.value
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Hunt)) == 0
        assert db.scalar(select(func.count()).select_from(HuntPackage)) == 0
