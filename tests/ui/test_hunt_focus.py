"""Real catalog typeahead, visible choices and per-reader sharing limits in the hunt picker."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.models import AuditEvent, HuntPackage, ThreatActor
from insight.schemas import ActorInput

from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


@pytest.mark.parametrize('query', ['MirrorFace', 'Earth Kasha', 'G1054'])
async def test_typing_finds_a_real_actor_beyond_the_first_page_and_builds_only_on_request(
    user: User, ui_env: SimpleNamespace, query: str
) -> None:
    """Regression: typing must search the catalog, not just filter the first 50 loaded actors."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-subject')
    subject = user.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(subject, ui.select)
    assert len(subject.options) == 50
    assert 'G1054' not in subject.options
    assert not subject.props.get('use-input')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type(query)
    await user.should_see(marker='hunt-guide-match-G1054', content='MirrorFace')
    user.find(marker='hunt-guide-match-G1054').click()
    assert subject.value == 'G1054'
    with user.scope(marker='hunt-guide-preview'):
        await user.should_not_see('Threat hunt guide: MirrorFace')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == 'hunt.guide')) is None
        assert db.scalar(select(HuntPackage)) is None
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Threat hunt guide: MirrorFace')
    assert subject.value == 'G1054'


async def test_clearing_search_and_changing_kind_clear_the_selection_and_old_guide(user: User) -> None:
    """Regression: search edits cannot leave the previous guide available to save or download."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    query = user.find(marker='hunt-guide-query').elements.pop()
    assert isinstance(query, ui.input)
    user.find(marker='hunt-guide-query').type('MirrorFace')
    await user.should_see(marker='hunt-guide-match-G1054')
    user.find(marker='hunt-guide-match-G1054').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Threat hunt guide: MirrorFace')
    query.set_value('')
    await user.should_not_see(marker='hunt-guide-match-G1054')
    await user.should_see('Choose a focus, then build your guide to see it here.')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_not_see('Threat hunt guide: MirrorFace')
    for marker in ('hunt-guide-build', 'hunt-guide-save-package', 'hunt-guide-markdown', 'hunt-guide-pdf'):
        await user.should_see(marker=marker)
        button = user.find(marker=marker).elements.pop()
        assert isinstance(button, ui.button)
        assert not button.enabled
    user.find(marker='hunt-guide-query').type('Earth Kasha')
    await user.should_see(marker='hunt-guide-match-G1054')
    user.find(marker='hunt-guide-match-G1054').click()
    await choose(user, 'hunt-guide-kind', 'software')
    assert query.value == ''
    await user.should_see(marker='hunt-guide-subject')
    subject = user.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(subject, ui.select)
    assert subject.value is None
    await user.should_not_see(marker='hunt-guide-match-G1054')
    user.find(marker='hunt-guide-query').type('LODEINFO')
    await user.should_see(marker='hunt-guide-match-S9020', content='LODEINFO')


@pytest.mark.parametrize('change', ['restricted', 'deleted'])
async def test_public_typeahead_and_stale_results_obey_clear_on_an_amber_instance(
    ui_env: SimpleNamespace, change: str
) -> None:
    """Regression: the instance ceiling must not expose private actor names in the public picker."""
    # Fault-inject a wider instance ceiling to ensure the UI independently uses the visitor's limit.
    object.__setattr__(ui_env.app.state.settings, 'max_tlp', 'AMBER')
    with ui_env.app.state.session_factory.begin() as db:
        clear = services.create_actor(db, ActorInput(name='Synthetic visible actor', tlp='CLEAR')).id
        services.create_actor(db, ActorInput(name='Synthetic private actor', tlp='AMBER'))
    visitor = User(ui_env.client)
    await visitor.open('/')
    await choose(visitor, 'hunt-guide-kind', 'actor')
    await visitor.should_see(marker='hunt-guide-subject')
    subject = visitor.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(subject, ui.select)
    assert isinstance(subject.options, dict)
    assert all('Synthetic private actor' not in label for label in subject.options.values())
    await visitor.should_see(marker='hunt-guide-query')
    visitor.find(marker='hunt-guide-query').type('Synthetic')
    await visitor.should_see(marker=f'hunt-guide-match-{clear}')
    await visitor.should_not_see('Synthetic private actor')
    stale = visitor.find(marker=f'hunt-guide-match-{clear}')
    with ui_env.app.state.session_factory.begin() as db:
        actor = db.get(ThreatActor, clear)
        assert actor is not None
        if change == 'restricted':
            actor.tlp = 'AMBER'
        else:
            db.delete(actor)
        audit_count = db.scalar(select(func.count()).select_from(AuditEvent))
    stale.click()
    await visitor.should_see('No matches. Try a different search, or add a report to Insight.')
    assert subject.value is None
    await visitor.should_not_see('Synthetic visible actor')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == audit_count
        assert db.scalar(select(HuntPackage)) is None
    assert (await ui_env.client.get('/api/session')).status_code == 401
