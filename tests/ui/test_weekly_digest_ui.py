"""Weekly synthesis stays distinct from the article detail view and keeps public evidence access."""

from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.digest_types import Digest, DigestWeeklySynthesis, DigestWeeklyTopic
from insight.models import AuditEvent

from .test_digest_sources_ui import source_digest

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


async def test_weekly_synthesis_leads_before_optional_article_details(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: weekly leads with the week's synthesis instead of repeating a daily article."""
    base = source_digest(ui_env)
    story = base.stories[0].model_copy(
        update={
            'topic': 'Software exposure',
            'evidence_basis': 'The saved advisory describes a software flaw.',
        }
    )
    synthesis = DigestWeeklySynthesis(
        topics=(
            DigestWeeklyTopic(
                key='software',
                name='Software exposure',
                reports=1,
                publisher_families=1,
                evidence_groups=1,
                pattern='isolated',
                body='One distinct report in this week describes a software flaw.',
                why_matters='Check whether the named software is in use.',
                what_to_check='Compare affected versions with the inventory.',
                evidence=story.evidence,
            ),
        ),
        basis='Shared report origins are grouped. These are reporting patterns, not attack counts.',
        comparison_note='The prior week lacks enough coverage to show a change.',
    )
    end = datetime.fromisoformat(base.window_end)
    weekly = Digest.model_validate_json(
        base.model_copy(
            update={
                'cadence': 'weekly',
                'window_start': (end - timedelta(days=7)).isoformat(),
                'evidence_policy': 'weekly-synthesis-v1',
                'weekly_synthesis': synthesis,
                'headline': 'The week in view: software exposure',
                'summary': (
                    'The available weekly evidence covers one software issue.',
                    'Treat it as one finding.',
                ),
                'stories': (story,),
                'context_stories': (),
            }
        ).model_dump_json()
    )
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: weekly)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor = User(ui_env.client)
    await visitor.open('/')
    with visitor.scope(marker='digest-lead'):
        await visitor.should_see('The week in view: software exposure')
        await visitor.should_not_see(story.title)
    await visitor.should_see(marker='digest-weekly-synthesis')
    with visitor.scope(marker='digest-weekly-synthesis'):
        await visitor.should_see("The week's threat landscape")
        await visitor.should_see('Limited reporting')
        await visitor.should_see('1 distinct report · 1 publisher group')
        await visitor.should_see(synthesis.topics[0].what_to_check)
        await visitor.should_see(synthesis.comparison_note)
        await visitor.should_not_see('The Record')
    details = visitor.find(marker='weekly-detail-stories').elements.pop()
    assert isinstance(details, ui.expansion)
    assert details.value is False
    assert visitor.find(marker='digest-weekly-synthesis').elements.pop().id < details.id
    details.open()
    with visitor.scope(marker='weekly-detail-stories'):
        await visitor.should_see(story.title)
    with visitor.scope(marker='digest-weekly-synthesis'):
        await visitor.should_see(kind=ui.expansion, content='Reports behind this theme')
        visitor.find(kind=ui.expansion, content='Reports behind this theme').elements.pop().open()
        await visitor.should_see(kind=ui.button, content='Synthetic vendor advisory · Vendor research')
        visitor.find(kind=ui.button, content='Synthetic vendor advisory · Vendor research').click()
    with visitor.scope(marker='document-detail'):
        await visitor.should_see('Synthetic vendor advisory')
    await visitor.should_see(kind=ui.button, content='Back to results')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


async def test_old_weekly_editions_keep_their_original_article_view(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: archived weekly editions must not acquire a newly inferred synthesis on read."""
    base = source_digest(ui_env)
    end = datetime.fromisoformat(base.window_end)
    archived = base.model_copy(
        update={
            'cadence': 'weekly',
            'window_start': (end - timedelta(days=7)).isoformat(),
        }
    )
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: archived)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-priorities')
    await visitor.should_see(archived.headline)
    await visitor.should_not_see(marker='digest-weekly-synthesis')
