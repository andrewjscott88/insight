"""Technical findings lead the brief; provenance stays inspectable without filling the first screen."""

from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.digest_types import Digest
from insight.models import AuditEvent

from .test_digest_sources_ui import source_digest

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


async def test_technical_stories_lead_with_findings_actions_and_linked_evidence(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: technical summaries must show their value before collection and publisher statistics."""
    base = source_digest(ui_env)
    story = base.stories[0].model_copy(
        update={
            'topic': 'Software exposure',
            'evidence_basis': 'Based on the saved technical report; impact needs local checks.',
        }
    )
    digest = Digest.model_validate_json(
        base.model_copy(
            update={
                'evidence_policy': 'technical-stories-v1',
                'stories': (story,),
                'context_stories': (),
            }
        ).model_dump_json()
    )
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see('What deserves your attention')
    await visitor.should_see('4 reports from 2 sources in this window · 1 story selected')
    with visitor.scope(marker='digest-priorities'):
        for label in (
            'Software exposure',
            'What was found',
            story.body,
            story.why_matters,
            'What to check',
            story.what_to_check,
        ):
            await visitor.should_see(label)
        await visitor.should_not_see('The Record')
    await visitor.should_not_see(marker='digest-news-context')
    cards = visitor.find(marker='digest-priorities').elements.pop()
    details = visitor.find(marker='digest-source-details').elements.pop()
    assert cards.id < details.id
    assert isinstance(details, ui.expansion)
    assert details.value is False
    details.open()
    await visitor.should_see('1 report eligible for priorities out of 4 current reports.')
    await visitor.should_see('1 of 2 source checks failed.')
    visitor.find(kind=ui.expansion, content='Why this priority was chosen').elements.pop().open()
    await visitor.should_see(story.evidence_basis)
    visitor.find(kind=ui.button, content='Synthetic vendor advisory · Vendor research').click()
    with visitor.scope(marker='document-detail'):
        await visitor.should_see('Synthetic vendor advisory')
    await visitor.should_see(kind=ui.button, content='Back to results')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
