"""The analyst preview shows the same evidence priority and explanation as exports."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from nicegui import ui
from nicegui.testing.user import User

from insight import services
from insight.schemas import ActorLinkInput, DocumentInput

from .hunt_downloads import eventually
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_preview_shows_report_backed_network_method_and_its_tactic(
    user: User,
    ui_env: SimpleNamespace,
) -> None:
    """Regression: a linked non-Windows method must be visible beyond the actor starter templates."""
    with ui_env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db, DocumentInput(title='Network method', body='T1059.008', source_name='Fixture', tlp='GREEN')
        )
        services.link_report(db, 'G1045', ActorLinkInput(document_id=doc.id))
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type('Salt Typhoon')
    await user.should_see(marker='hunt-guide-search')
    user.find(marker='hunt-guide-search').click()
    await user.should_see(marker='hunt-guide-subject')
    choices = user.find(marker='hunt-guide-subject').elements.pop()
    assert isinstance(choices, ui.select)
    await eventually(lambda: 'G1045' in choices.options, 'Salt Typhoon search result')
    await choose(user, 'hunt-guide-subject', 'G1045')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Tactic: Execution')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Tactic: Execution')
        await user.should_see('T1059.008: Command and Scripting Interpreter: Network Device CLI. Rank 1.')
        await user.should_see('Tagged on 1 current linked report.')
