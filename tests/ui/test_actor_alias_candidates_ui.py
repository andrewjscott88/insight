"""The workspace makes source review and approval explicit and supports revoking a name."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from nicegui import ui
from nicegui.testing.user import User

from insight import services
from insight.schemas import ActorAliasDecisionInput

from .test_threats import open_guide

pytestmark = pytest.mark.ui


async def test_review_and_reject_a_partial_overlap_name(user: User, ui_env: SimpleNamespace) -> None:
    await user.open('/')
    await open_guide(user, 'G1045', 'Salt Typhoon')
    await user.should_see('Name candidates')
    await user.should_see('RedMike · Partial overlap · pending')
    user.find(kind=ui.button, content='Review RedMike').click()
    await user.should_see('Approve name')
    user.find(kind=ui.textarea, content='Review note').type('Reviewed catalog source')
    user.find(kind=ui.button, content='Approve name').click()
    await user.should_see('Name review saved.')
    await user.should_see('RedMike · Partial overlap · approved')
    with ui_env.app.state.session_factory() as db:
        subject = services.resolve_group(db, 'G1045')
        assert 'RedMike' in subject.names
        assert 'RedMike' not in subject.aliases
    user.find(kind=ui.button, content='Review RedMike').click()
    await user.should_see('Reject name')
    user.find(kind=ui.button, content='Reject name').click()
    await user.should_see('RedMike · Partial overlap · rejected')
    with ui_env.app.state.session_factory() as db:
        assert 'RedMike' not in services.resolve_group(db, 'G1045').names


async def test_existing_review_above_a_lowered_instance_limit_remains_unchanged(
    user: User, ui_env: SimpleNamespace
) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        candidate = next(
            row.candidate.id
            for row in services.actor_alias_candidates(db, 'G1045')
            if row.candidate.name == 'RedMike'
        )
        services.record_actor_alias_decision(
            db,
            'G1045',
            candidate,
            ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='AMBER'),
        )
    ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='GREEN')
    await user.open('/')
    await open_guide(user, 'G1045', 'Salt Typhoon')
    await user.should_see('RedMike · Partial overlap · approved')
    user.find(kind=ui.button, content='Review RedMike').click()
    await user.should_see('This review is above the instance sharing limit and cannot be changed here.')
    await user.should_not_see(kind=ui.select, content='Review sharing label')
    with ui_env.app.state.session_factory() as db:
        current = next(
            row for row in services.actor_alias_candidates(db, 'G1045') if row.candidate.id == candidate
        )
        assert (current.decision, current.tlp, current.revision) == ('approved', 'AMBER', 1)
