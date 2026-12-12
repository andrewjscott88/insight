"""Coverage stays readable and rechecks current access before exposing another page."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User

from insight import services
from insight.hunt_guide import HuntGuide
from insight.hunt_guide_identity import identify
from insight.schemas import ActorLinkInput, DocumentInput

from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def build_actor(user: User) -> None:
    await choose(user, 'hunt-guide-kind', 'actor')
    await choose(user, 'hunt-guide-subject', 'G0016')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see(marker='hunt-guide-coverage')


async def test_coverage_panel_pages_the_whole_ranked_set(user: User) -> None:
    await build_actor(user)
    with user.scope(marker='hunt-guide-coverage'):
        await user.should_see('Techniques in scope: 66')
        await user.should_see('With a shown playbook: 2')
        await user.should_see('Runnable here: Not assessed')
        await user.should_see('Outside the 12-technique detail cap: 54')
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    await user.should_see('Full technique list')
    await user.should_see('Showing 1 to 25 of 66 techniques.')
    await user.should_see(marker='coverage-next')
    user.find(marker='coverage-next').click()
    await user.should_see('Showing 26 to 50 of 66 techniques.')
    await user.should_see(marker='coverage-previous')
    user.find(marker='coverage-previous').click()
    await user.should_see('Showing 1 to 25 of 66 techniques.')


async def test_generic_guide_has_the_panel_and_no_claim_of_runnable_queries(user: User) -> None:
    await choose(user, 'hunt-guide-kind', 'theme')
    await choose(user, 'hunt-guide-subject', 'ransomware')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see(marker='hunt-guide-coverage')
    with user.scope(marker='hunt-guide-coverage'):
        await user.should_see('With a shown playbook: 0')
        await user.should_see('Runnable here: Not assessed')
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    await user.should_see('This kind of guide has no query playbooks yet.')


async def test_parent_inference_is_visible_in_the_guide_and_full_technique_list(
    user: User, ui_env: SimpleNamespace
) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(title='Parent method source', body='T1059', source_name='Fixture', tlp='GREEN'),
        )
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    await build_actor(user)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Parent match: subject T1059; template T1059.001.')
        await user.should_see('This is a planning inference, not a new method attributed to the subject.')
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    with user.scope(marker='coverage-technique-T1059'):
        await user.should_see('Parent match to T1059.001 (encoded-powershell). This is a planning inference.')


async def test_a_lowered_limit_clears_old_rows_and_restarts_review(
    user: User, ui_env: SimpleNamespace
) -> None:
    """Regression: clicking Next after a label ceiling changes must not expose old private rows."""
    with ui_env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(title='Private coverage source', body='T0800', source_name='Fixture', tlp='AMBER'),
        )
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    await build_actor(user)
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    await user.should_see(marker='coverage-technique-T0800')
    ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='GREEN')
    await user.should_see(marker='coverage-next')
    user.find(marker='coverage-next').click()
    await user.should_see('The guide changed or needs a new review. Start from its first page.')
    await user.should_not_see(marker='coverage-technique-T0800')
    await user.should_see(marker='coverage-in-scope', content='Techniques in scope: 66')
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    await user.should_see('Showing 1 to 25 of 66 techniques.')
    await user.should_not_see(marker='coverage-technique-T0800')


async def test_permission_loss_clears_the_open_page(user: User, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: revoked access must clear the old page before a callback returns."""
    await build_actor(user)
    await user.should_see(marker='coverage-open')
    user.find(marker='coverage-open').click()
    await user.should_see(marker='coverage-next')
    panel = user.find(marker='coverage-techniques').elements.pop()
    assert isinstance(panel, ui.column)
    from insight.ui.workspace import Workspace

    monkeypatch.setattr(Workspace, 'authorized', lambda _self: False)
    user.find(marker='coverage-next').click()
    await user.should_not_see('Showing 1 to 25 of 66 techniques.')
    assert not panel.default_slot.children


async def test_typed_query_display_coverage_and_copy_share_current_examples(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: typed query edits must control both displayed coverage and clipboard membership."""
    real = services.hunt_guide
    text = 'DeviceProcessEvents\n| take 1'

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        result = real(*args, **kwargs)
        hunt = result.hunts[0]
        changed = replace(hunt, detections=(replace(hunt.detections[0], text=text), *hunt.detections[1:]))
        return identify(
            replace(result, hunts=(changed, *result.hunts[1:])), attack_release=result.attack_release
        )

    monkeypatch.setattr(services, 'hunt_guide', guide)
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    await build_actor(user)
    await user.should_see(marker='coverage-with-example', content='With a shown playbook: 1')
    await user.should_see('Some shown queries have no exact template match. They earn no coverage credit.')
    await user.should_see(marker='hunt-query-0')
    panel = user.find(marker='hunt-query-0').elements.pop()
    assert isinstance(panel, ui.expansion)
    panel.open()
    await user.should_see(marker='hunt-query-code-0', content=text)
    await user.should_see(marker='hunt-query-copy-0')
    user.find(marker='hunt-query-copy-0').click()
    assert copied == [text]


async def test_retained_copy_button_rechecks_current_typed_membership(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a legacy query copy cannot authorize a button after the typed example is removed."""
    real = services.hunt_guide
    removed = False

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        result = real(*args, **kwargs)
        if removed:
            hunt = replace(result.hunts[0], detections=result.hunts[0].detections[1:])
            return identify(
                replace(result, hunts=(hunt, *result.hunts[1:])), attack_release=result.attack_release
            )
        return result

    monkeypatch.setattr(services, 'hunt_guide', guide)
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    await build_actor(user)
    await user.should_see(marker='hunt-query-0')
    panel = user.find(marker='hunt-query-0').elements.pop()
    assert isinstance(panel, ui.expansion)
    panel.open()
    await user.should_see(marker='hunt-query-copy-0')
    removed = True
    user.find(marker='hunt-query-copy-0').click()
    assert copied == []
    await user.should_see('This example is no longer available. Build the guide again.')
