"""Saved plans stay separate from later reviews. All three review actions recheck the original."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select, update

from insight import services
from insight.hunt_guide_identity import identify
from insight.models import Document, HuntGuideSnapshot
from insight.schemas import ActorLinkInput
from insight.services import hunt_snapshot_build
from insight.ui.workspace import Workspace

from ..unit.test_hunt_guide_changes import review_payload, saved_actor
from ..unit.test_threat_guides import report
from .test_hunt_guide_changes_ui import open_current_guide, open_package

pytestmark = pytest.mark.ui


def query_text(user: User, marker: str) -> str:
    code = user.find(marker=marker).elements.pop()
    assert isinstance(code, ui.label)
    assert code.tag == 'pre'
    assert code.props['tabindex'] == 0
    assert isinstance(code.text, str)
    return code.text


async def test_original_plan_preserves_plain_query_text_after_review(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: query examples and log requirements were flattened into an editable field or lost."""
    with ui_env.app.state.session_factory.begin() as db:
        guide = services.hunt_guide(db, 'actor', 'G0046', max_tlp='CLEAR')
        first, *others = guide.hunts
        example = replace(first.detections[0], text='  <sample> & "literal"\n  spacing stays  ')
        need = replace(first.data_requirements[0], description='Review the original sample logs.')
        saved = replace(
            first,
            detections=(example, *first.detections[1:]),
            data_requirements=(need, *first.data_requirements[1:]),
        )
        initial = identify(
            replace(guide, hunts=(saved, *others)),
            attack_release=guide.attack_release,
            build_commit=guide.build_commit,
        )
        with monkeypatch.context() as patch:
            patch.setattr(hunt_snapshot_build, 'hunt_guide', lambda *args, **kwargs: initial)
            package_id = services.create_hunt_package_from_guide(db, 'actor', 'G0046', max_tlp='CLEAR').id
    await open_package(user, package_id)
    with user.scope(marker='hunt-package-plan-0'):
        await user.should_see(first.hypotheses[0].statement)
        await user.should_see(need.description)
        await user.should_see('These examples are unverified.')
        await user.should_not_see('Copy query')
        assert query_text(user, 'hunt-package-plan-0-query-0') == example.text
    user.find(marker='hunt-guide-check-changes').click()
    await user.should_see(marker='hunt-plan-changes')
    with user.scope(marker='hunt-plan-changes'):
        await user.should_see('Changes · queries, data needs')
        await user.should_see(need.description)
        await user.should_see(first.data_requirements[0].description)
        await user.should_not_see('Copy query')
        assert query_text(user, 'hunt-plan-before-0-query-0') == example.text
        assert query_text(user, 'hunt-plan-after-0-query-0') == first.detections[0].text
    await open_current_guide(user)
    with user.scope(marker='hunt-guide-current-dialog'):
        user.find('Done').click()
    user.find(marker='hunt-guide-review').click()
    await user.should_see('Guide review saved. Earlier reviews are kept.')
    await user.should_see(marker='hunt-package-plan-0-query-0')
    assert query_text(user, 'hunt-package-plan-0-query-0') == example.text
    await user.should_see(f'Saved guide · {initial.content_hash[:12]}')
    await user.should_not_see(marker='hunt-plan-changes')


@pytest.mark.parametrize('action', ['check', 'preview', 'save'])
async def test_losing_access_only_to_the_original_plan_clears_the_dialog(
    user: User, ui_env: SimpleNamespace, action: str
) -> None:
    """Regression: reading the latest review does not grant access to the original saved fields."""
    with ui_env.app.state.session_factory.begin() as db:
        package_id, old_id = saved_actor(db)
        db.execute(update(Document).where(Document.id == old_id).values(is_current=False))
        new = report(db, 'New baseline', 'T1059.001.', tlp='GREEN')
        services.link_report(db, 'G1017', ActorLinkInput(document_id=new.id, tlp='GREEN'))
        services.review_hunt_guide(db, package_id, review_payload(db, package_id), max_tlp='GREEN')
    await open_package(user, package_id)
    await user.should_see(marker='hunt-package-plan')
    if action != 'check':
        user.find(marker='hunt-guide-check-changes').click()
        await user.should_see(marker='hunt-guide-current')
    if action == 'save':
        await open_current_guide(user)
        with user.scope(marker='hunt-guide-current-dialog'):
            user.find('Done').click()
    ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='GREEN')
    with ui_env.app.state.session_factory.begin() as db:
        db.execute(update(Document).where(Document.id == old_id).values(tlp='AMBER'))
        assert services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN').available
        with pytest.raises(LookupError):
            services.get_hunt_package(db, package_id, max_tlp='GREEN')
    marker = {
        'check': 'hunt-guide-check-changes',
        'preview': 'hunt-guide-current',
        'save': 'hunt-guide-review',
    }
    user.find(marker=marker[action]).click()
    await user.should_see(
        'The guide is no longer available as shown. Check its changes again.'
        if action == 'preview'
        else 'This guide comparison is not available with your current access.'
    )
    await user.should_not_see(marker='hunt-package-plan')
    await user.should_not_see(marker='hunt-edit-save')
    await user.should_not_see(marker='hunt-guide-changes')
    await user.should_not_see(marker='hunt-guide-current-dialog')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 2


@pytest.mark.parametrize('action', ['hunt-guide-check-changes', 'hunt-edit-save'])
async def test_reader_limit_tightened_after_open_clears_original_plan(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        package_id, _ = saved_actor(db)
    await open_package(user, package_id)
    await user.should_see(marker='hunt-package-plan')
    monkeypatch.setattr(Workspace, 'reader_limit', property(lambda self: 'CLEAR'))
    user.find(marker=action).click()
    await user.should_see(
        'This guide comparison is not available with your current access.'
        if action == 'hunt-guide-check-changes'
        else 'This hunt package is no longer available.'
    )
    await user.should_not_see(marker='hunt-package-plan')
    await user.should_not_see(marker='hunt-edit-save')
