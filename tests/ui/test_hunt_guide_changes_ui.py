"""Reviewing a saved guide is explicit, currently authorized, and never an automatic page write."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select, update

from insight import services
from insight.models import Document, HuntGuideSnapshot, HuntPackage
from insight.schemas import ActorLinkInput, HuntPackageInput

from ..unit.test_hunt_guide_changes import saved_actor
from ..unit.test_threat_guides import report
from .hunt_downloads import eventually

pytestmark = pytest.mark.ui


async def open_package(user: User, package_id: str) -> None:
    await user.open('/')
    await user.should_see(marker=f'hunt-package-{package_id}')
    with user.scope(marker=f'hunt-package-{package_id}'):
        user.find(kind=ui.button).click()
    await user.should_see(marker='hunt-guide-check-changes')


async def open_current_guide(user: User) -> None:
    previous = user.find(marker='hunt-guide-review').elements.pop()
    assert isinstance(previous, ui.button)
    user.find(marker='hunt-guide-current').click()
    await user.should_see(marker='hunt-guide-current-dialog')
    # The dialog is created before the background refresh replaces the review button.
    await eventually(
        lambda: any(
            isinstance(button, ui.button) and button is not previous and button.enabled
            for button in user.find(marker='hunt-guide-review').elements
        ),
        'the rebuilt review button to become enabled after preview',
    )


async def test_legacy_package_has_no_fabricated_baseline(user: User, ui_env: SimpleNamespace) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        package_id = services.create_hunt_package(
            db, HuntPackageInput(title='Older package', hypothesis='A retained plan', tlp='GREEN')
        ).id
    await open_package(user, package_id)
    await user.should_not_see(marker='hunt-package-plan')
    user.find(marker='hunt-guide-check-changes').click()
    await user.should_see('No guide comparison was saved with this package.')
    await user.should_not_see(marker='hunt-guide-review')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 0


async def test_current_guide_must_be_opened_before_an_explicit_review_is_saved(
    user: User, ui_env: SimpleNamespace
) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        package_id, _ = saved_actor(db)
        new = report(db, 'Fresh guide evidence', 'T1059.001.', tlp='GREEN')
        services.link_report(db, 'G1017', ActorLinkInput(document_id=new.id, tlp='GREEN'))
    await open_package(user, package_id)
    user.find(marker='hunt-guide-check-changes').click()
    await user.should_see('The guide content changed since this review.')
    button = user.find(marker='hunt-guide-review').elements.pop()
    assert isinstance(button, ui.button)
    assert not button.enabled
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 1
    await open_current_guide(user)
    # Refreshing the review button must not delete the dialog owned by the outer panel.
    current_dialog = user.find(marker='hunt-guide-current-dialog').elements.pop()
    assert isinstance(current_dialog, ui.dialog)
    assert current_dialog.value
    with user.scope(marker='hunt-guide-current-dialog'):
        await user.should_see('Fresh guide evidence')
        user.find('Done').click()
    await open_current_guide(user)
    # Reopening replaces the prior closed dialog rather than retaining duplicate markers/content.
    assert len(user.find(marker='hunt-guide-current-dialog').elements) == 1
    with user.scope(marker='hunt-guide-current-dialog'):
        await user.should_see('Fresh guide evidence')
        user.find('Done').click()
    button = user.find(marker='hunt-guide-review').elements.pop()
    assert isinstance(button, ui.button)
    assert button.enabled
    user.find(marker='hunt-guide-review').click()
    await user.should_see('Guide review saved. Earlier reviews are kept.')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 2
        package = db.get(HuntPackage, package_id)
        assert package is not None
        assert package.status == 'draft'


async def test_hiding_only_a_historical_source_clears_the_cached_comparison_before_preview(
    user: User, ui_env: SimpleNamespace
) -> None:
    """Regression: a still-readable current guide must not re-render a now-hidden removed source title."""
    with ui_env.app.state.session_factory.begin() as db:
        package_id, old_id = saved_actor(db)
        db.execute(update(Document).where(Document.id == old_id).values(is_current=False))
        new = report(db, 'Current unchanged evidence', 'T1059.001.', tlp='GREEN')
        services.link_report(db, 'G1017', ActorLinkInput(document_id=new.id, tlp='GREEN'))
    ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='GREEN')
    await open_package(user, package_id)
    user.find(marker='hunt-guide-check-changes').click()
    await user.should_see('The guide content changed since this review.')
    with ui_env.app.state.session_factory.begin() as db:
        db.execute(update(Document).where(Document.id == old_id).values(tlp='AMBER'))
    user.find(marker='hunt-guide-current').click()
    await user.should_see('The guide is no longer available as shown. Check its changes again.')
    await user.should_not_see(marker='hunt-package-plan')
    await user.should_not_see(marker='hunt-guide-changes')
    await user.should_not_see(marker='hunt-guide-review')
    await user.should_not_see(marker='hunt-guide-current-dialog')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 1


async def test_evidence_changed_after_preview_cannot_be_acknowledged_by_stale_button(
    user: User, ui_env: SimpleNamespace
) -> None:
    """Regression: opening a guide is a review precondition, not authority to save later unseen evidence."""
    with ui_env.app.state.session_factory.begin() as db:
        package_id, _ = saved_actor(db)
    await open_package(user, package_id)
    user.find(marker='hunt-guide-check-changes').click()
    await user.should_see('The guide content hash is unchanged.')
    await open_current_guide(user)
    with user.scope(marker='hunt-guide-current-dialog'):
        user.find('Done').click()
    with ui_env.app.state.session_factory.begin() as db:
        late = report(db, 'Evidence after review', 'T1486.', tlp='GREEN')
        services.link_report(db, 'G1017', ActorLinkInput(document_id=late.id, tlp='GREEN'))
    user.find(marker='hunt-guide-review').click()
    await user.should_see('This review could not be saved. Check the guide again before saving.')
    with user.scope(marker='hunt-guide-changes'):
        await user.should_not_see(marker='hunt-guide-review')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(HuntGuideSnapshot)) == 1
