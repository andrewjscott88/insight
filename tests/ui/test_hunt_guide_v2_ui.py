"""Typed planning criteria appear in the workspace and participate in checked downloads."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui.testing.user import User

from insight import services
from insight.hunt_guide import HuntGuide
from insight.hunt_guide_hunts import Criterion
from insight.hunt_guide_identity import identify

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_hunt_download_boundaries import build_theme

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


async def test_typed_criteria_render_and_require_review_before_a_changed_download(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a typed-only change must not deliver a file from an older prose preview."""
    real = services.hunt_guide
    revised = False
    replacement = 'Missing required events leaves this check unknown.'

    def guide(*args: Any, **kwargs: Any) -> HuntGuide:
        result = real(*args, **kwargs)
        if revised:
            hunt = replace(result.hunts[0], null_criteria=(Criterion(replacement),))
            result = identify(
                replace(result, hunts=(hunt, *result.hunts[1:])),
                attack_release=result.attack_release,
                build_commit=result.build_commit,
            )
        return result

    monkeypatch.setattr(services, 'hunt_guide', guide)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await build_theme(visitor)
    await visitor.should_see('No matching results:')
    with visitor.scope(marker='hunt-guide-preview'):
        await visitor.should_see('A result with no matches covers only the systems and dates searched.')
        await visitor.should_see('Supporting result:')
    downloads = record_downloads(visitor, monkeypatch)
    revised = True
    visitor.find(marker='hunt-guide-markdown').click()
    await visitor.should_see('The guide changed.', retries=50)
    await visitor.should_see('Structured planning facts changed.')
    assert not downloads
    await visitor.should_see(replacement)
    with visitor.scope(marker='hunt-guide-preview'):
        await visitor.should_see(replacement)
    visitor.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    assert replacement in download_text(downloads[0])
