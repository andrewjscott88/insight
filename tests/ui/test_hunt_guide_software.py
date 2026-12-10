"""The analyst sees an empty actor catalog and software provenance before downloading (R13)."""

from __future__ import annotations

import pytest
from nicegui.testing.user import User

from insight.hunt_guide_software import EMPTY_CATALOG

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_empty_actor_preview_and_download_show_software_planning(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the zero-technique actor preview gave no useful, sourced fallback or gap notice."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type('DragonOK')
    await user.should_see(marker='hunt-guide-match-G0017')
    user.find(marker='hunt-guide-match-G0017').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Threat hunt guide: DragonOK')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see(EMPTY_CATALOG)
        await user.should_see('Software-derived planning')
        await user.should_see('PoisonIvy')
        await user.should_see('PlugX')
        await user.should_see('Logs and data to gather')
        await user.should_not_see('Playbook 1')
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    content = download_text(downloads[0])
    assert 'No direct techniques are mapped' in content
    assert 'Software-derived planning' in content
    assert 'S0012' in content
    assert 'S0013' in content
