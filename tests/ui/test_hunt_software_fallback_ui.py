"""Empty actor catalog mappings stay visible in the workspace and downloaded guidance."""

from __future__ import annotations

import pytest
from nicegui.testing.user import User

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_preview_and_download_explain_empty_catalog_and_software_sources(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a group with no direct methods showed a blank plan despite linked software methods."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type('NEODYMIUM')
    await user.should_see(marker='hunt-guide-match-G0055')
    user.find(marker='hunt-guide-match-G0055').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('No direct techniques are listed for this group in the ATT&CK catalog.')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('No direct techniques are listed for this group in the ATT&CK catalog.')
        await user.should_see('Software-derived:')
        await user.should_see('S0176 (Wingbird)')
        await user.should_see('A software link does not prove the group used this method.')
        await user.should_see(marker='hunt-query-0')
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    text = download_text(downloads[0])
    assert 'No direct techniques are listed' in text
    assert 'Software-derived:' in text
    assert 'S0176' in text
    assert 'Wingbird' in text
