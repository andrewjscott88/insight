"""The sector preview explains its evidence order and shows groups previously lost to alphabetic caps."""

from __future__ import annotations

import pytest
from nicegui.testing.user import User

from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_telecommunications_preview_shows_salt_typhoon_and_sector_count_reasons(user: User) -> None:
    """Regression: the sector preview must show the same ranked context and methods as downloads."""
    await choose(user, 'hunt-guide-kind', 'industry')
    await choose(user, 'hunt-guide-subject', 'telecommunications')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Salt Typhoon (G1045). Rank 2.')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Salt Typhoon (G1045). Rank 2.')
        await user.should_see('ATT&CK target mappings come first')
        await user.should_see('cited sector groups.')
        await user.should_see('including groups outside the first five.')
