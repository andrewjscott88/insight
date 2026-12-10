"""The real workspace shows the ranked groups and all-group technique basis."""

from __future__ import annotations

import pytest
from nicegui.testing.user import User

from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_telecom_preview_explains_salt_typhoon_and_full_sector_method_counts(user: User) -> None:
    """Regression: a no-report sector guide must show relevant catalog groups beyond alphabetic selection."""
    await choose(user, 'hunt-guide-kind', 'industry')
    await choose(user, 'hunt-guide-subject', 'telecommunications')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Rank 2: Salt Typhoon (G1045)')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Rank 2: Salt Typhoon (G1045)')
        await user.should_see('Mapping priority: MITRE ATT&CK')
        await user.should_see('all 26 distinct catalog groups')
        await user.should_see('cited sector catalog groups')
