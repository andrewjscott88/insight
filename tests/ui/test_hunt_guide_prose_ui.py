"""The workspace sends the same copyable fixed references in actual download bytes."""

import pytest
from nicegui.testing.user import User

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_regression_workspace_reference_downloads(user: User, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: workspace Markdown downloads defanged official technique links and schema fields."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type('MuddyWater')
    await user.should_see(marker='hunt-guide-match-G0069')
    user.find(marker='hunt-guide-match-G0069').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Threat hunt guide: MuddyWater')
    downloads = record_downloads(user, monkeypatch)
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await user.should_see(marker=marker)
        user.find(marker=marker).click()
    await wait_for_downloads(downloads, 2)
    markdown, pdf = (download_text(item) for item in downloads)
    assert '<https://attack.mitre.org/techniques/T1059/001/>' in markdown
    assert '`process.command_line`' in markdown
    assert 'https://attack.mitre.org/techniques/T1059/001/' in pdf
    assert 'process.command_line' in pdf
    assert 'TLP:CLEAR' in markdown
    assert 'TLP:CLEAR' in pdf
