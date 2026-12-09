"""The workspace presents the shared evidence block once and no empty platform advice."""

from __future__ import annotations

import pytest
from nicegui import ui
from nicegui.testing.user import User

from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


@pytest.mark.parametrize(
    ('ref', 'name', 'has_queries'), [('G1045', 'Salt Typhoon', False), ('G0069', 'MuddyWater', True)]
)
async def test_preview_has_one_limits_block_and_only_available_platform_notes(
    user: User, ref: str, name: str, has_queries: bool
) -> None:
    """Regression: empty previews advertised languages and query panels repeated the execution caveat."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type(name)
    await user.should_see(marker=f'hunt-guide-match-{ref}')
    user.find(marker=f'hunt-guide-match-{ref}').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see(f'Threat hunt guide: {name}')
    await user.should_see('Gaps and limits')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Gaps and limits')
        await user.should_see('No search, exploit or rule has run.')
        assert len(user.find('Gaps and limits').elements) == 1
        assert len(user.find('No search, exploit or rule has run.').elements) == 1
        if has_queries:
            await user.should_see(marker='hunt-query-0')
            panel = user.find(marker='hunt-query-0').elements.pop()
            assert isinstance(panel, ui.expansion)
            panel.open()
            await user.should_see(marker='hunt-query-code-0')
            await user.should_see('Check the named tables and fields before using this example.')
            await user.should_not_see('Nothing runs in Insight.')
        else:
            for language in ('KQL', 'SPL', 'EQL', 'Lucene'):
                await user.should_not_see(language)
            await user.should_not_see(marker='hunt-query-0')
