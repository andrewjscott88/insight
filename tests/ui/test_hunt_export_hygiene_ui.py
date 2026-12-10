"""The actual workspace download retains copyable official references and authored field names."""

import pytest
from markdown_it import MarkdownIt
from nicegui.testing.user import User

from insight.threat_library import library

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


async def test_actual_preview_and_download_retain_reference_and_field_text(
    user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the preview showed the original URL/field but its downloaded Markdown corrupted both."""
    await choose(user, 'hunt-guide-kind', 'actor')
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type('APT29')
    await user.should_see(marker='hunt-guide-match-G0016')
    user.find(marker='hunt-guide-match-G0016').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see('Threat hunt guide: APT29')
    reference = library().groups['G0016'].url
    await user.should_see(reference)
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see(reference)
        await user.should_see('process.name')
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    code = [
        child.content
        for token in MarkdownIt().parse(download_text(downloads[0]))
        for child in token.children or ()
        if child.type == 'code_inline'
    ]
    assert reference in code
    assert 'process.name' in code
    assert 'process.command_line' in code
