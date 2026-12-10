"""The same sourced catalog context is visible in a real hunt-guide preview and its download."""

from __future__ import annotations

import pytest
from nicegui.testing.user import User

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui


@pytest.mark.parametrize(
    ('kind', 'ref', 'name', 'phrase'),
    [
        ('actor', 'G0016', 'APT29', 'APT29 is threat group that has been attributed'),
        (
            'software',
            'S0154',
            'Cobalt Strike',
            'Cobalt Strike is a commercial, full-featured, remote access tool',
        ),
    ],
)
async def test_preview_and_download_keep_sourced_subject_description(
    user: User, monkeypatch: pytest.MonkeyPatch, kind: str, ref: str, name: str, phrase: str
) -> None:
    """Regression: the Why section should show the selected subject's catalog facts, not only fixed advice."""
    await choose(user, 'hunt-guide-kind', kind)
    await user.should_see(marker='hunt-guide-query')
    user.find(marker='hunt-guide-query').type(name)
    await user.should_see(marker=f'hunt-guide-match-{ref}')
    user.find(marker=f'hunt-guide-match-{ref}').click()
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Your guide is ready.')
    await user.should_see(f'Threat hunt guide: {name}')
    await user.should_see(f'Source id: attack:{ref}. Catalog description:')
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see(phrase)
        await user.should_see(f'Source id: attack:{ref}.')
        if kind == 'software':
            await user.should_see('Software first seen: unknown; last seen: unknown.')
    downloads = record_downloads(user, monkeypatch)
    await user.should_see(marker='hunt-guide-markdown')
    user.find(marker='hunt-guide-markdown').click()
    await wait_for_downloads(downloads, 1)
    text = download_text(downloads[0])
    assert f'Source id: attack:{ref}.' in text
    assert phrase in text
