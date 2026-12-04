"""The same static example is visible, copyable and downloadable without executing it."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any, Literal

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide
from insight.models import AuditEvent

from .conftest import sign_in
from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_threat_hunt import choose
from .test_workspace import record_navigation

pytestmark = pytest.mark.ui
QUERY = (
    'DeviceProcessEvents\n'
    '| where ProcessCommandLine contains @"C:\\Windows\\System32"\n'
    '    or ProcessCommandLine contains "https://example.org/a"\n'
    '\n'
    '| extend note = "<script>example</script>"\n'
    '| project DeviceName, note'
)


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR', **getattr(request, 'param', {})}


@pytest.mark.parametrize('signed_in', [False, True], ids=['public', 'operator'])
@pytest.mark.parametrize(
    ('language', 'platform'),
    [
        ('kql', 'Microsoft Defender KQL'),
        ('spl', 'Splunk SPL'),
        ('elastic-eql', 'Elastic EQL'),
        ('security-onion', 'Security Onion Hunt (OQL / Lucene)'),
    ],
)
async def test_query_display_copy_and_files_keep_the_same_exact_syntax(
    ui_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    signed_in: bool,
    language: Literal['kql', 'spl', 'elastic-eql', 'security-onion'],
    platform: str,
) -> None:
    """Regression: prose renderers must not collapse, escape or defang an example search."""
    query = GuideQuery('Check the process chain', language, QUERY)

    def guide(db: Session, kind: str, ref: str, *, max_tlp: str | None = None) -> HuntGuide:
        assert max_tlp == 'CLEAR'
        return HuntGuide(
            kind,
            ref,
            'Synthetic structured hunt',
            'Use current evidence to review the example.',
            'CLEAR',
            '2026-12-04T16:00:00+00:00',
            (GuideSection('Check one', ('Hypothesis: unusual process activity.',), (query,)),),
        )

    monkeypatch.setattr(services, 'hunt_guide', guide)
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    if signed_in:
        await sign_in(ui_env.client)
    reader = User(ui_env.client)
    await reader.open('/')
    await choose(reader, 'hunt-guide-subject', 'ransomware')
    await reader.should_see(marker='hunt-guide-build')
    reader.find(marker='hunt-guide-build').click()
    await reader.should_see('Synthetic structured hunt')
    await reader.should_see(marker='hunt-query-0')
    panel = reader.find(marker='hunt-query-0').elements.pop()
    assert isinstance(panel, ui.expansion)
    assert panel.text == platform
    assert not panel.value
    panel.open()
    await reader.should_see(marker='hunt-query-code-0')
    display = reader.find(marker='hunt-query-code-0').elements.pop()
    assert isinstance(display, ui.label)
    assert display.tag == 'pre'
    assert display.text == QUERY
    assert display.props['aria-label'] == query.title
    await reader.should_see(marker='hunt-query-copy-0')
    reader.find(marker='hunt-query-copy-0').click()
    assert copied == [QUERY]
    downloads = record_downloads(reader, monkeypatch)
    for marker in ('hunt-guide-markdown', 'hunt-guide-pdf'):
        await reader.should_see(marker=marker)
        reader.find(marker=marker).click()
    await wait_for_downloads(downloads, 2)
    markdown = download_text(downloads[0])
    assert f'```{language}\n{QUERY}\n```' in markdown
    pdf = download_text(downloads[1])
    for line in QUERY.splitlines():
        assert line in pdf
    assert '<script>example</script>' in pdf
    await reader.should_not_see(kind=ui.button, content='Run query')


@pytest.mark.parametrize('ui_settings', [{'public_view': False, 'max_tlp': 'AMBER+STRICT'}], indirect=True)
@pytest.mark.parametrize('change', ['lowered-limit', 'revoked-session', 'missing-focus', 'public-off'])
async def test_copy_rechecks_current_access_and_query_membership(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """A retained button cannot copy an example chosen only by now-private or missing evidence."""
    query = GuideQuery('Private evidence example', 'kql', QUERY)
    available = True
    limits: list[str | None] = []

    def guide(db: Session, kind: str, ref: str, *, max_tlp: str | None = None) -> HuntGuide:
        limits.append(max_tlp)
        if not available:
            raise LookupError(ref)
        return HuntGuide(
            kind,
            ref,
            'Synthetic structured hunt',
            'Use current evidence to review the example.',
            'CLEAR' if max_tlp == 'CLEAR' else 'AMBER',
            '2026-12-04T16:00:00+00:00',
            (GuideSection('Check one', (), () if max_tlp == 'CLEAR' else (query,)),),
        )

    monkeypatch.setattr(services, 'hunt_guide', guide)
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    await user.open('/')
    await choose(user, 'hunt-guide-subject', 'ransomware')
    user.find(marker='hunt-guide-build').click()
    await user.should_see(marker='hunt-query-0')
    panel = user.find(marker='hunt-query-0').elements.pop()
    assert isinstance(panel, ui.expansion)
    panel.open()
    await user.should_see(marker='hunt-query-copy-0')
    navigation = record_navigation(user, monkeypatch)
    if change == 'lowered-limit':
        ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='CLEAR')
    elif change == 'missing-focus':
        available = False
    else:
        if change == 'revoked-session':
            # Keep the permissive instance ceiling to isolate the caller's new CLEAR limit.
            object.__setattr__(ui_env.app.state.settings, 'public_view', True)
        with ui_env.app.state.session_factory.begin() as db:
            services.end_all_operator_sessions(db)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    user.find(marker='hunt-query-copy-0').click()
    assert copied == []
    if change == 'public-off':
        assert {target for target, _ in navigation} == {'/login'}
        assert len(limits) == 1
    else:
        await user.should_see('This example is no longer available. Build the guide again.')
        assert len(limits) == 2
        if change != 'missing-focus':
            assert limits[-1] == 'CLEAR'
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
