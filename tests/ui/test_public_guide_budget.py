"""Visitors' hunt-guide callbacks are budgeted per address, and guide files render off the event loop."""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide, to_pdf
from insight.models import AuditEvent
from insight.ratelimit import PUBLIC_GUIDE, Policy
from insight.ui import threat_hunt
from insight.ui import workspace as workspace_module
from insight.ui.workspace import TOO_MANY_REQUESTS

from .hunt_downloads import download_text, record_downloads, wait_for_downloads
from .test_roles_ui import open_as
from .test_threat_hunt import choose

pytestmark = pytest.mark.ui
QUERY = 'DeviceProcessEvents\n| where FileName =~ "rundll32.exe"'


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR', **getattr(request, 'param', {})}


def synthetic_guide(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A small guide with one example query; returns the list the clipboard writes go to."""
    query = GuideQuery('Check the process chain', 'kql', QUERY)

    def guide(db: Session, kind: str, ref: str, *, max_tlp: str | None = None) -> HuntGuide:
        return HuntGuide(
            kind,
            ref,
            'Synthetic budget hunt',
            'Use current evidence to review the example.',
            'CLEAR',
            '2026-12-04T16:00:00+00:00',
            (GuideSection('Check one', ('Hypothesis: unusual process activity.',), (query,)),),
        )

    monkeypatch.setattr(services, 'hunt_guide', guide)
    copied: list[str] = []
    monkeypatch.setattr(ui.clipboard, 'write', copied.append)
    return copied


async def build(reader: User, ready: str = 'Synthetic budget hunt') -> None:
    await choose(reader, 'hunt-guide-subject', 'ransomware')
    await reader.should_see(marker='hunt-guide-build')
    reader.find(marker='hunt-guide-build').click()
    await reader.should_see(ready)


async def copy_first_query(reader: User) -> None:
    await reader.should_see(marker='hunt-query-0')
    panel = reader.find(marker='hunt-query-0').elements.pop()
    assert isinstance(panel, ui.expansion)
    panel.open()
    await reader.should_see(marker='hunt-query-copy-0')
    reader.find(marker='hunt-query-copy-0').click()


def test_the_visitor_budget_allows_a_normal_session_but_bounds_a_script() -> None:
    # Building, copying a few examples and downloading both files fits; a loop of renders does not.
    assert 10 <= PUBLIC_GUIDE.limit <= 30
    assert PUBLIC_GUIDE.window == 60


async def test_visitor_builds_copies_and_downloads_share_one_budget_per_address(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a visitor's build, copy and download callbacks were never counted against any limit,
    so one open page could ask for guide PDFs in a loop."""
    monkeypatch.setattr(workspace_module, 'PUBLIC_GUIDE', Policy('public-guide', 3, 3600))
    copied = synthetic_guide(monkeypatch)
    visitor = User(ui_env.client)
    await visitor.open('/')
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    await build(visitor)  # 1 of 3
    await copy_first_query(visitor)  # 2 of 3
    assert copied == [QUERY]
    downloads = record_downloads(visitor, monkeypatch)
    await visitor.should_see(marker='hunt-guide-markdown')
    visitor.find(marker='hunt-guide-markdown').click()  # 3 of 3
    await wait_for_downloads(downloads, 1)
    assert 'Synthetic budget hunt' in download_text(downloads[0])

    visitor.find(marker='hunt-guide-pdf').click()
    await visitor.should_see(TOO_MANY_REQUESTS)
    visitor.find(marker='hunt-query-copy-0').click()
    visitor.find(marker='hunt-guide-build').click()
    assert copied == [QUERY]
    assert len(downloads) == 1
    # The refused build kept the guide on screen rather than clearing it.
    await visitor.should_see('Synthetic budget hunt')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before

    # People who are signed in are not counted against the visitors' budget for the same address.
    analyst, _ = await open_as(ui_env, 'analyst')
    await build(analyst)
    downloads = record_downloads(analyst, monkeypatch)
    await analyst.should_see(marker='hunt-guide-pdf')
    analyst.find(marker='hunt-guide-pdf').click()
    await wait_for_downloads(downloads, 1)
    assert downloads[0][1] == 'hunt-guide-theme-ransomware.pdf'


@pytest.mark.parametrize('signed_in', [False, True], ids=['visitor', 'analyst'])
async def test_guide_files_are_rendered_outside_the_event_loop(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, signed_in: bool
) -> None:
    """Regression: a large PDF was rendered inside the button callback, holding up every open page."""
    loop_thread = threading.current_thread()
    rendered_on: list[threading.Thread] = []
    real_pdf = to_pdf

    def recording_pdf(guide: HuntGuide) -> bytes:
        rendered_on.append(threading.current_thread())
        return real_pdf(guide)

    monkeypatch.setattr(threat_hunt, 'to_pdf', recording_pdf)
    synthetic_guide(monkeypatch)
    if signed_in:
        reader, _ = await open_as(ui_env, 'analyst')
    else:
        reader = User(ui_env.client)
        await reader.open('/')
    await build(reader)
    downloads = record_downloads(reader, monkeypatch)
    await reader.should_see(marker='hunt-guide-pdf')
    reader.find(marker='hunt-guide-pdf').click()
    await wait_for_downloads(downloads, 1)
    assert rendered_on
    assert all(thread is not loop_thread for thread in rendered_on)
    assert 'Synthetic budget hunt' in download_text(downloads[0])
