"""Public focused briefs keep a CLEAR boundary even when the instance holds AMBER evidence."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.models import AuditEvent
from insight.schemas import DocumentInput

from .conftest import sign_in

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


@pytest.fixture
def brief_reports(ui_env: SimpleNamespace) -> None:
    # Settings refuses PUBLIC_VIEW with a non-CLEAR instance limit. Fault-inject a
    # wider limit after valid startup to prove the reader boundary independently.
    object.__setattr__(ui_env.app.state.settings, 'max_tlp', 'AMBER')
    with ui_env.app.state.session_factory.begin() as db:
        for title, label, cve in (
            ('Public ransomware report', 'CLEAR', 'CVE-2026-12345'),
            ('Private ransomware report', 'AMBER', 'CVE-2026-54321'),
        ):
            doc, _ = services.ingest(
                db,
                DocumentInput(
                    title=title,
                    body=f'Ransomware encrypts files. The report names {cve}.',
                    source_name='Synthetic test reporting',
                    tlp=label,
                ),
            )
            services.add_note(db, doc.id, 'Internal analyst working note.')


async def open_brief(ui_env: SimpleNamespace, signed_in: bool) -> User:
    if signed_in:
        await sign_in(ui_env.client)
    reader = User(ui_env.client)
    await reader.open('/')
    await reader.should_see(marker='digest-explore')
    reader.find(marker='digest-explore').click()
    await reader.should_see(marker='brief-focus-query')
    return reader


async def search(reader: User, text: str) -> ui.select:
    await reader.should_see(marker='brief-focus-query')
    query = reader.find(marker='brief-focus-query').elements.pop()
    assert isinstance(query, ui.input)
    query.set_value(text)
    await reader.should_see(marker='brief-focus-search')
    reader.find(marker='brief-focus-search').click()
    await reader.should_see(marker='brief-focus-match')
    match = reader.find(marker='brief-focus-match').elements.pop()
    assert isinstance(match, ui.select)
    return match


@pytest.mark.parametrize('signed_in', [False, True], ids=['public', 'operator'])
async def test_focus_choices_follow_the_reader_not_the_instance(
    ui_env: SimpleNamespace, brief_reports: None, signed_in: bool
) -> None:
    """Regression: public search choices exposed restricted report titles on an AMBER instance."""
    reader = await open_brief(ui_env, signed_in)
    match = await search(reader, 'ransomware')
    assert isinstance(match.options, dict)
    labels = tuple(match.options.values())
    assert any('Public ransomware report' in label for label in labels)
    assert any('Private ransomware report' in label for label in labels) is signed_in


@pytest.mark.parametrize('signed_in', [False, True], ids=['public', 'operator'])
async def test_focused_brief_counts_and_evidence_follow_the_reader(
    ui_env: SimpleNamespace, brief_reports: None, signed_in: bool
) -> None:
    """Regression: a public theme brief counted and listed AMBER reports when the instance allowed them."""
    reader = await open_brief(ui_env, signed_in)
    with ui_env.app.state.session_factory() as db:
        audits = db.scalar(select(func.count()).select_from(AuditEvent))
    match = await search(reader, 'ransomware')
    assert isinstance(match.options, dict)
    match.set_value(next(key for key, label in match.options.items() if label == 'Threat type · Ransomware'))
    await reader.should_see(marker='brief-focus-show')
    reader.find(marker='brief-focus-show').click()
    await reader.should_see(marker='focused-brief')
    with reader.scope(marker='focused-brief'):
        count = 2 if signed_in else 1
        await reader.should_see(f'{count} matching current report(s) were added in the last 30 days.')
        await reader.should_see('Public ransomware report')
        if signed_in:
            await reader.should_see('Private ransomware report')
            await reader.should_see('TLP:AMBER')
        else:
            await reader.should_not_see('Private ransomware report')
            await reader.should_not_see('2 matching current report(s)')
            await reader.should_see('TLP:CLEAR')
        await reader.should_not_see('Internal analyst working note.')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == audits
    if not signed_in:
        assert (await ui_env.client.get('/api/stats')).status_code == 401
