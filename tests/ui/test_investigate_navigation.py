"""Reports share one workspace with exploration without losing access checks or the path back."""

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
from insight.ui import page
from insight.ui.investigate import connect_navigation
from insight.ui.workspace import Workspace

from .test_navigation import tabs
from .test_roles_ui import open_as

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return dict(getattr(request, 'param', {}))


@pytest.fixture
def workspaces(monkeypatch: pytest.MonkeyPatch) -> list[Workspace]:
    captured: list[Workspace] = []
    original = connect_navigation

    def connect(
        ws: Workspace, menu: ui.tabs, views: ui.tabs, questions: ui.expansion | None, report: str = ''
    ) -> None:
        captured.append(ws)
        original(ws, menu, views, questions, report)

    monkeypatch.setattr(page, 'connect_navigation', connect)
    return captured


def plant(env: SimpleNamespace, title: str, *, status: str = 'new', tlp: str = 'CLEAR') -> str:
    with env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title=title,
                source_name='Synthetic',
                body='Seen at 192.0.2.41. CVE-2026-2222. T1059.',
                tlp=tlp,
            ),
        )
        services.set_document_status(db, doc.id, status)
        return doc.id


async def test_report_link_and_legacy_navigation_reach_the_single_reports_reader(
    user: User, ui_env: SimpleNamespace, workspaces: list[Workspace]
) -> None:
    """Regression: existing alert links and cross-panel triage hooks survive removing the main tab."""
    ref = plant(ui_env, 'Linked advisory')
    await user.open(f'/?report={ref}')
    menu, views = tabs(user)
    assert (menu.value, views.value) == ('investigate', 'reports')
    await user.should_see('Linked advisory')
    await user.should_not_see(kind=ui.tab, content='Triage')
    await user.should_not_see(marker='report-back-to-results')
    assert len(user.find(marker='document-detail').elements) == 1
    ws = workspaces[-1]
    ws.show_section('investigate', 'groups')
    ws.show_section('triage')
    assert (menu.value, views.value) == ('investigate', 'reports')
    await user.should_see(marker='report-back-to-results')
    user.find(marker='report-back-to-results').click()
    assert (menu.value, views.value) == ('investigate', 'groups')
    ws.show_inbox()
    await user.should_see(marker='report-back-to-results')
    views.set_value('indicators')  # A new manual exploration supersedes the old return destination.
    views.set_value('reports')
    await user.should_not_see(marker='report-back-to-results')


async def test_evidence_pivot_returns_to_results_and_preserves_filters_and_unsaved_note(
    user: User, ui_env: SimpleNamespace, workspaces: list[Workspace]
) -> None:
    """Regression: reading a source from a CVE must not discard the original results or report draft."""
    ref = plant(ui_env, 'Gateway advisory')
    await user.open(f'/?report={ref}')
    user.find(kind=ui.input, content='Search intelligence').type('Gateway')
    user.find(kind=ui.textarea, content='Add a note').type('Keep this unfinished analysis')
    [cve_period] = user.find(marker='cve-period').elements
    [technique_period] = user.find(marker='technique-period').elements
    assert isinstance(cve_period, ui.select)
    assert isinstance(technique_period, ui.select)
    cve_period.set_value(7)
    technique_period.set_value(90)
    ws = workspaces[-1]
    ws.show_section('investigate', 'cves')
    await user.should_see(marker='cve-CVE-2026-2222')
    with user.scope(marker='cve-CVE-2026-2222'):
        await user.should_see('Open the newest report: Gateway advisory')
        user.find(kind=ui.button, content='Open the newest report: Gateway advisory').click()
    menu, views = tabs(user)
    assert (menu.value, views.value) == ('investigate', 'reports')
    await user.should_see(kind=ui.textarea, content='Keep this unfinished analysis')
    assert ws.state.q == 'Gateway'
    assert (cve_period.value, technique_period.value) == (7, 90)
    await user.should_see(marker='report-back-to-results')
    ws.show_inbox()  # An in-reader revision/refresh must not replace the origin with Reports.
    user.find(marker='report-back-to-results').click()
    assert (menu.value, views.value) == ('investigate', 'cves')
    assert ws.state.note_drafts[ref] == 'Keep this unfinished analysis'
    await user.should_not_see(marker='report-back-to-results')


async def test_needs_review_counts_new_reports_and_keeps_observation_decisions_separate(
    user: User, ui_env: SimpleNamespace
) -> None:
    """Regression: an accepted observation is not a reviewed document; the queue preserves other filters."""
    new = plant(ui_env, 'New report')
    plant(ui_env, 'Report in progress', status='reviewing')
    plant(ui_env, 'Reviewed report', status='reviewed')
    with ui_env.app.state.session_factory.begin() as db:
        doc = services.get_document(db, new)
        assert doc is not None
        detail = services.detail(db, doc)
        services.set_observation_status(db, detail['observations'][0]['id'], 'accepted')
    await user.open('/')
    [status_filter] = user.find(kind=ui.select, content='Status').elements
    assert isinstance(status_filter, ui.select)
    status_filter.set_value('reviewed')
    [view] = user.find(marker='report-review-view').elements
    assert isinstance(view, ui.toggle)
    assert view.value is False
    view.set_value(True)
    assert not status_filter.enabled
    await user.should_see('New reports awaiting review')
    await user.should_see('Accepting a value does not mark the report as reviewed.')
    await user.should_see(marker='needs-review-count', content='1 shown')
    with user.scope(marker='document-list'):
        await user.should_see('New report')
        await user.should_not_see('Report in progress')
        await user.should_not_see('Reviewed report')
        user.find(kind=ui.button, content='New report').click()
    await user.should_see(kind=ui.select, content='Document review')
    [status] = user.find(kind=ui.select, content='Document review').elements
    assert isinstance(status, ui.select)
    status.set_value('reviewing')
    await user.should_see(marker='needs-review-count', content='0 shown')
    view.set_value(False)
    assert status_filter.enabled
    assert status_filter.value == 'reviewed'
    with user.scope(marker='document-list'):
        await user.should_see('Reviewed report')
        await user.should_not_see('Report in progress')
        await user.should_not_see('New report')
    status_filter.set_value('All statuses')
    with user.scope(marker='document-list'):
        await user.should_see('Report in progress')
        await user.should_see('Reviewed report')
        await user.should_see('New report')


async def test_needs_review_uses_current_revisions_and_restores_the_revision_filter(
    user: User, ui_env: SimpleNamespace
) -> None:
    """Regression: an old publisher revision must not become a second pending review in the queue."""
    ref = services.SourceRef('cisa-kev', 'CVE-2026-2222')
    with ui_env.app.state.session_factory.begin() as db:
        for body in ('Earlier wording', 'Current wording'):
            services.ingest(
                db,
                DocumentInput(title='Revised advisory', body=body, source_name='Synthetic', tlp='CLEAR'),
                ref=ref,
            )
    await user.open('/')
    [revisions] = user.find(kind=ui.switch, content='Include superseded revisions').elements
    assert isinstance(revisions, ui.switch)
    revisions.set_value(True)
    await user.should_see('2 sources shown')
    [view] = user.find(marker='report-review-view').elements
    assert isinstance(view, ui.toggle)
    view.set_value(True)
    await user.should_see(marker='needs-review-count', content='1 shown')
    assert not revisions.enabled
    with user.scope(marker='document-list'):
        await user.should_not_see('superseded')
    view.set_value(False)
    assert revisions.enabled
    assert revisions.value is True
    await user.should_see('2 sources shown')


@pytest.mark.parametrize('ui_settings', [{'public_view': True, 'max_tlp': 'CLEAR'}], indirect=True)
@pytest.mark.parametrize('role', ['public', 'viewer'])
async def test_read_only_readers_start_with_all_reports_without_review_controls(
    ui_env: SimpleNamespace, role: str
) -> None:
    new = plant(ui_env, 'Public new report')
    plant(ui_env, 'Public reviewed report', status='reviewed')
    plant(ui_env, 'Private report', tlp='AMBER')
    reader = User(ui_env.client) if role == 'public' else (await open_as(ui_env, 'viewer'))[0]
    await reader.open(f'/?report={new}')
    menu, views = tabs(reader)
    assert (menu.value, views.value) == ('investigate', 'reports')
    with reader.scope(marker='document-list'):
        await reader.should_see('Public new report')
        await reader.should_see('Public reviewed report')
        await reader.should_not_see('Private report')
    await reader.should_not_see(marker='report-review-view')
    await reader.should_not_see(kind=ui.select, content='Document review')
    await reader.should_not_see(kind=ui.button, content='Accept')
    with ui_env.app.state.session_factory() as db:
        assert (
            db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == 'note.add'))
            == 0
        )
