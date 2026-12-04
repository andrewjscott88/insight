"""Daily and weekly reading, public archive boundaries, and explicit publication controls."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.digest_types import Digest, DigestEvidence, DigestStory
from insight.models import AuditEvent, DigestEdition, DigestSchedule, Document, Job
from insight.schemas import DocumentInput
from insight.ui.digest_content import digest_time

from .test_roles_ui import open_as

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


def _report(ui_env: SimpleNamespace, title: str, *, days: int = 0, tlp: str = 'CLEAR') -> str:
    _, end = DigestCalendar('daily').window(datetime.now(UTC))
    with ui_env.app.state.session_factory.begin() as db:
        document, _ = services.ingest(
            db,
            DocumentInput(
                title=title,
                body='Credential theft and stolen credentials. '
                'Researchers observed credential theft in this campaign.',
                source_name='Fixture publisher',
                source_url='https://blog.talosintelligence.com/' + title.lower().replace(' ', '-'),
                tlp=tlp,
            ),
            ref=services.SourceRef('talos', title),
        )
        document.created_at = services.stamp(end - timedelta(days=days, hours=3))
        return document.id


async def test_default_digest_is_data_driven_and_reading_writes_nothing(
    ui_env: SimpleNamespace,
    user: User,
) -> None:
    """Regression: the digest must describe the available theme without forcing a ransomware story."""
    _report(ui_env, 'Public account theft')
    _report(ui_env, 'Secret ransomware investigation', tlp='AMBER')
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    await user.open('/')
    await user.should_see(marker='digest-edition')
    with user.scope(marker='digest-lead'):
        await user.should_see(marker='digest-headline', content='Public account theft')
        await user.should_not_see('Secret ransomware investigation')
        await user.should_not_see('No current score available')
    await user.should_see(marker='digest-themes')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        for model in (DigestEdition, DigestSchedule, Job):
            assert db.scalar(select(func.count()).select_from(model)) == 0


async def test_daily_and_weekly_controls_change_the_actual_window(
    ui_env: SimpleNamespace, user: User
) -> None:
    _report(ui_env, 'Account theft today')
    _report(ui_env, 'Account theft earlier this week', days=3)
    await user.open('/')
    daily = user.find(marker='digest-window').elements.pop()
    assert isinstance(daily, ui.label)
    daily_window = daily.text
    user.find(marker='digest-weekly').click()
    start, end = DigestCalendar('weekly').window(datetime.now(UTC))
    expected = f'{digest_time(start.isoformat(), "UTC")} to '
    expected += digest_time(end.isoformat(), 'UTC')
    await user.should_see(marker='digest-window', content=expected)
    weekly = user.find(marker='digest-window').elements.pop()
    assert isinstance(weekly, ui.label)
    assert weekly.text != daily_window
    user.find(marker='digest-daily').click()
    await user.should_see(marker='digest-window', content=daily_window)


async def test_publishing_creates_one_stable_edition_and_archive_link(
    ui_env: SimpleNamespace, user: User
) -> None:
    _report(ui_env, 'A saved public report')
    await user.open('/')
    await user.should_see(kind=ui.button, content='Publish latest edition')
    user.find(kind=ui.button, content='Publish latest edition').click()
    await user.should_see('This edition is now published.')
    await user.should_see(kind=ui.link, content='Link to this edition')
    user.find(kind=ui.button, content='Publish latest edition').click()
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 1
        row = db.scalar(select(DigestEdition))
        assert row is not None
        edition_id, snapshot = row.id, row.snapshot
    await user.open(f'/?edition={edition_id}')
    await user.should_see(marker='digest-archive-select')
    await user.should_not_see(marker='digest-live')
    with ui_env.app.state.session_factory() as db:
        row = db.get(DigestEdition, edition_id)
        assert row is not None
        assert row.snapshot == snapshot


async def test_public_digest_has_no_write_controls_and_keeps_api_closed(ui_env: SimpleNamespace) -> None:
    _report(ui_env, 'Public account theft')
    _report(ui_env, 'Restricted account theft', tlp='AMBER')
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-edition')
    await visitor.should_not_see('Restricted account theft')
    for label in ('Publish latest edition', 'Withdraw edition', 'Save digest schedule'):
        await visitor.should_not_see(kind=ui.button, content=label)
    assert (await ui_env.client.get('/api/session')).status_code == 401
    assert (await ui_env.client.post('/api/documents', json={})).status_code == 401


async def test_a_restricted_archive_source_makes_edition_unavailable(ui_env: SimpleNamespace) -> None:
    """Regression: a saved headline must not keep public access after a contributor becomes restricted."""
    document_id = _report(ui_env, 'Withdrawable public report')
    with ui_env.app.state.session_factory.begin() as db:
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR')
        document = db.get(Document, document_id)
        assert document is not None
        document.tlp = 'AMBER'
    visitor = User(ui_env.client)
    await visitor.open(f'/?edition={edition.id}')
    await visitor.should_see(marker='digest-unavailable')
    await visitor.should_not_see('Withdrawable public report')


@pytest.mark.parametrize('role', ['viewer', 'analyst'])
async def test_schedule_settings_are_admin_only(ui_env: SimpleNamespace, role: str) -> None:
    user, _ = await open_as(ui_env, role)
    await user.should_not_see(kind=ui.button, content='Save digest schedule')
    if role == 'viewer':
        await user.should_not_see(kind=ui.button, content='Publish latest edition')
    else:
        await user.should_see(kind=ui.button, content='Publish latest edition')


async def test_publication_rechecks_a_changed_role(ui_env: SimpleNamespace) -> None:
    _report(ui_env, 'Public report')
    user, user_id = await open_as(ui_env, 'analyst')
    await user.should_see(kind=ui.button, content='Publish latest edition')
    with ui_env.app.state.session_factory.begin() as db:
        services.set_user_role(db, user_id, 'viewer')
    user.find(kind=ui.button, content='Publish latest edition').click()
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


async def test_admin_schedule_is_explicit_and_can_be_disabled(ui_env: SimpleNamespace, user: User) -> None:
    await user.should_see('Set matching source schedules below.')
    await user.should_see('If a required check fails, no new edition is published.')
    with user.scope(marker='digest-calendar-daily'):
        time = user.find(kind=ui.input, content='Collection time (24-hour)').elements.pop()
        zone = user.find(kind=ui.input, content='Time zone').elements.pop()
        assert isinstance(time, ui.input)
        assert time.value == '00:00'
        assert isinstance(zone, ui.input)
        assert zone.value == 'UTC'
        user.find(kind=ui.switch, content='Publish after scheduled collection').click()
        user.find(marker='digest-save-daily').click()
    await user.should_see('Digest schedule saved.')
    with ui_env.app.state.session_factory() as db:
        settings = services.digest_schedules(db)
        assert settings[0].enabled
        assert not settings[1].enabled
        assert all(s.timezone == 'UTC' and s.local_time == '00:00' for s in settings)
        assert settings[1].weekday == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0
    with user.scope(marker='digest-calendar-daily'):
        user.find(kind=ui.switch, content='Publish after scheduled collection').click()
        user.find(marker='digest-save-daily').click()
    with ui_env.app.state.session_factory() as db:
        assert not services.digest_schedules(db)[0].enabled


@pytest.mark.parametrize(
    ('state', 'message'),
    [
        ('collecting', 'Collection is still in progress. Publication will wait for it to finish.'),
        ('blocked', 'Collection did not complete. Check Recent sync activity before publishing.'),
    ],
)
async def test_scheduled_collection_status_explains_why_manual_publication_waits(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch, state: str, message: str
) -> None:
    """Regression: waiting or failed collection must not look like a successful manual publication."""
    with ui_env.app.state.session_factory() as db:
        schedules = services.digest_schedules(db)
    schedules[0] = replace(schedules[0], enabled=True, state=state, status_message=message)
    monkeypatch.setattr(services, 'digest_schedules', lambda db: schedules)

    def blocked(*args: Any, **kwargs: Any) -> None:
        raise services.DigestPublicationBlocked(message)

    notices: list[tuple[str, str]] = []
    monkeypatch.setattr(services, 'publish_digest_edition', blocked)
    monkeypatch.setattr('insight.ui.digests.tell', lambda text, kind: notices.append((text, kind)))
    await user.open('/')
    await user.should_see(marker='digest-status-daily', content=message)
    await user.should_see(
        marker='digest-pending', content='No scheduled edition is ready yet. This is a preview.'
    )
    await user.should_see(kind=ui.button, content='Publish latest edition')
    user.find(kind=ui.button, content='Publish latest edition').click()
    assert notices == [(message, 'warning')]
    await user.should_not_see('This edition is now published.')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


async def test_public_view_labels_delayed_publication_and_keeps_the_saved_edition(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: an older saved edition must not appear to be a newly completed collection."""
    _report(ui_env, 'Saved account theft report')
    with ui_env.app.state.session_factory.begin() as db:
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR')
        schedules = services.digest_schedules(db)
    schedules[0] = replace(
        schedules[0],
        enabled=True,
        state='blocked',
        status_message='Collection did not complete. Check Recent sync activity before publishing.',
    )
    monkeypatch.setattr(services, 'digest_schedules', lambda db: schedules)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(
        marker='digest-pending',
        content='The next edition is not ready yet. Showing the latest available edition.',
    )
    await visitor.should_not_see(marker='digest-live')
    await visitor.should_not_see('Check Recent sync activity before publishing.')
    await visitor.should_not_see(kind=ui.button, content='Publish latest edition')
    with ui_env.app.state.session_factory() as db:
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        assert saved.snapshot == edition.digest.model_dump_json()
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 1


@pytest.mark.parametrize(
    ('date_field', 'date_label'),
    [
        ('published', 'Published 2026-11-01'),
        ('catalog', 'Added to KEV 2026-11-01'),
        ('unknown', 'Publication date unavailable'),
    ],
)
async def test_continuing_priorities_keep_dates_and_evidence_out_of_the_summary(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, date_field: str, date_label: str
) -> None:
    """Regression: a quiet window needs dated watch context, not a fresh-news or missing-score headline."""
    title = 'Synthetic account-theft watch'
    document_id = _report(ui_env, title)
    with ui_env.app.state.session_factory() as db:
        base = services.preview_digest_edition(db, 'daily', max_tlp='CLEAR')
        document = db.get(Document, document_id)
        assert document is not None
        collected = document.created_at
    evidence = DigestEvidence(
        document_id=document_id,
        title=title,
        source_name='Fixture publisher',
        collected_at=collected,
        published_on='2026-11-01' if date_field == 'published' else None,
        catalog_added_on='2026-11-01' if date_field == 'catalog' else None,
        timing='continuing',
    )
    story = DigestStory(
        key='watch',
        title='Keep account access in view',
        topic='Account access',
        evidence_basis='Earlier affirmative report of credential theft.',
        body='An earlier report describes credential theft.',
        why_matters='The report gives a reason to review account access.',
        what_to_check='Check whether the cited account controls apply to your systems.',
        evidence=(evidence,),
        timing='continuing',
    )
    digest = Digest.model_validate_json(
        base.model_copy(
            update={
                'headline': 'Account theft remains on the watch list',
                'summary': (
                    'No new dated reporting leads this window.',
                    'An earlier report remains useful context.',
                ),
                'stories': (story,),
                'themes': (),
                'report_count': 0,
                'primary_report_count': 0,
                'source_mix': (),
                'source_count': 0,
                'source_ids': (document_id,),
                'continuing_report_count': 1,
                'vulnerability_scope': 'continuing',
                'coverage_summary': 'No recent source checks are recorded.',
            }
        ).model_dump_json()
    )
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-lead')
    with visitor.scope(marker='digest-lead'):
        assert len(visitor.find(marker='digest-summary').elements) == 2
        await visitor.should_not_see('No current score available')
        await visitor.should_not_see('No recent source checks are recorded.')
    with visitor.scope(marker='digest-epss-status'):
        await visitor.should_see('No current score available')
    await visitor.should_see('Continuing watch')
    await visitor.should_see('What remains in view')
    await visitor.should_see('Why it matters')
    await visitor.should_see('What to check')
    await visitor.should_see(f'{date_label} · Collected {collected[:10]}')
    await visitor.should_see(kind=ui.button, content=f'{title} · Fixture publisher')
    visitor.find(kind=ui.button, content=f'{title} · Fixture publisher').click()
    await visitor.should_see('Report text')
    await visitor.should_see('Credential theft and stolen credentials.')
    assert (await ui_env.client.get('/api/session')).status_code == 401
