"""Durable midnight collections: exact job prerequisites, post-collection windows and safe failures."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import jobs, services
from insight.digest_calendar import DigestCalendar
from insight.models import (
    DigestCollectionBatch,
    DigestCollectionSource,
    DigestEdition,
    DigestRun,
    Enrichment,
    Job,
)
from insight.schemas import DocumentInput, OperatorSourceInput
from insight.services.digest_editions import _publish_window

SLOT = datetime(2026, 12, 7, tzinfo=UTC)


def configure(db: Session, *, weekly: bool = False) -> None:
    services.set_schedule(db, 'cisa-kev', 1440, at=SLOT - timedelta(days=1), starts_at=SLOT)
    services.set_digest_schedule(db, 'daily', enabled=True, at=SLOT - timedelta(seconds=1))
    if weekly:
        services.set_digest_schedule(db, 'weekly', enabled=True, at=SLOT - timedelta(seconds=1))


def queue(db: Session, at: datetime = SLOT) -> list[DigestRun]:
    runs = services.prepare_digest_collections(db, at=at)
    services.enqueue_due_schedules(db, at=at)
    services.enqueue_due_digest_schedules(db, at=at)
    return runs


def finish_source(db: Session, *, at: datetime = SLOT, ok: bool = True) -> str:
    job = services.claim_job(db, at=at + timedelta(seconds=1), kinds=(services.SOURCE_SYNC,))
    assert job is not None
    services.finish_job(
        db, job.id, ok=ok, message='Unchanged since the last sync.', at=at + timedelta(seconds=2)
    )
    return job.id


def test_wait_survives_sessions_without_publication_attempts(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        configure(db)
        queue(db)
    for minutes in range(1, 8):
        with session_factory.begin() as db:
            assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(minutes=minutes)) == []
            assert services.digest_schedules(db)[0].state == 'collecting'
            assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
            job = db.scalar(select(Job))
            assert job is not None
            assert job.kind == services.SOURCE_SYNC
            assert job.attempts == 0
    with session_factory.begin() as db:
        finish_source(db, at=SLOT + timedelta(minutes=8))
    with session_factory.begin() as db:
        jobs = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(minutes=9))
        assert len(jobs) == 1
        assert jobs[0].kind == services.DIGEST_PUBLICATION
        assert jobs[0].attempts == 0


def test_daily_and_weekly_share_collection_and_real_capture(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        configure(db, weekly=True)
        queue(db)
        assert db.scalar(select(func.count()).select_from(DigestCollectionBatch)) == 1
        assert db.scalar(select(func.count()).select_from(DigestCollectionSource)) == 1
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title='Synthetic midnight report',
                body='Researchers observed credential theft in this campaign.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/synthetic-midnight-report',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'synthetic-midnight-report'),
        )
        doc.created_at = services.stamp(SLOT + timedelta(seconds=1))
        original_created = doc.created_at
        finish_source(db)
    with session_factory.begin() as db:
        queued = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))
        assert len(queued) == 2
        for job in queued:
            first = services.execute_digest_job(db, job.key, at=SLOT + timedelta(seconds=4))
            assert services.execute_digest_job(db, job.key, at=SLOT + timedelta(seconds=5)) == first
        editions = services.list_digest_editions(db, max_tlp='CLEAR')
        assert len(editions) == 2
        for edition in editions:
            assert edition.scheduled_for == services.stamp(SLOT)
            assert edition.window_end == services.stamp(SLOT + timedelta(seconds=3))
            assert edition.digest.report_count == 1
            assert edition.digest.stories[0].evidence[0].collected_at == original_created


def test_previous_slot_running_job_cannot_satisfy_new_collection(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        configure(db)
        old = services.enqueue_job(
            db,
            services.SOURCE_SYNC,
            'cisa-kev',
            at=SLOT - timedelta(days=1),
            actor='schedule',
            scheduled_for=SLOT - timedelta(days=1),
        )
        assert services.claim_job(db, at=SLOT - timedelta(seconds=1)) is not None
        queue(db)
        prerequisite = db.scalar(select(DigestCollectionSource))
        assert prerequisite is not None
        assert prerequisite.job_id is None
        assert old.scheduled_for == services.stamp(SLOT - timedelta(days=1))
        services.finish_job(db, old.id, ok=True, message='Old run', at=SLOT + timedelta(seconds=1))
    with session_factory.begin() as db:
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=2)) == []
        new = db.scalar(select(Job).where(Job.status == 'queued'))
        assert new is not None
        assert new.scheduled_for == services.stamp(SLOT)
        assert new.id != old.id
        finish_source(db, at=SLOT + timedelta(seconds=3))
    with session_factory.begin() as db:
        assert len(services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=6))) == 1


def test_source_retries_wait_but_terminal_failure_holds_previous_edition(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        previous = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=SLOT - timedelta(days=1))
        configure(db)
        queue(db)
        current = SLOT
        for attempt in range(3):
            finish_source(db, at=current, ok=False)
            assert services.enqueue_due_digest_schedules(db, at=current + timedelta(seconds=3)) == []
            assert services.digest_schedules(db)[0].state == ('blocked' if attempt == 2 else 'collecting')
            current += timedelta(minutes=5 * 2**attempt, seconds=3)
        assert [e.id for e in services.list_digest_editions(db, max_tlp='CLEAR')] == [previous.id]
        assert (
            db.scalar(select(func.count()).select_from(Job).where(Job.kind == services.DIGEST_PUBLICATION))
            == 0
        )


@pytest.mark.parametrize('change', ['source-off', 'schedule-edit', 'missing-job'])
def test_changed_or_missing_prerequisite_fails_closed(
    session_factory: sessionmaker[Session], change: str
) -> None:
    with session_factory.begin() as db:
        configure(db)
        queue(db)
        if change == 'source-off':
            services.set_source_switch(db, 'cisa-kev', False, at=SLOT)
        elif change == 'schedule-edit':
            services.set_schedule(db, 'cisa-kev', 360, at=SLOT)
        else:
            job = db.scalar(select(Job))
            assert job is not None
            db.delete(job)
            db.flush()
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=1)) == []
        assert services.digest_schedules(db)[0].state == 'blocked'


@pytest.mark.parametrize(
    'change', ['source-off', 'source-off-on', 'schedule-edit', 'epss-off', 'epss-off-on']
)
def test_ready_run_rechecks_prerequisites_before_publication(
    session_factory: sessionmaker[Session], change: str
) -> None:
    with session_factory.begin() as db:
        if change.startswith('epss-'):
            services.set_lookup_switch(db, 'epss', True, at=SLOT)
        configure(db)
        queue(db)
        finish_source(db)
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))[0]
        if change.startswith('source-'):
            services.set_source_switch(db, 'cisa-kev', False, at=SLOT + timedelta(seconds=4))
            if change == 'source-off-on':
                services.set_source_switch(db, 'cisa-kev', True, at=SLOT + timedelta(seconds=5))
        elif change == 'schedule-edit':
            services.set_schedule(db, 'cisa-kev', 360, at=SLOT + timedelta(seconds=4))
        else:
            services.set_lookup_switch(db, 'epss', False, at=SLOT + timedelta(seconds=4))
            if change == 'epss-off-on':
                services.set_lookup_switch(db, 'epss', True, at=SLOT + timedelta(seconds=5))
        assert 'no edition published' in services.execute_digest_job(
            db, publication.key, at=SLOT + timedelta(seconds=5)
        )
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


def test_success_snapshot_survives_job_pruning_and_deadline_is_bounded(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        configure(db)
        queue(db)
        finish_source(db)
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))[0]
        services.prune_jobs(db, before=SLOT + timedelta(seconds=4))
        assert 'Published' in services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=5))
    next_slot = SLOT + timedelta(days=1)
    with session_factory.begin() as db:
        queue(db, next_slot)
        assert services.enqueue_due_digest_schedules(db, at=next_slot + timedelta(hours=6)) == []
        assert services.digest_schedules(db)[0].state == 'blocked'


def test_adjacent_daily_windows_keep_full_duration_and_separate_new_reports(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        configure(db)
        queue(db)
        first, _ = services.ingest(
            db,
            DocumentInput(
                title='Synthetic first day',
                body='Researchers observed phishing in this campaign.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/synthetic-first-day',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'synthetic-first-day'),
        )
        first.created_at = services.stamp(SLOT + timedelta(seconds=1))
        finish_source(db)
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))[0]
        services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=4))
    next_slot = SLOT + timedelta(days=1)
    with session_factory.begin() as db:
        queue(db, next_slot)
        second, _ = services.ingest(
            db,
            DocumentInput(
                title='Synthetic second day',
                body='Researchers observed phishing in this campaign.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/synthetic-second-day',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'synthetic-second-day'),
        )
        second.created_at = services.stamp(next_slot + timedelta(seconds=1))
        finish_source(db, at=next_slot)
        publication = services.enqueue_due_digest_schedules(db, at=next_slot + timedelta(seconds=5))[0]
        services.execute_digest_job(db, publication.key, at=next_slot + timedelta(seconds=6))
        latest, previous = services.list_digest_editions(db, max_tlp='CLEAR')
        assert latest.window_start == services.stamp(next_slot + timedelta(seconds=5) - timedelta(days=1))
        assert latest.digest.report_count == previous.digest.report_count == 1
        assert latest.digest.since_last_at == previous.window_end
        assert latest.digest.since_last_count == 1
        assert latest.digest.stories[0].evidence[0].title == 'Synthetic second day'


def test_initial_source_set_omits_restricted_and_switched_off_sources(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        configure(db)
        hidden = services.create_operator_source(
            db, OperatorSourceInput(name='Private feed', url='https://feed.example.org/rss', tlp='AMBER')
        )
        services.set_operator_source_enabled(db, hidden.key, True)
        services.set_schedule(db, hidden.key, 1440, at=SLOT - timedelta(days=1), starts_at=SLOT)
        services.set_schedule(db, 'cisa-advisories', 1440, at=SLOT - timedelta(days=1), starts_at=SLOT)
        services.set_source_switch(db, 'cisa-advisories', False, at=SLOT - timedelta(seconds=1))
        services.prepare_digest_collections(db, at=SLOT)
        assert list(db.scalars(select(DigestCollectionSource.source_key))) == ['cisa-kev']
        services.enqueue_due_digest_schedules(db, at=SLOT)
        finish_source(db)
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))[0]
        assert 'Published' in services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=4))


def test_later_source_restriction_blocks_the_frozen_public_collection(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        spec = OperatorSourceInput(name='Public feed', url='https://feed.example.org/rss', tlp='CLEAR')
        source = services.create_operator_source(db, spec)
        services.set_operator_source_enabled(db, source.key, True)
        services.set_schedule(db, source.key, 1440, at=SLOT - timedelta(days=1), starts_at=SLOT)
        services.set_digest_schedule(db, 'daily', enabled=True, at=SLOT - timedelta(seconds=1))
        queue(db)
        assert list(db.scalars(select(DigestCollectionSource.source_key))) == [source.key]
        finish_source(db)
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))[0]
        services.update_operator_source(db, source.key, spec.model_copy(update={'tlp': 'AMBER'}))
        assert 'no edition published' in services.execute_digest_job(
            db, publication.key, at=SLOT + timedelta(seconds=4)
        )
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


@pytest.mark.parametrize('payload', [{'epss': 0.15, 'date': '2026-12-07'}, {}])
def test_epss_waits_for_new_public_cves_after_collection_without_forcing_other_providers(
    session_factory: sessionmaker[Session], payload: dict[str, float | str]
) -> None:
    with session_factory.begin() as db:
        configure(db)
        services.set_lookup_switch(db, 'epss', True, at=SLOT)
        queue(db)
        batch = db.scalars(select(DigestCollectionBatch)).one()
        assert batch.epss_targets is None
        for tlp, cve in [('CLEAR', 'CVE-2026-10001'), ('AMBER', 'CVE-2026-10002')]:
            services.ingest(
                db,
                DocumentInput(title=f'Synthetic {tlp}', body=cve, source_name='Synthetic exercise', tlp=tlp),
            )
        finish_source(db)
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3)) == []
        targets = db.scalars(select(DigestCollectionBatch.epss_targets)).one()
        assert targets is not None
        assert json.loads(targets) == ['CVE-2026-10001']
        assert services.digest_schedules(db)[0].state == 'enriching'
        assert services.enqueue_due_lookups(db, at=SLOT + timedelta(seconds=3)) == ['epss']
    with session_factory.begin() as db:
        checked = SLOT + timedelta(seconds=4)
        db.add(
            Enrichment(
                provider='epss',
                cve='CVE-2026-10001',
                payload=json.dumps(payload),
                fetched_at=services.stamp(checked),
            )
        )
        assert services.enqueue_due_digest_schedules(db, at=checked) == []
    with session_factory.begin() as db:
        publication = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=5))[0]
        assert 'Published' in services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=6))
        batch = db.scalars(select(DigestCollectionBatch)).one()
        assert batch.capture_at == services.stamp(SLOT + timedelta(seconds=5))


@pytest.mark.parametrize('failure', ['terminal', 'backoff', 'disabled'])
def test_failed_or_disabled_required_epss_never_publishes(
    session_factory: sessionmaker[Session], failure: str
) -> None:
    with session_factory.begin() as db:
        configure(db)
        services.set_lookup_switch(db, 'epss', True, at=SLOT)
        queue(db)
        services.ingest(
            db,
            DocumentInput(
                title='Synthetic CVE', body='CVE-2026-10001', source_name='Synthetic exercise', tlp='CLEAR'
            ),
        )
        finish_source(db)
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3)) == []
        if failure == 'terminal':
            job = services.enqueue_job(db, services.CVE_LOOKUP, 'epss', at=SLOT + timedelta(seconds=3))
            job.max_attempts = 1
            assert services.claim_job(db, at=SLOT + timedelta(seconds=3)) is not None
            services.finish_job(
                db, job.id, ok=False, message='Synthetic failure', at=SLOT + timedelta(seconds=4)
            )
        elif failure == 'disabled':
            services.set_lookup_switch(db, 'epss', False, at=SLOT + timedelta(seconds=4))
        else:
            services.record_lookup_failure(db, 'epss', 'CVE-2026-10001', 'Synthetic failure', at=SLOT)
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=5)) == []
        assert services.digest_schedules(db)[0].state == ('enriching' if failure == 'backoff' else 'blocked')
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(hours=6)) == []
        assert services.digest_schedules(db)[0].state == 'blocked'
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


def test_missed_week_is_bounded_and_disclosed(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        previous = services.publish_digest_edition(
            db, 'weekly', max_tlp='CLEAR', now=SLOT - timedelta(days=14)
        )
        configure(db, weekly=True)
        queue(db)
        finish_source(db)
        publications = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))
        for publication in publications:
            services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=4))
        latest = services.list_digest_editions(db, cadence='weekly', max_tlp='CLEAR')[0]
        assert latest.window_start == services.stamp(SLOT + timedelta(seconds=3) - timedelta(days=7))
        assert latest.window_start > previous.window_end
        assert any('missed slots were skipped' in note for note in latest.digest.coverage)


async def test_worker_uses_sync_lane_then_publishes_on_a_later_tick(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = SLOT
    locks = jobs.JobLocks()
    calls = []

    async def collect(sessions: sessionmaker[Session], key: str) -> str:
        assert locks.sync.locked()
        calls.append(key)
        return 'Unchanged since the last sync.'

    monkeypatch.setitem(jobs.HANDLERS, services.SOURCE_SYNC, collect)
    with session_factory.begin() as db:
        configure(db)
    assert await asyncio.wait_for(jobs.run_due(session_factory, locks, clock=lambda: clock), 5) == 1
    with session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
    clock += timedelta(seconds=15)
    assert await asyncio.wait_for(jobs.run_due(session_factory, locks, clock=lambda: clock), 5) == 1
    with session_factory() as db:
        assert services.digest_schedules(db)[0].state == 'published'
        assert db.scalar(select(Job.attempts).where(Job.kind == services.DIGEST_PUBLICATION)) == 1
    assert calls == ['cisa-kev']


@pytest.mark.parametrize(('cadence', 'days'), [('daily', 1), ('weekly', 7)])
def test_initial_manual_edition_cannot_shorten_next_scheduled_landscape(
    session_factory: sessionmaker[Session], cadence: str, days: int
) -> None:
    """Regression: an initial on-request edition reduced the next daily to its last few hours."""
    manual_end = SLOT - timedelta(hours=2)
    with session_factory.begin() as db:
        first, _ = services.ingest(
            db,
            DocumentInput(
                title='Earlier phishing report',
                body='Researchers observed credential theft in this campaign.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/earlier-phishing-report',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'earlier-phishing-report'),
        )
        first.created_at = services.stamp(SLOT - timedelta(hours=6))
        manual = _publish_window(
            db,
            DigestCalendar(cadence),
            max_tlp='CLEAR',
            now=manual_end,
            start=manual_end - timedelta(days=days),
            end=manual_end,
            scheduled_for=manual_end,
        )
        original = manual.digest.model_dump_json()
        configure(db, weekly=cadence == 'weekly')
        queue(db)
        second, _ = services.ingest(
            db,
            DocumentInput(
                title='New phishing report',
                body='Researchers observed credential theft in this campaign.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/new-phishing-report',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'new-phishing-report'),
        )
        second.created_at = services.stamp(SLOT + timedelta(seconds=1))
        finish_source(db)
        publications = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))
        publication = next(
            job
            for job in publications
            if db.scalar(select(DigestRun.cadence).where(DigestRun.id == job.key)) == cadence
        )
        services.execute_digest_job(db, publication.key, at=SLOT + timedelta(seconds=4))
        latest = services.list_digest_editions(db, cadence=cadence, max_tlp='CLEAR')[0]
        assert datetime.fromisoformat(latest.window_end) - datetime.fromisoformat(
            latest.window_start
        ) == timedelta(days=days)
        assert latest.digest.report_count == 2
        assert latest.digest.since_last_at == services.stamp(manual_end)
        assert latest.digest.since_last_count == 1
        assert (
            services.get_digest_edition(db, manual.id, max_tlp='CLEAR').digest.model_dump_json() == original
        )
