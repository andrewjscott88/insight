"""Opt-in two-hour publication keeps rolling windows and exact shared collection barriers."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.models import (
    AuditEvent,
    DigestCollectionBatch,
    DigestEdition,
    DigestRun,
    DigestSchedule,
    Enrichment,
    Job,
)
from insight.schemas import DocumentInput

from .test_digest_collection import finish_source, queue

SLOT = datetime(2026, 12, 8, 10, tzinfo=UTC)  # Tuesday: weekly coverage also refreshes outside Monday.


def configure(db: Session, *, at: datetime = SLOT) -> None:
    services.set_schedule(db, 'cisa-kev', 120, at=at - timedelta(seconds=1), starts_at=at)
    for cadence in ('daily', 'weekly'):
        services.set_digest_schedule(
            db, cadence, enabled=True, at=at - timedelta(seconds=1), refresh_minutes=120
        )


@pytest.mark.parametrize('cadence', ['daily', 'weekly'])
@pytest.mark.parametrize('hour', [0, 1, 10, 11, 22, 23])
def test_two_hour_calendar_uses_even_utc_hours_and_full_rolling_windows(cadence: str, hour: int) -> None:
    calendar = DigestCalendar(cadence, refresh_minutes=120)
    at = SLOT.replace(hour=hour, minute=59, second=59)
    start, end = calendar.window(at)
    assert end == at.replace(hour=hour - hour % 2, minute=0, second=0)
    assert end - start == timedelta(days=1 if cadence == 'daily' else 7)
    assert calendar.window(end)[1] == end
    assert calendar.window(end - timedelta(microseconds=1))[1] == end - timedelta(hours=2)
    assert calendar.next_slot(at) == end + timedelta(hours=2)


@pytest.mark.parametrize('interval', [-1, 60, 121, 1440])
def test_unsupported_refresh_intervals_are_rejected(interval: int) -> None:
    with pytest.raises(ValueError, match='two-hour'):
        DigestCalendar('daily', refresh_minutes=interval)


@pytest.mark.parametrize(('zone', 'time'), [('America/New_York', '00:00'), ('UTC', '07:00')])
def test_refresh_requires_fixed_utc_anchor(zone: str, time: str) -> None:
    with pytest.raises(ValueError, match='UTC and 00:00'):
        DigestCalendar('weekly', zone, time, refresh_minutes=120)


def test_refresh_schedule_is_future_only_idempotent_and_mode_changes_cancel_runs(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        services.set_actor(db, 'user:admin')
        configure(db)
        row = db.get(DigestSchedule, 'weekly')
        assert row is not None
        generation = row.generation
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        view = services.set_digest_schedule(db, 'weekly', enabled=True, at=SLOT, refresh_minutes=120)
        assert view.refresh_minutes == 120
        assert view.next_run_at == services.stamp(SLOT)
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        runs = queue(db, SLOT)
        view = services.set_digest_schedule(db, 'weekly', enabled=True, at=SLOT, refresh_minutes=0)
        assert view.next_run_at == '2026-12-14T00:00:00+00:00'
        assert row.generation != generation
        assert next(run for run in runs if run.cadence == 'weekly').status == 'cancelled'
        assert any(event.actor == 'user:admin' for event in db.scalars(select(AuditEvent)))


def test_two_hour_cadences_share_source_and_epss_barriers_then_keep_full_overlapping_windows(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        configure(db)
        services.set_lookup_switch(db, 'epss', True, at=SLOT - timedelta(seconds=1))
        assert len(queue(db, SLOT)) == 2
        batch = db.scalars(select(DigestCollectionBatch)).one()
        assert batch.deadline_at == services.stamp(SLOT + timedelta(hours=2))
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=1)) == []
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title='Synthetic collected campaign',
                body='Researchers observed malware exploiting CVE-2026-12345.',
                source_name='Synthetic exercise',
                source_url='https://blog.talosintelligence.com/synthetic/',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('talos', 'synthetic-two-hour'),
        )
        collected = services.stamp(SLOT + timedelta(seconds=1))
        doc.created_at = collected
        finish_source(db, at=SLOT)
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3)) == []
        assert batch.status == 'enriching'
        db.add(
            Enrichment(
                provider='epss',
                cve='CVE-2026-12345',
                payload=json.dumps({'epss': 0.04, 'date': '2026-12-08'}),
                fetched_at=services.stamp(SLOT + timedelta(seconds=4)),
            )
        )
    with session_factory.begin() as db:
        publications = services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=5))
        assert len(publications) == 2
        for job in publications:
            first = services.execute_digest_job(db, job.key, at=SLOT + timedelta(seconds=6))
            assert services.execute_digest_job(db, job.key, at=SLOT + timedelta(seconds=7)) == first
        originals = {
            view.id: view.digest.model_dump_json()
            for view in services.list_digest_editions(db, max_tlp='CLEAR')
        }
        for view in services.list_digest_editions(db, max_tlp='CLEAR'):
            assert view.scheduled_for == services.stamp(SLOT)
            assert view.digest.stories[0].evidence[0].collected_at == collected
            assert view.window_end == services.stamp(SLOT + timedelta(seconds=5))
    next_slot = SLOT + timedelta(hours=2)
    with session_factory.begin() as db:
        assert len(queue(db, next_slot)) == 2
        with pytest.raises(services.DigestPublicationBlocked, match='still in progress'):
            services.publish_digest_edition(db, 'weekly', max_tlp='CLEAR', now=next_slot)
        finish_source(db, at=next_slot)
        publications = services.enqueue_due_digest_schedules(db, at=next_slot + timedelta(seconds=3))
        assert len(publications) == 2
        for job in publications:
            services.execute_digest_job(db, job.key, at=next_slot + timedelta(seconds=4))
        assert db.scalar(select(func.count()).select_from(DigestCollectionBatch)) == 2
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 4
        for cadence, days in [('daily', 1), ('weekly', 7)]:
            latest, previous = services.list_digest_editions(db, cadence=cadence, max_tlp='CLEAR')
            assert datetime.fromisoformat(latest.window_end) - datetime.fromisoformat(
                latest.window_start
            ) == timedelta(days=days)
            assert latest.window_start < previous.window_end
            assert latest.digest.report_count == 1
            assert latest.digest.since_last_count == 0
            assert previous.digest.model_dump_json() == originals[previous.id]


@pytest.mark.parametrize('state', ['collecting', 'enriching', 'ready'])
def test_expired_prior_slot_blocks_without_publication_retry_flood(
    session_factory: sessionmaker[Session], state: str
) -> None:
    with session_factory.begin() as db:
        configure(db)
        if state == 'enriching':
            services.set_lookup_switch(db, 'epss', True, at=SLOT - timedelta(seconds=1))
            services.ingest(
                db,
                DocumentInput(
                    title='Synthetic missing score',
                    body='CVE-2026-12345',
                    source_name='Synthetic exercise',
                    tlp='CLEAR',
                ),
            )
        previous = queue(db, SLOT)
        if state != 'collecting':
            finish_source(db, at=SLOT)
            assert len(services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3))) == (
                2 if state == 'ready' else 0
            )
        assert db.scalars(select(DigestCollectionBatch)).one().status == state
        next_slot = SLOT + timedelta(hours=2)
        new = queue(db, next_slot)
        assert len(new) == 2
        assert all(run.status == 'blocked' for run in previous)
        for run in previous:
            assert 'deadline passed' in services.execute_digest_job(db, run.id, at=next_slot)
        for seconds in (1, 2, 3):
            assert services.enqueue_due_digest_schedules(db, at=next_slot + timedelta(seconds=seconds)) == []
        assert db.scalar(select(func.count()).select_from(DigestRun)) == 4
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        count = db.scalar(
            select(func.count()).select_from(Job).where(Job.kind == services.DIGEST_PUBLICATION)
        )
        assert count == (2 if state == 'ready' else 0)


def test_two_hour_source_failure_never_publishes(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        configure(db)
        queue(db, SLOT)
        source = db.scalars(select(Job).where(Job.kind == services.SOURCE_SYNC)).one()
        source.max_attempts = 1
        finish_source(db, at=SLOT, ok=False)
        assert services.enqueue_due_digest_schedules(db, at=SLOT + timedelta(seconds=3)) == []
        assert all(view.state == 'blocked' for view in services.digest_schedules(db))
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        assert (
            db.scalar(select(func.count()).select_from(Job).where(Job.kind == services.DIGEST_PUBLICATION))
            == 0
        )


def test_downtime_only_prepares_latest_two_hour_slot(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        configure(db)
        at = SLOT + timedelta(hours=9, minutes=15)
        runs = queue(db, at)
        assert len(runs) == 2
        assert {run.slot_at for run in runs} == {services.stamp(SLOT + timedelta(hours=8))}
        assert services.prepare_digest_collections(db, at=at) == []
        assert {view.next_run_at for view in services.digest_schedules(db)} == {
            services.stamp(SLOT + timedelta(hours=10))
        }
        assert db.scalar(select(func.count()).select_from(DigestCollectionBatch)) == 1


def test_shared_legacy_and_refresh_batch_uses_shortest_deadline(
    session_factory: sessionmaker[Session],
) -> None:
    slot = datetime(2026, 12, 7, tzinfo=UTC)
    with session_factory.begin() as db:
        configure(db, at=slot)
        services.set_digest_schedule(db, 'daily', enabled=True, at=slot - timedelta(seconds=1))
        queue(db, slot)
        batch = db.scalars(select(DigestCollectionBatch)).one()
        assert batch.deadline_at == services.stamp(slot + timedelta(hours=2))
