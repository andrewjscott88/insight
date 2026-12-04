"""Calendar windows, opt-in scheduling, and fixed-window retries through the generic job runner."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.models import AuditEvent, DigestEdition, DigestSchedule, Job

T0 = datetime(2026, 12, 2, tzinfo=UTC)


@pytest.mark.parametrize(
    ('cadence', 'end', 'hours'),
    [
        ('daily', '2026-03-08T11:00:00+00:00', 23),
        ('daily', '2026-11-01T12:00:00+00:00', 25),
        ('weekly', '2026-03-09T11:00:00+00:00', 167),
        ('weekly', '2026-11-02T12:00:00+00:00', 169),
    ],
)
def test_calendar_bounds_follow_local_cutoffs_across_dst(cadence: str, end: str, hours: int) -> None:
    calendar = DigestCalendar(cadence, timezone='America/New_York', local_time='07:00')
    moment = datetime.fromisoformat(end)
    start, actual_end = calendar.window(moment)
    assert actual_end == moment
    assert (actual_end - start).total_seconds() == hours * 3600
    assert calendar.window(moment - timedelta(seconds=1))[1] == start
    assert calendar.window(calendar.next_slot(moment))[0] == actual_end


def test_repeated_and_missing_wall_times_have_only_one_cutoff() -> None:
    spring = DigestCalendar('daily', timezone='America/New_York', local_time='02:30')
    spring_slot = datetime(2026, 3, 8, 7, 30, tzinfo=UTC)
    assert spring.next_slot(spring_slot - timedelta(seconds=1)) == spring_slot
    assert spring.next_slot(spring_slot) == datetime(2026, 3, 9, 6, 30, tzinfo=UTC)
    fall = DigestCalendar('daily', timezone='America/New_York', local_time='01:30')
    first = datetime(2026, 11, 1, 5, 30, tzinfo=UTC)
    assert fall.window(first)[1] == first
    assert fall.next_slot(first) == datetime(2026, 11, 2, 6, 30, tzinfo=UTC)
    skipped_day = DigestCalendar('daily', timezone='Pacific/Apia')
    start, end = skipped_day.window(datetime(2011, 12, 31, tzinfo=UTC))
    assert start < end
    assert skipped_day.next_slot(end) > end


@pytest.mark.parametrize(
    ('cadence', 'zone', 'local_time', 'weekday'),
    [
        ('monthly', 'UTC', '07:00', 0),
        ('daily', 'unknown/zone', '07:00', 0),
        ('daily', '/bad', '07:00', 0),
        ('daily', 'x' * 81, '07:00', 0),
        ('daily', 'UTC', '7:00', 0),
        ('daily', 'UTC', '24:00', 0),
        ('daily', 'UTC', '07:60', 0),
        ('weekly', 'UTC', '07:00', 7),
    ],
)
def test_calendar_rejects_invalid_settings(cadence: str, zone: str, local_time: str, weekday: int) -> None:
    with pytest.raises(ValueError, match=r'Choose|Use'):
        DigestCalendar(cadence, zone, local_time, weekday)


def test_calendar_rejects_naive_clock() -> None:
    with pytest.raises(ValueError, match='time zone'):
        DigestCalendar('daily').window(datetime(2026, 12, 2))  # noqa: DTZ001 - invalid input under test


def test_default_calendars_are_off_and_reads_do_not_write(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        schedules = services.digest_schedules(db)
        assert [(s.cadence, s.enabled, s.local_time) for s in schedules] == [
            ('daily', False, '00:00'),
            ('weekly', False, '00:00'),
        ]
        assert services.enqueue_due_digest_schedules(db, at=T0) == []
        assert db.scalar(select(func.count()).select_from(DigestSchedule)) == 0
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == 0
        assert not db.new
        assert not db.dirty


def test_enable_is_future_only_idempotent_and_audited(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        services.set_actor(db, 'user:admin')
        first = services.set_digest_schedule(db, 'daily', enabled=True, at=T0)
        assert first.next_run_at == services.stamp(T0 + timedelta(days=1))
        assert services.set_digest_schedule(db, 'daily', enabled=True, at=T0 + timedelta(hours=1)) == first
        assert services.enqueue_due_digest_schedules(db, at=T0) == []
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == 'digest.schedule.update'))
        assert event is not None
        assert event.actor == 'user:admin'


def test_downtime_freezes_only_latest_slot_and_missing_sources_block(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        services.set_digest_schedule(db, 'daily', enabled=True, at=T0 - timedelta(days=30))
        runs = services.prepare_digest_collections(db, at=T0)
        assert len(runs) == 1
        assert runs[0].slot_at == services.stamp(T0)
        assert services.prepare_digest_collections(db, at=T0) == []
        assert services.enqueue_due_digest_schedules(db, at=T0) == []
        assert services.digest_schedules(db)[0].state == 'blocked'
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0


@pytest.mark.parametrize('disable', [True, False])
def test_off_or_changed_schedule_invalidates_pending_jobs(
    session_factory: sessionmaker[Session],
    disable: bool,
) -> None:
    with session_factory.begin() as db:
        services.set_digest_schedule(db, 'daily', enabled=True, at=T0 - timedelta(days=1))
        run = services.prepare_digest_collections(db, at=T0)[0]
        services.set_digest_schedule(db, 'daily', enabled=not disable, local_time='08:00', at=T0)
        assert 'skipped' in services.execute_digest_job(db, run.id, at=T0)
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        if disable:
            assert services.digest_schedules(db)[0].next_run_at is None


def test_unknown_job_is_rejected(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db, pytest.raises(ValueError, match='job key'):
        services.execute_digest_job(db, 'bad-key', at=T0)
