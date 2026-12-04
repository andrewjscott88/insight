"""Opt-in calendar runs which publish only after their exact source collection has completed."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..digest_calendar import DigestCalendar, aware_utc, digest_cadence
from ..models import DigestCollectionBatch, DigestRun, DigestSchedule, Job, uid
from .audit import DEFAULT_ACTOR, audit
from .common import stamp
from .digest_collection import _MESSAGES, _advance_collection, _block, _collection_for_slot, _sources_valid
from .digest_editions import DigestEditionView, _previous_cutoff, _publish_window, get_digest_edition
from .digest_enrichment import _epss_valid
from .jobs import enqueue_job

DIGEST_PUBLICATION: Final = 'digest.publish'


class DigestPublicationBlocked(ValueError):
    """A safe explanation for a manual attempt to bypass a scheduled collection."""


@dataclass(frozen=True, slots=True)
class DigestScheduleView:
    cadence: str
    enabled: bool = False
    timezone: str = 'UTC'
    local_time: str = '00:00'
    weekday: int = 0
    next_run_at: str | None = None
    updated_at: str | None = None
    state: str = 'idle'
    slot_at: str | None = None
    captured_at: str | None = None
    status_message: str = ''
    refresh_minutes: int = 0


def _view(db: Session, row: DigestSchedule) -> DigestScheduleView:
    run = db.scalar(
        select(DigestRun).where(DigestRun.cadence == row.cadence).order_by(DigestRun.slot_at.desc()).limit(1)
    )
    batch = db.get(DigestCollectionBatch, run.batch_id) if run else None
    state, message = 'idle', ''
    if run and batch:
        state = run.status if run.status != 'waiting' else batch.status
        if state == 'published':
            message = 'The edition was published after collection finished.'
        elif state == 'cancelled':
            message = 'The calendar changed. Its pending edition was cancelled.'
        elif state == 'blocked':
            message = _MESSAGES.get(batch.reason, 'Publication did not complete. Check Recent sync activity.')
        else:
            message = _MESSAGES.get(state, '')
    return DigestScheduleView(
        row.cadence,
        row.enabled,
        row.timezone,
        row.local_time,
        row.weekday,
        row.next_run_at,
        row.updated_at,
        state,
        run.slot_at if run else None,
        batch.capture_at if batch else None,
        message,
        row.refresh_minutes,
    )


def digest_schedules(db: Session) -> list[DigestScheduleView]:
    """Both calendars start off. Status reads never advance work or create rows."""
    rows = {row.cadence: row for row in db.scalars(select(DigestSchedule))}
    return [_view(db, rows[key]) if key in rows else DigestScheduleView(key) for key in ('daily', 'weekly')]


def set_digest_schedule(
    db: Session,
    cadence: str,
    *,
    enabled: bool,
    at: datetime,
    local_time: str = '00:00',
    timezone: str = 'UTC',
    weekday: int = 0,
    refresh_minutes: int = 0,
) -> DigestScheduleView:
    moment = aware_utc(at)
    calendar = DigestCalendar(cadence, timezone, local_time, weekday, refresh_minutes)
    row = db.scalar(select(DigestSchedule).where(DigestSchedule.cadence == cadence).with_for_update())
    if row is not None and (row.enabled, row.timezone, row.local_time, row.weekday, row.refresh_minutes) == (
        enabled,
        timezone,
        local_time,
        weekday,
        refresh_minutes,
    ):
        return _view(db, row)
    if row is None:
        row = DigestSchedule(cadence=digest_cadence(cadence))
        db.add(row)
    row.enabled, row.timezone, row.local_time, row.weekday = enabled, timezone, local_time, weekday
    row.refresh_minutes = refresh_minutes
    row.generation = uid()
    row.next_run_at = stamp(calendar.next_slot(moment)) if enabled else None
    row.updated_at, row.actor = stamp(moment), str(db.info.get('actor', DEFAULT_ACTOR))
    for run in db.scalars(
        select(DigestRun).where(
            DigestRun.cadence == cadence,
            DigestRun.status.in_(('waiting', 'ready', 'blocked')),
        )
    ):
        run.status = 'cancelled'
    audit(
        db,
        'digest.schedule.update',
        cadence,
        (
            f'every {refresh_minutes} minutes UTC'
            if refresh_minutes
            else f'{local_time} {timezone}; weekday {weekday}'
        )
        if enabled
        else 'off',
    )
    db.flush()
    return _view(db, row)


def prepare_digest_collections(db: Session, *, at: datetime) -> list[DigestRun]:
    """Freeze due calendars and expected source sets before source schedules advance, in one transaction."""
    moment = aware_utc(at)
    result = []
    for row in db.scalars(
        select(DigestSchedule)
        .where(
            DigestSchedule.enabled.is_(True),
            DigestSchedule.next_run_at <= stamp(moment),
        )
        .with_for_update()
    ):
        calendar = DigestCalendar(row.cadence, row.timezone, row.local_time, row.weekday, row.refresh_minutes)
        start, slot = calendar.window(moment)
        run = db.scalar(
            select(DigestRun).where(DigestRun.cadence == row.cadence, DigestRun.slot_at == stamp(slot))
        )
        if run is None:
            batch = _collection_for_slot(db, slot, moment, deadline=calendar.next_slot(slot))
            run = DigestRun(
                cadence=row.cadence,
                generation=row.generation,
                slot_start=stamp(start),
                slot_at=stamp(slot),
                batch_id=batch.id,
            )
            db.add(run)
            db.flush()
            audit(db, 'digest.schedule.queue', row.cadence, run.id)
        result.append(run)
        row.next_run_at = stamp(calendar.next_slot(moment))
    return result


def enqueue_due_digest_schedules(db: Session, *, at: datetime) -> list[Job]:
    """Advance durable barriers; waiting for collection consumes no publication jobs or attempts."""
    moment = aware_utc(at)
    queued = []
    for run in db.scalars(
        select(DigestRun).where(DigestRun.status.in_(('waiting', 'ready'))).with_for_update()
    ):
        calendar = db.get(DigestSchedule, run.cadence, populate_existing=True)
        if calendar is None or not calendar.enabled or calendar.generation != run.generation:
            run.status = 'cancelled'
            continue
        batch = db.get(DigestCollectionBatch, run.batch_id, populate_existing=True)
        if batch is None:
            run.status = 'blocked'
            continue
        _advance_collection(db, batch, moment)
        if batch.status == 'blocked':
            run.status = 'blocked'
        elif batch.status == 'ready':
            failed = db.scalar(
                select(Job.id)
                .where(Job.kind == DIGEST_PUBLICATION, Job.key == run.id, Job.status == 'failed')
                .limit(1)
            )
            if failed:
                run.status = 'blocked'
                continue
            if batch.capture_at is None:
                _block(db, batch, 'invalid-prerequisite')
                run.status = 'blocked'
                continue
            capture = aware_utc(datetime.fromisoformat(batch.capture_at))
            run.effective_start = stamp(capture - timedelta(days=DigestCalendar(run.cadence).days))
            previous = _previous_cutoff(db, run.cadence, capture, max_tlp='CLEAR')
            run.gap_start = previous if previous and previous < run.effective_start else None
            run.status = 'ready'
            queued.append(enqueue_job(db, DIGEST_PUBLICATION, run.id, at=moment, actor='schedule'))
    return queued


def execute_digest_job(db: Session, key: str, *, at: datetime | None = None) -> str:
    """Publish a completed run once, rechecking schedule generation and collection prerequisites."""
    run = db.get(DigestRun, key)
    if run is None:
        raise ValueError('Invalid digest job key.')
    row = db.scalar(
        select(DigestSchedule)
        .where(DigestSchedule.cadence == run.cadence)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # Match calendar edits/queueing: lock the calendar before its run, then refresh the run's state.
    run = db.scalar(
        select(DigestRun)
        .where(DigestRun.id == key)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if run is None:
        raise ValueError('Invalid digest job key.')
    if row is None or not row.enabled or row.generation != run.generation or run.status == 'cancelled':
        run.status = 'cancelled' if run.status != 'published' else run.status
        return 'Digest calendar changed or is off; skipped.'
    if run.status == 'published':
        return f'Published {run.cadence} digest {run.edition_id}.'
    moment = aware_utc(at or datetime.now(UTC))
    batch = db.get(DigestCollectionBatch, run.batch_id, populate_existing=True)
    calendar = DigestCalendar(row.cadence, row.timezone, row.local_time, row.weekday, row.refresh_minutes)
    slot = aware_utc(datetime.fromisoformat(run.slot_at))
    if batch is not None and (
        moment >= datetime.fromisoformat(batch.deadline_at) or moment >= calendar.next_slot(slot)
    ):
        if batch.status != 'blocked':
            _block(db, batch, 'deadline')
        run.status = 'blocked'
        return 'Collection deadline passed; no edition published.'
    if (
        batch is None
        or batch.status != 'ready'
        or run.status != 'ready'
        or not batch.capture_at
        or not run.effective_start
    ):
        raise DigestPublicationBlocked(
            'Collection is still in progress. Publication will wait for it to finish.'
        )
    if not _sources_valid(db, batch):
        _block(db, batch, 'source-changed')
        run.status = 'blocked'
        return 'Collection changed; no edition published.'
    if not _epss_valid(db, batch):
        _block(db, batch, 'epss-disabled')
        run.status = 'blocked'
        return 'Collection changed; no edition published.'
    end = aware_utc(datetime.fromisoformat(batch.capture_at))
    start = end - timedelta(days=calendar.days)
    run.effective_start = stamp(start)
    if (
        calendar.window(slot) != (datetime.fromisoformat(run.slot_start), slot)
        or end >= datetime.fromisoformat(batch.deadline_at)
        or end > moment
        or not start < end
        or moment >= calendar.next_slot(slot)
    ):
        raise ValueError('Invalid digest publication window.')
    coverage = [f'Scheduled collection: {run.slot_at}. Collection finished before {batch.capture_at}.']
    if run.gap_start:
        coverage.append(
            f'No edition covered {run.gap_start} to {run.effective_start}; missed slots were skipped.'
        )
    edition = _publish_window(
        db,
        calendar,
        max_tlp='CLEAR',
        now=moment,
        start=start,
        end=end,
        scheduled_for=slot,
        coverage=tuple(coverage),
    )
    run.status, run.edition_id = 'published', edition.id
    return f'Published {run.cadence} digest {edition.id}.'


def _manual_publication_guard(
    db: Session, cadence: str, slot: datetime, at: datetime, max_tlp: str | None
) -> DigestEditionView | None:
    # Serialize with the scheduler's calendar advance before reading its newly created run.
    row = db.scalar(
        select(DigestSchedule)
        .where(DigestSchedule.cadence == cadence)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is not None and row.refresh_minutes:
        # A legacy/manual calendar argument cannot bypass this cadence's current two-hour collection.
        calendar = DigestCalendar(row.cadence, row.timezone, row.local_time, row.weekday, row.refresh_minutes)
        _, slot = calendar.window(at)
    run = db.scalar(
        select(DigestRun)
        .where(DigestRun.cadence == cadence, DigestRun.slot_at == stamp(slot))
        .execution_options(populate_existing=True)
    )
    if run is not None and run.status == 'published' and run.edition_id:
        return get_digest_edition(db, run.edition_id, max_tlp=max_tlp)
    if run is not None and run.status in ('blocked', 'cancelled'):
        raise DigestPublicationBlocked(
            'Collection did not complete. Check Recent sync activity before publishing.'
        )
    if (run is not None and run.status in ('waiting', 'ready')) or (
        row is not None and row.enabled and row.next_run_at is not None and row.next_run_at <= stamp(at)
    ):
        raise DigestPublicationBlocked(
            'Collection is still in progress. Publication will wait for it to finish.'
        )
    return None
