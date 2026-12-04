"""Durable source prerequisites for a logical digest slot; no network calls or public error details."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import DigestCollectionBatch, DigestCollectionSource, Job, Schedule, SourceSwitch
from ..source_registry import SOURCES, in_use, is_operator_source
from .audit import audit
from .common import stamp
from .digest_enrichment import _advance_epss, _epss_switch
from .jobs import SOURCE_SYNC, enqueue_job
from .operator_sources import get_operator_source
from .sources import source_switches

_MESSAGES = {
    'collecting': 'Collection is in progress. Publication waits for every required source.',
    'enriching': 'Source collection finished. Publication waits for the enabled EPSS checks.',
    'ready': 'Collection finished. The edition is ready to publish.',
    'no-sources': 'No source collection is scheduled at this time. Align source schedules in Settings.',
    'source-changed': 'A required source or its schedule changed. No edition was published.',
    'source-failed': 'A required source failed. Check Recent sync activity. No edition was published.',
    'missing-job': 'A required collection record is missing. No edition was published.',
    'invalid-prerequisite': 'A collection record could not be verified. No edition was published.',
    'epss-disabled': 'EPSS checks changed during collection. No edition was published.',
    'epss-failed': 'Required EPSS checks failed. No edition was published.',
    'enrichment-limit': 'This collection exceeds the lookup limit. No edition was published.',
    'deadline': 'The collection deadline passed. No edition was published.',
}


def _block(db: Session, batch: DigestCollectionBatch, reason: str) -> None:
    batch.status, batch.reason = 'blocked', reason
    audit(db, 'digest.collection.blocked', batch.id, reason)


def _collection_for_slot(
    db: Session, slot: datetime, at: datetime, *, deadline: datetime | None = None
) -> DigestCollectionBatch:
    """Freeze the expected aligned source schedules before the ordinary scheduler advances them."""
    existing = db.scalar(select(DigestCollectionBatch).where(DigestCollectionBatch.slot_at == stamp(slot)))
    deadline_at = stamp(min(slot + timedelta(hours=6), deadline or slot + timedelta(hours=6)))
    if existing is not None:
        if deadline_at < existing.deadline_at:
            existing.deadline_at = deadline_at
            audit(db, 'digest.collection.deadline', existing.id, deadline_at)
        return existing
    epss_enabled, epss_updated = _epss_switch(db)
    batch = DigestCollectionBatch(
        slot_at=stamp(slot),
        deadline_at=deadline_at,
        created_at=stamp(at),
        epss_required=epss_enabled,
        epss_switch_updated_at=epss_updated,
    )
    db.add(batch)
    db.flush()
    count = 0
    switches = source_switches(db)
    for schedule in db.scalars(select(Schedule).where(Schedule.enabled.is_(True)).with_for_update()):
        if not schedule.next_run_at or schedule.interval_minutes <= 0:
            continue
        first = datetime.fromisoformat(schedule.next_run_at)
        if first > slot or (slot - first) % timedelta(minutes=schedule.interval_minutes):
            continue
        revision = None
        if is_operator_source(schedule.source_key):
            try:
                source = get_operator_source(db, schedule.source_key, max_tlp='CLEAR')
            except LookupError:
                continue
            if not source.enabled:
                continue
            revision = source.revision
        elif schedule.source_key not in SOURCES or not in_use(SOURCES[schedule.source_key], switches):
            continue
        db.add(
            DigestCollectionSource(
                batch_id=batch.id,
                source_key=schedule.source_key,
                schedule_updated_at=schedule.updated_at,
                switch_updated_at=db.scalar(
                    select(SourceSwitch.updated_at).where(SourceSwitch.source_key == schedule.source_key)
                ),
                source_revision=revision,
            )
        )
        count += 1
    if not count:
        _block(db, batch, 'no-sources')
    audit(db, 'digest.collection.queue', batch.id, f'{count} required sources; {batch.slot_at}')
    db.flush()
    return batch


def _sources_valid(db: Session, batch: DigestCollectionBatch) -> bool:
    switches = source_switches(db)
    items = list(
        db.scalars(select(DigestCollectionSource).where(DigestCollectionSource.batch_id == batch.id))
    )
    if not items:
        return False
    for item in items:
        schedule = db.get(Schedule, item.source_key, populate_existing=True)
        if schedule is None or not schedule.enabled or schedule.updated_at != item.schedule_updated_at:
            return False
        switch_updated = db.scalar(
            select(SourceSwitch.updated_at).where(SourceSwitch.source_key == item.source_key)
        )
        if switch_updated != item.switch_updated_at:
            return False
        if is_operator_source(item.source_key):
            try:
                source = get_operator_source(db, item.source_key, max_tlp='CLEAR')
            except LookupError:
                return False
            if not source.enabled or not source.configured or source.revision != item.source_revision:
                return False
        elif item.source_key not in SOURCES or not in_use(SOURCES[item.source_key], switches):
            return False
    return True


def _advance_collection(db: Session, batch: DigestCollectionBatch, at: datetime) -> None:
    """Wait durably without consuming publication attempts; only exact-slot successes satisfy a source."""
    if batch.status == 'blocked':
        return
    if stamp(at) >= batch.deadline_at:
        _block(db, batch, 'deadline')
        return
    if batch.status == 'ready':
        return
    if not _sources_valid(db, batch):
        _block(db, batch, 'source-changed')
        return
    items = list(
        db.scalars(select(DigestCollectionSource).where(DigestCollectionSource.batch_id == batch.id))
    )
    if not items:
        _block(db, batch, 'no-sources')
        return
    latest = batch.slot_at
    waiting = False
    for item in items:
        if item.completed_at:
            latest = max(latest, item.completed_at)
            continue
        if item.job_id is None:
            candidate = enqueue_job(
                db,
                SOURCE_SYNC,
                item.source_key,
                at=at,
                actor='schedule',
                scheduled_for=datetime.fromisoformat(batch.slot_at),
            )
            if candidate.scheduled_for != batch.slot_at:
                waiting = True
                continue
            item.job_id = candidate.id
        job = db.get(Job, item.job_id, populate_existing=True)
        if job is None:
            _block(db, batch, 'missing-job')
            return
        if job.kind != SOURCE_SYNC or job.key != item.source_key or job.scheduled_for != batch.slot_at:
            _block(db, batch, 'invalid-prerequisite')
            return
        if job.status == 'failed':
            _block(db, batch, 'source-failed')
            return
        if job.status != 'succeeded':
            waiting = True
            continue
        if (
            not job.started_at
            or not job.finished_at
            or job.started_at < batch.slot_at
            or job.finished_at < job.started_at
        ):
            _block(db, batch, 'invalid-prerequisite')
            return
        item.completed_at = job.finished_at
        latest = max(latest, item.completed_at)
    if waiting:
        return
    batch.status = 'enriching'
    ready, reason, checked = _advance_epss(db, batch, at)
    if reason:
        _block(db, batch, reason)
    elif ready and stamp(at) > max(latest, checked):
        batch.capture_at, batch.status = stamp(at), 'ready'
        audit(db, 'digest.collection.complete', batch.id, batch.capture_at)
