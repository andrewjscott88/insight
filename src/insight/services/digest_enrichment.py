"""A bounded, read-only EPSS completion barrier after a digest's source collection."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from ..models import DigestCollectionBatch, Document, Enrichment, Entity, Job, Observation, SourceSwitch
from .common import stamp
from .lookups import CVE_LOOKUP, STALE_AFTER


def _epss_switch(db: Session) -> tuple[bool, str | None]:
    row = db.execute(
        select(SourceSwitch.enabled, SourceSwitch.updated_at).where(SourceSwitch.source_key == 'lookup:epss')
    ).one_or_none()
    return (bool(row.enabled), row.updated_at) if row else (False, None)


def _epss_valid(db: Session, batch: DigestCollectionBatch) -> bool:
    return not batch.epss_required or _epss_switch(db) == (True, batch.epss_switch_updated_at)


def _advance_epss(db: Session, batch: DigestCollectionBatch, at: datetime) -> tuple[bool, str, str]:
    """Return ready, a safe blocking reason, and latest cache commit time. Never fetch or queue here."""
    if not batch.epss_required:
        return True, '', ''
    if not _epss_valid(db, batch):
        return False, 'epss-disabled', ''
    if batch.epss_targets is None:
        fresh = exists().where(
            Enrichment.cve == Entity.value,
            Enrichment.provider == 'epss',
            Enrichment.fetched_at >= stamp(at - STALE_AFTER['epss']),
        )
        targets = list(
            db.scalars(
                select(Entity.value)
                .join(Observation, Observation.entity_id == Entity.id)
                .join(Document, Document.id == Observation.document_id)
                .where(
                    Entity.kind == 'cve',
                    Document.is_current.is_(True),
                    Document.tlp == 'CLEAR',
                    Observation.review_status != 'rejected',
                    ~fresh,
                )
                .distinct()
                .order_by(Entity.value)
                .limit(10_001)
            )
        )
        if len(targets) > 10_000:
            return False, 'enrichment-limit', ''
        batch.epss_targets = json.dumps(targets)
        batch.enrichment_started_at = stamp(at)
    targets = json.loads(batch.epss_targets)
    if not isinstance(targets, list) or len(targets) > 10_000 or not batch.enrichment_started_at:
        return False, 'invalid-prerequisite', ''
    latest = ''
    complete = 0
    for offset in range(0, len(targets), 200):
        rows = list(
            db.execute(
                select(Enrichment.cve, Enrichment.fetched_at).where(
                    Enrichment.cve.in_(targets[offset : offset + 200]),
                    Enrichment.provider == 'epss',
                    Enrichment.fetched_at >= batch.enrichment_started_at,
                )
            )
        )
        complete += len(rows)
        latest = max(latest, *(row.fetched_at for row in rows)) if rows else latest
    if complete == len(targets):
        return True, '', latest
    failed = db.scalar(
        select(Job.id)
        .where(
            Job.kind == CVE_LOOKUP,
            Job.key == 'epss',
            Job.status == 'failed',
            Job.finished_at >= batch.enrichment_started_at,
        )
        .limit(1)
    )
    return False, 'epss-failed' if failed else '', latest
