"""Explicit guide reviews and currently authorized, package-scoped historical comparisons."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..hunt_guide_changes import (
    MAX_GUIDE_HISTORY,
    GuideCaptureInfo,
    GuideChanges,
    GuideSnapshotData,
    decode_snapshot,
    encode_snapshot,
    guide_deltas,
)
from ..models import HuntGuideSnapshot, HuntPackage, uid
from ..schemas import HuntGuideReviewInput, most_restrictive
from .actors import _check_label, _who
from .audit import audit
from .hunt_packages import HuntPackageConflict
from .hunt_snapshot_access import _MISSING, _authorize_dependencies
from .hunt_snapshot_build import _build_capture
from .tlp import visible_levels


def _clock(now: datetime | None) -> datetime:
    when = now or datetime.now(UTC)
    if when.tzinfo is None:
        raise ValueError('A guide review time needs a time zone')
    return when.astimezone(UTC)


def _parent(db: Session, package_id: str, max_tlp: str | None) -> Mapping[str, Any]:
    table = HuntPackage.__table__
    row = (
        db.execute(select(table).where(table.c.id == package_id, table.c.tlp.in_(visible_levels(max_tlp))))
        .mappings()
        .first()
    )
    if row is None:
        raise LookupError(_MISSING)
    return {str(key): value for key, value in row.items()}


def _row(db: Session, package_id: str, *, content_hash: str | None = None) -> Mapping[str, Any] | None:
    table = HuntGuideSnapshot.__table__
    stmt = select(table).where(table.c.package_id == package_id)
    if content_hash is not None:
        stmt = stmt.where(table.c.content_hash == content_hash)
    row = db.execute(stmt.order_by(table.c.revision.desc()).limit(1)).mappings().first()
    return {str(key): value for key, value in row.items()} if row is not None else None


def _read(db: Session, row: Mapping[str, Any] | None, max_tlp: str | None) -> tuple[GuideSnapshotData, str]:
    if row is None or row['tlp'] not in visible_levels(max_tlp):
        raise LookupError(_MISSING)
    try:
        data = decode_snapshot(str(row['payload']), str(row['payload_sha256']))
        if (
            row['content_hash'] != data.content_hash
            or row['schema_version'] != data.guide_schema
            or row['tlp'] != data.tlp
            or datetime.fromisoformat(str(row['created_at'])) != datetime.fromisoformat(data.created_at)
            or datetime.fromisoformat(str(row['valid_until'])) != datetime.fromisoformat(data.valid_until)
        ):
            raise ValueError(_MISSING)
    except ValueError as exc:
        raise LookupError(_MISSING) from exc
    return data, most_restrictive(data.tlp, _authorize_dependencies(db, data.dependencies, max_tlp))


def _info(data: GuideSnapshotData, row: Mapping[str, Any] | None = None) -> GuideCaptureInfo:
    return GuideCaptureInfo(
        snapshot_id=str(row['id']) if row else None,
        revision=int(row['revision']) if row else None,
        guide_id=data.guide_id,
        kind=data.kind,
        ref=data.ref,
        content_hash=data.content_hash,
        guide_schema=data.guide_schema,
        created_at=data.created_at,
        valid_until=data.valid_until,
        captured_tlp=data.tlp,
    )


def _comparison(
    db: Session,
    package_id: str,
    before: GuideSnapshotData,
    after: GuideSnapshotData,
    before_row: Mapping[str, Any],
    after_row: Mapping[str, Any] | None,
    max_tlp: str | None,
    when: datetime,
) -> GuideChanges:
    # Authorization is repeated after the current build and diff operands have been selected.
    label = most_restrictive(
        str(_parent(db, package_id, max_tlp)['tlp']),
        before.tlp,
        after.tlp,
        _authorize_dependencies(db, before.dependencies, max_tlp),
        _authorize_dependencies(db, after.dependencies, max_tlp),
    )
    comparison = GuideChanges.model_validate(
        {
            'package_id': package_id,
            'available': True,
            'tlp': label,
            'before': _info(before, before_row),
            'after': _info(after, after_row),
            'content_changed': before.content_hash != after.content_hash,
            'expired': datetime.fromisoformat(before.valid_until) <= when,
            'deltas': guide_deltas(before, after),
        }
    )
    if before.guide_schema != after.guide_schema:
        comparison = comparison.model_copy(
            update={
                'notice': comparison.notice
                + ' This comparison crosses guide versions. Added or changed hunt plans may include '
                'planning facts that the earlier version did not record.'
            }
        )
    return comparison


def get_hunt_guide_changes(
    db: Session,
    package_id: str,
    *,
    max_tlp: str | None = None,
    now: datetime | None = None,
) -> GuideChanges:
    """Latest saved review versus a fresh guide. A legacy package has no reconstructable baseline."""
    parent = _parent(db, package_id, max_tlp)
    row = _row(db, package_id)
    if row is None:
        return GuideChanges.model_validate(
            {
                'package_id': package_id,
                'available': False,
                'tlp': parent['tlp'],
                'notice': 'No guide comparison was saved with this package. Build and save a new guide '
                'to start a history; its earlier contents cannot be reconstructed from a hash.',
            }
        )
    before, _ = _read(db, row, max_tlp)
    when = _clock(now)
    after = _build_capture(db, before.kind, before.ref, max_tlp=max_tlp, when=when)[-1]
    return _comparison(db, package_id, before, after, row, None, max_tlp, when)


def compare_hunt_guide_hashes(
    db: Session,
    package_id: str,
    from_hash: str,
    to_hash: str,
    *,
    max_tlp: str | None = None,
    now: datetime | None = None,
) -> GuideChanges:
    """From is the newest stored capture of its hash; to is a stored capture, or the matching live guide."""
    _parent(db, package_id, max_tlp)
    before_row = _row(db, package_id, content_hash=from_hash)
    if before_row is None:
        raise LookupError(_MISSING)
    before, _ = _read(db, before_row, max_tlp)
    when = _clock(now)
    after_row = _row(db, package_id, content_hash=to_hash)
    if after_row is not None:
        after, _ = _read(db, after_row, max_tlp)
    else:
        after = _build_capture(db, before.kind, before.ref, max_tlp=max_tlp, when=when)[-1]
        if after.content_hash != to_hash:
            raise LookupError(_MISSING)
    return _comparison(db, package_id, before, after, before_row, after_row, max_tlp, when)


def _lock_parent(db: Session, package_id: str, max_tlp: str | None) -> None:
    # Acquire the persistent write lock before reading a baseline. SQLite cannot safely promote
    # two deferred savepoint readers to writers; PostgreSQL locks the same package row here.
    found = db.scalar(
        update(HuntPackage)
        .where(
            HuntPackage.id == package_id,
            HuntPackage.tlp.in_(visible_levels(max_tlp)),
            HuntPackage.status != 'retired',
        )
        .values(updated_at=HuntPackage.updated_at)
        .returning(HuntPackage.id)
    )
    if found is None:
        _parent(db, package_id, max_tlp)
        raise HuntPackageConflict('This hunt package is retired. Publish it again to review its guide.')


def _store_capture(
    db: Session,
    package_id: str,
    data: GuideSnapshotData,
    *,
    max_tlp: str | None,
    previous_snapshot_id: str | None,
) -> GuideCaptureInfo:
    parent = _parent(db, package_id, max_tlp)
    latest = _row(db, package_id)
    if latest is not None:
        _read(db, latest, max_tlp)
    if (str(latest['id']) if latest else None) != previous_snapshot_id:
        raise HuntPackageConflict('Another guide review was saved. Open the comparison again.')
    revision = int(latest['revision']) + 1 if latest else 1
    if revision > MAX_GUIDE_HISTORY:
        raise HuntPackageConflict(
            'This package has 32 guide reviews. Save a new package to start another history.'
        )
    label = most_restrictive(
        str(parent['tlp']), data.tlp, _authorize_dependencies(db, data.dependencies, max_tlp)
    )
    _check_label(label, max_tlp, 'guide reviews')
    data = GuideSnapshotData.model_validate({**data.model_dump(), 'tlp': label})
    payload, digest = encode_snapshot(data)
    identifier = uid()
    insert = sqlite_insert if db.get_bind().dialect.name == 'sqlite' else pg_insert
    found = db.scalar(
        insert(HuntGuideSnapshot)
        .values(
            id=identifier,
            package_id=package_id,
            revision=revision,
            content_hash=data.content_hash,
            schema_version=data.guide_schema,
            tlp=label,
            created_at=data.created_at,
            valid_until=data.valid_until,
            payload=payload,
            payload_sha256=digest,
            actor=_who(db),
        )
        .on_conflict_do_nothing()
        .returning(HuntGuideSnapshot.id)
    )
    if found is None:
        _parent(db, package_id, max_tlp)
        _read(db, _row(db, package_id), max_tlp)
        raise HuntPackageConflict('Another guide review was saved. Open the comparison again.')
    final_label = _authorize_dependencies(db, data.dependencies, max_tlp)
    if most_restrictive(label, final_label) != label:
        raise HuntPackageConflict('A source label changed. Review the guide again before saving.')
    updated = db.scalar(
        update(HuntPackage)
        .where(HuntPackage.id == package_id, HuntPackage.tlp.in_(visible_levels(max_tlp)))
        .values(
            tlp=label,
            updated_at=max(
                datetime.fromisoformat(str(parent['updated_at'])), datetime.fromisoformat(data.created_at)
            ).isoformat(),
        )
        .returning(HuntPackage.id)
    )
    if updated is None:
        raise LookupError(_MISSING)
    audit(
        db,
        'hunt.guide.review',
        package_id,
        json.dumps(
            {
                'snapshot_id': identifier,
                'revision': revision,
                'content_hash': data.content_hash,
                'tlp': label,
            },
            sort_keys=True,
        ),
    )
    return _info(data, {'id': identifier, 'revision': revision})


def review_hunt_guide(
    db: Session,
    package_id: str,
    payload: HuntGuideReviewInput,
    *,
    max_tlp: str | None = None,
    now: datetime | None = None,
) -> GuideCaptureInfo:
    """Append an explicit, audited review. Never rewrite package items, prior captures or query text."""
    when = _clock(now)
    with db.begin_nested():
        _lock_parent(db, package_id, max_tlp)
        latest = _row(db, package_id)
        before, _ = _read(db, latest, max_tlp)
        if latest is None or latest['id'] != payload.previous_snapshot_id:
            raise HuntPackageConflict('Another guide review was saved. Open the comparison again.')
        current = _build_capture(db, before.kind, before.ref, max_tlp=max_tlp, when=when)[-1]
        if current.content_hash != payload.expected_hash:
            raise HuntPackageConflict('The guide changed. Review the current comparison before saving.')
        _authorize_dependencies(db, before.dependencies, max_tlp)
        return _store_capture(
            db, package_id, current, max_tlp=max_tlp, previous_snapshot_id=payload.previous_snapshot_id
        )
