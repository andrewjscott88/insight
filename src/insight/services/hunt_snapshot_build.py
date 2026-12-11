"""Build snapshot facts through the existing guide selectors; never recover evidence from prose."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from ..hunt_guide import HuntGuide
from ..hunt_guide_changes import GuideMember, GuideSnapshotData, MemberKind, member_digest
from ..ioc_export import defang_text
from ..models import Document, Entity, Observation
from ..schemas import most_restrictive
from .actor_reports import ReportRef
from .hunt_guides import _actor, _guide_parts, hunt_guide
from .hunt_packages import HuntPackageConflict
from .hunt_snapshot_access import _authorize_dependencies
from .hunt_snapshot_sources import _guide_dependencies
from .threat_guides import SweepEntry
from .tlp import _visible


def _member(kind: MemberKind, identifier: str, label: str, facts: object) -> GuideMember:
    return GuideMember(kind=kind, id=identifier, label=defang_text(label)[:400], digest=member_digest(facts))


def _members(
    db: Session,
    guide: HuntGuide,
    reports: list[ReportRef],
    sweep: tuple[SweepEntry, ...],
    max_tlp: str | None,
) -> tuple[GuideMember, ...]:
    members = [
        _member('techniques', item.id, f'{item.id}: {item.name}', (item.id, item.name))
        for item in guide.techniques
    ]
    if guide.kind == 'actor':
        plan = _actor(db, guide.ref, max_tlp)[-1]
        rendered = {query for section in guide.sections for query in section.queries}
        for playbook in plan.playbooks:
            queries = tuple(query for query in playbook.template.queries if query in rendered)
            if queries:
                members.append(
                    _member(
                        'hunts',
                        playbook.template.key,
                        playbook.template.title,
                        {
                            'techniques': playbook.technique_ids,
                            'queries': [asdict(query) for query in queries],
                        },
                    )
                )
    members.extend(
        _member('sources', f'report:{item.document_id}', item.title, (item.document_id, item.title))
        for item in reports[:20]
    )
    members.extend(
        _member('sources', f'catalog:{item.source_id}', item.title or item.url, asdict(item))
        for item in guide.catalog_sources
    )
    values = [(entry.kind, entry.value) for entry in sweep]
    entities = {
        (kind, value): identifier
        for kind, value, identifier in db.execute(
            select(Entity.kind, Entity.value, Entity.id)
            .join(Observation, Observation.entity_id == Entity.id)
            .join(Document, Document.id == Observation.document_id)
            .where(
                tuple_(Entity.kind, Entity.value).in_(values),
                Document.id.in_([item.document_id for item in reports[:20]]),
                Document.is_current.is_(True),
                Observation.review_status == 'accepted',
                *_visible(max_tlp),
            )
            .distinct()
        )
    }
    if any(value not in entities for value in values):
        raise LookupError('Saved guide comparison is unavailable')
    members.extend(
        _member('indicators', entities[kind, value], f'{kind}: {value}', (kind, value))
        for kind, value in values
    )
    return tuple(sorted(members, key=lambda item: (item.kind, item.id)))


def _build_capture(
    db: Session,
    kind: str,
    ref: str,
    *,
    max_tlp: str | None,
    when: datetime,
) -> tuple[HuntGuide, list[ReportRef], tuple[str, ...], tuple[SweepEntry, ...], GuideSnapshotData]:
    """One source clock, current scalar dependency checks, then a second authoritative guide digest."""
    # Fresh identity maps see the caller's flushed writes and current rows without expiring
    # unrelated caller objects. Closing rollback_only readers leaves the owning transaction
    # (including its savepoint) intact; these readers never commit, begin or roll back.
    db.flush()
    connection = db.connection()
    with Session(bind=connection, join_transaction_mode='rollback_only', info=db.info) as reader:
        guide = hunt_guide(reader, kind, ref, max_tlp=max_tlp, now=when)
        _, reports, techniques, sweep = _guide_parts(reader, kind, ref, max_tlp=max_tlp, now=when)
        dependencies = _guide_dependencies(reader, guide, reports, max_tlp, when)
        members = _members(reader, guide, reports, sweep, max_tlp)
        label = most_restrictive(guide.tlp, _authorize_dependencies(reader, dependencies, max_tlp))
    with Session(bind=connection, join_transaction_mode='rollback_only', info=db.info) as reader:
        current = hunt_guide(reader, kind, ref, max_tlp=max_tlp, now=when)
    if current.content_hash != guide.content_hash:
        raise HuntPackageConflict('The guide changed. Build it again before saving a review.')
    snapshot = GuideSnapshotData.model_validate(
        {
            'guide_id': guide.id,
            'kind': guide.kind,
            'ref': guide.ref,
            'guide_schema': guide.schema_version,
            'content_hash': guide.content_hash,
            'created_at': guide.created_at,
            'valid_until': guide.valid_until,
            'tlp': label,
            'members': members,
            'dependencies': dependencies,
        }
    )
    return guide, reports, techniques, sweep, snapshot
