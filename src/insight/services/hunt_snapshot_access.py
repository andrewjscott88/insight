"""Current scalar authorization for every source retained by a guide comparison."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session

from ..hunt_guide_changes import GuideDependency, GuideSnapshotData, SourceKind, decode_snapshot
from ..models import (
    ActorAliasDecision,
    ActorDocument,
    Campaign,
    Document,
    DocumentTechnique,
    Entity,
    EntityAssessment,
    ExploitSignal,
    HuntGuideSnapshot,
    HuntPackage,
    IndustryClaim,
    Observation,
    SoftwareDocument,
    ThreatActor,
    ThreatLink,
)
from ..schemas import most_restrictive
from .tlp import visible_levels

_MISSING = 'Saved guide comparison is unavailable'
_TABLES: dict[SourceKind, Any] = {
    'document': Document.__table__,
    'actor': ThreatActor.__table__,
    'alias_review': ActorAliasDecision.__table__,
    'actor_link': ActorDocument.__table__,
    'software_link': SoftwareDocument.__table__,
    'claim': IndustryClaim.__table__,
    'assessment': EntityAssessment.__table__,
    'campaign': Campaign.__table__,
    'threat_link': ThreatLink.__table__,
    'observation': Observation.__table__,
    'entity': Entity.__table__,
    'technique_tag': DocumentTechnique.__table__,
    'exploit_signal': ExploitSignal.__table__,
}


def _document_exists(identifier: Any, levels: tuple[str, ...], *, current: bool = False) -> Any:
    table = Document.__table__
    conditions = [table.c.id == identifier, table.c.tlp.in_(levels)]
    if current:
        conditions.append(table.c.is_current.is_(True))
    return exists(select(table.c.id).where(*conditions))


def _entity_exists(identifier: Any, levels: tuple[str, ...]) -> Any:
    observation = Observation.__table__
    return exists(
        select(observation.c.id).where(
            observation.c.entity_id == identifier,
            _document_exists(observation.c.document_id, levels),
        )
    )


def _parent_exists(table: Any, column: Any, levels: tuple[str, ...]) -> Any:
    return or_(
        column.is_(None), exists(select(table.c.id).where(table.c.id == column, table.c.tlp.in_(levels)))
    )


def _source_conditions(kind: SourceKind, table: Any, levels: tuple[str, ...]) -> list[Any]:
    conditions: list[Any] = []
    if 'tlp' in table.c:
        conditions.append(table.c.tlp.in_(levels))
    if kind in (
        'actor_link',
        'software_link',
        'claim',
        'threat_link',
        'observation',
        'technique_tag',
        'exploit_signal',
    ):
        conditions.append(or_(table.c.document_id.is_(None), _document_exists(table.c.document_id, levels)))
    if kind == 'claim':
        # A missing local actor is caught by its separately captured dependency. Catalog IDs have no row.
        actor = ThreatActor.__table__
        conditions.append(
            ~exists(select(actor.c.id).where(actor.c.id == table.c.group_ref, ~actor.c.tlp.in_(levels)))
        )
    if kind in ('entity', 'assessment'):
        identifier = table.c.id if kind == 'entity' else table.c.entity_id
        conditions.append(_entity_exists(identifier, levels))
    if kind == 'threat_link':
        conditions.extend(
            (
                _parent_exists(ThreatActor.__table__, table.c.actor_id, levels),
                _parent_exists(Campaign.__table__, table.c.campaign_id, levels),
                or_(table.c.entity_id.is_(None), _entity_exists(table.c.entity_id, levels)),
            )
        )
    return conditions


def _authorize_dependencies(
    db: Session, dependencies: tuple[GuideDependency, ...], max_tlp: str | None
) -> str:
    """Read scalars afresh, including relation targets. An ORM identity map is never authorization."""
    groups: dict[tuple[SourceKind, str], set[str]] = defaultdict(set)
    for item in dependencies:
        groups[item.kind, item.requirement].add(item.id)
    labels = ['CLEAR']
    levels = visible_levels(max_tlp)
    for (kind, _requirement), identifiers in groups.items():
        table = _TABLES[kind]
        key = table.c.entity_id if kind == 'assessment' else table.c.id
        conditions = [key.in_(identifiers), *_source_conditions(kind, table, levels)]
        if kind == 'observation':
            # Review/currentness is historical membership, not an access grant. ADR 0034 permits
            # retained rejected indicators; current document visibility is still mandatory.
            conditions.append(_document_exists(table.c.document_id, levels))
        columns = [key, table.c.tlp] if 'tlp' in table.c else [key]
        rows = db.execute(select(*columns).where(and_(*conditions))).all()
        if {str(row[0]) for row in rows} != identifiers:
            raise LookupError(_MISSING)
        if len(columns) == 2:
            labels.extend(str(row[1]) for row in rows)
    return most_restrictive(*labels)


def _read_capture(
    db: Session, row: Mapping[str, Any] | None, max_tlp: str | None
) -> tuple[GuideSnapshotData, str]:
    """Recheck the manifest and current source labels before returning any historical content."""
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


def _package_labels(db: Session, packages: Sequence[HuntPackage], max_tlp: str | None) -> dict[str, str]:
    """Recheck the original sources before listing or sharing even a copied guide title.

    Read a bounded batch of first captures at a time. Manual packages have no such capture.
    Never modify a package or return its saved queries from a summary or an export.
    """
    labels = {p.id: p.tlp for p in packages}
    table = HuntGuideSnapshot.__table__
    ids = list(labels)
    for start in range(0, len(ids), 16):
        stmt = select(table).where(table.c.package_id.in_(ids[start : start + 16]), table.c.revision == 1)
        for entry in db.execute(stmt).mappings():
            package_id = entry['package_id']
            try:
                _, current = _read_capture(db, dict(entry), max_tlp)
            except LookupError:
                del labels[package_id]
            else:
                labels[package_id] = most_restrictive(labels[package_id], current)
    return labels
