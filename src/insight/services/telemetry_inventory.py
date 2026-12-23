"""Environment declarations for hunt planning. No telemetry, endpoints or query execution (R30)."""

from __future__ import annotations

import json
from typing import Any, cast

from sqlalchemy import Select, null, select, union_all, update
from sqlalchemy.orm import Session

from ..models import TelemetryBackend, TelemetryEnvironment, TelemetrySource, now
from ..schemas import (
    MAX_TELEMETRY_BACKENDS,
    MAX_TELEMETRY_SOURCES,
    TelemetryBackendInput,
    TelemetryBackendUpdate,
    TelemetryEnvironmentInput,
    TelemetryEnvironmentUpdate,
    TelemetrySourceInput,
    TelemetrySourceUpdate,
    most_restrictive,
    tlp_markings,
)
from .actors import _check_label, _who
from .audit import audit
from .tlp import visible_levels

_Child = TelemetrySource | TelemetryBackend
_Input = TelemetrySourceInput | TelemetryBackendInput
_Update = TelemetrySourceUpdate | TelemetryBackendUpdate
_View = dict[str, Any]


def _visible(max_tlp: str | None) -> Select[TelemetryEnvironment]:
    """Fail closed even if an inconsistent child has a stricter label than its parent."""
    levels = visible_levels(max_tlp)
    stmt = select(TelemetryEnvironment).where(TelemetryEnvironment.tlp.in_(levels))
    for table in (TelemetryBackend, TelemetrySource):
        hidden = (
            select(table.id)
            .correlate(TelemetryEnvironment)
            .where(table.environment_id == TelemetryEnvironment.id, table.tlp.not_in(levels))
        )
        stmt = stmt.where(~hidden.exists())
    return stmt.execution_options(populate_existing=True)


def _for_edit(db: Session, environment_id: str, max_tlp: str | None) -> TelemetryEnvironment:
    stmt = _visible(max_tlp).where(TelemetryEnvironment.id == environment_id)
    # Every inventory write locks the parent before checking a limit or changing a label.
    # SQLite ignores FOR UPDATE. Reserve its writer before reading the current inventory.
    if db.get_bind().dialect.name == 'sqlite':
        db.execute(
            update(TelemetryEnvironment)
            .where(
                TelemetryEnvironment.id == environment_id,
                TelemetryEnvironment.tlp.in_(visible_levels(max_tlp)),
            )
            .values(tlp=TelemetryEnvironment.tlp)
            .execution_options(synchronize_session=False)
        )
    else:
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    if row is None:
        raise LookupError('No such telemetry environment')
    return row


def _summary(row: TelemetryEnvironment) -> _View:
    return {
        'id': row.id,
        'name': row.name,
        'tlp': row.tlp,
        'created_by': row.actor,
        'created_at': row.created_at,
        'updated_at': row.updated_at,
    }


def _fields(row: _Child) -> _View:
    schema = TelemetryBackendInput if isinstance(row, TelemetryBackend) else TelemetrySourceInput
    return {name: getattr(row, name) for name in schema.model_fields}


def _child_view(row: _Child) -> _View:
    return {
        'id': row.id,
        'environment_id': row.environment_id,
        'created_by': row.actor,
        'created_at': row.created_at,
        'updated_at': row.updated_at,
        **_fields(row),
    }


def list_telemetry_environments(
    db: Session, *, max_tlp: str | None = None, limit: int = 100, offset: int = 0
) -> list[_View]:
    """Names and IDs for a picker. No child data or counts from hidden environments."""
    if not 1 <= limit <= 200 or not 0 <= offset <= 2**31 - 1:
        raise ValueError('Invalid inventory page')
    stmt = _visible(max_tlp).order_by(TelemetryEnvironment.name, TelemetryEnvironment.id)
    return [_summary(row) for row in db.scalars(stmt.limit(limit).offset(offset))]


def get_telemetry_environment(db: Session, environment_id: str, *, max_tlp: str | None = None) -> _View:
    # One statement gives the label and both lists the same snapshot, including on READ COMMITTED.
    # Union child IDs so the result has one row per item, avoiding a Cartesian product.
    children = union_all(
        select(
            TelemetryBackend.environment_id,
            TelemetryBackend.id.label('backend_id'),
            null().label('source_id'),
        ).where(TelemetryBackend.environment_id == environment_id),
        select(TelemetrySource.environment_id, null(), TelemetrySource.id).where(
            TelemetrySource.environment_id == environment_id
        ),
    ).subquery()
    stmt = (
        _visible(max_tlp)
        .add_columns(TelemetryBackend, TelemetrySource)
        .select_from(TelemetryEnvironment)
        .outerjoin(children, children.c.environment_id == TelemetryEnvironment.id)
        .outerjoin(TelemetryBackend, TelemetryBackend.id == children.c.backend_id)
        .outerjoin(TelemetrySource, TelemetrySource.id == children.c.source_id)
        .where(TelemetryEnvironment.id == environment_id)
        .order_by(
            TelemetryBackend.created_at, TelemetryBackend.id, TelemetrySource.created_at, TelemetrySource.id
        )
    )
    rows = db.execute(stmt).all()
    if not rows:
        raise LookupError('No such telemetry environment')
    result = _summary(rows[0][0])
    result['backends'] = [_child_view(backend) for _, backend, _ in rows if backend is not None]
    result['sources'] = [_child_view(source) for _, _, source in rows if source is not None]
    return result


def _child_data(payload: _Input) -> _View:
    values = payload.model_dump()
    if isinstance(payload, TelemetrySourceInput):
        labels = '\n'.join([payload.product, payload.owner, *payload.platforms])
        values['tlp'] = most_restrictive(payload.tlp, *tlp_markings(labels))
    return values


def create_telemetry_environment(
    db: Session, payload: TelemetryEnvironmentInput, *, max_tlp: str | None = None
) -> _View:
    """A JSON create and a YAML import share one all-or-nothing write. Names are never lookup keys."""
    backends = [_child_data(item) for item in payload.backends]
    sources = [_child_data(item) for item in payload.sources]
    label = most_restrictive(
        payload.tlp, *tlp_markings(payload.name), *(item['tlp'] for item in backends + sources)
    )
    _check_label(label, max_tlp, 'telemetry inventories')
    actor = _who(db)
    row = TelemetryEnvironment(name=payload.name, tlp=label, actor=actor)
    db.add(row)
    db.flush()
    for table, items in ((TelemetryBackend, backends), (TelemetrySource, sources)):
        db.add_all(table(environment_id=row.id, actor=actor, **item) for item in items)
    detail = {'backends': len(backends), 'sources': len(sources), 'tlp': label}
    audit(db, 'telemetry.create', row.id, json.dumps(detail, sort_keys=True))
    db.flush()
    return get_telemetry_environment(db, row.id, max_tlp=max_tlp)


def update_telemetry_environment(
    db: Session, environment_id: str, payload: TelemetryEnvironmentUpdate, *, max_tlp: str | None = None
) -> _View:
    row = _for_edit(db, environment_id, max_tlp)
    name = payload.name or row.name
    floor = [
        label
        for table in (TelemetryBackend, TelemetrySource)
        for label in db.scalars(select(table.tlp).where(table.environment_id == row.id).distinct())
    ]
    label = most_restrictive(payload.tlp or row.tlp, *tlp_markings(name), *floor)
    _check_label(label, max_tlp, 'telemetry inventories')
    if (name, label) != (row.name, row.tlp):
        row.name, row.tlp, row.updated_at = name, label, now()
        audit(db, 'telemetry.update', row.id, label)
    return get_telemetry_environment(db, row.id, max_tlp=max_tlp)


def delete_telemetry_environment(db: Session, environment_id: str, *, max_tlp: str | None = None) -> None:
    row = _for_edit(db, environment_id, max_tlp)
    audit(db, 'telemetry.delete', row.id, row.tlp)
    db.delete(row)


def _record(db: Session, row: TelemetryEnvironment, item: _Child, action: str) -> None:
    """Keep the strictest label even after removal. Audit IDs and classification, never the input."""
    row.tlp, row.updated_at = most_restrictive(row.tlp, item.tlp), now()
    kind = 'backend' if isinstance(item, TelemetryBackend) else 'source'
    detail = json.dumps({'id': item.id, 'tlp': row.tlp}, sort_keys=True)
    audit(db, f'telemetry.{kind}.{action}', row.id, detail)


def _add(db: Session, environment_id: str, payload: _Input, max_tlp: str | None) -> _View:
    row = _for_edit(db, environment_id, max_tlp)
    table: type[_Child]
    if isinstance(payload, TelemetryBackendInput):
        table, cap = TelemetryBackend, MAX_TELEMETRY_BACKENDS
    else:
        table, cap = TelemetrySource, MAX_TELEMETRY_SOURCES
    values = _child_data(payload)
    _check_label(values['tlp'], max_tlp, 'telemetry inventories')
    if db.scalar(select(table.id).where(table.environment_id == row.id).offset(cap - 1).limit(1)):
        raise ValueError('Inventory limit reached for this environment')
    item = table(environment_id=row.id, actor=_who(db), **values)
    db.add(item)
    db.flush()
    _record(db, row, item, 'add')
    return _child_view(item)


def _child(db: Session, row: TelemetryEnvironment, table: type[_Child], item_id: str) -> _Child:
    item = db.scalar(
        select(table)
        .where(table.environment_id == row.id, table.id == item_id)
        .execution_options(populate_existing=True)
    )
    if item is None:
        raise LookupError('No such item in this telemetry environment')
    return cast(_Child, item)


def _update(db: Session, environment_id: str, item_id: str, payload: _Update, max_tlp: str | None) -> _View:
    row = _for_edit(db, environment_id, max_tlp)
    backend = isinstance(payload, TelemetryBackendUpdate)
    item = _child(db, row, TelemetryBackend if backend else TelemetrySource, item_id)
    schema = TelemetryBackendInput if backend else TelemetrySourceInput
    current = _fields(item)
    values = _child_data(schema.model_validate(current | payload.model_dump(exclude_unset=True)))
    _check_label(values['tlp'], max_tlp, 'telemetry inventories')
    if values != current:
        for key, value in values.items():
            setattr(item, key, value)
        item.updated_at = now()
        _record(db, row, item, 'update')
    return _child_view(item)


def _remove(db: Session, environment_id: str, table: type[_Child], item_id: str, max_tlp: str | None) -> None:
    row = _for_edit(db, environment_id, max_tlp)
    item = _child(db, row, table, item_id)
    _record(db, row, item, 'remove')
    db.delete(item)


def add_telemetry_backend(
    db: Session, environment_id: str, payload: TelemetryBackendInput, *, max_tlp: str | None = None
) -> _View:
    return _add(db, environment_id, payload, max_tlp)


def update_telemetry_backend(
    db: Session,
    environment_id: str,
    backend_id: str,
    payload: TelemetryBackendUpdate,
    *,
    max_tlp: str | None = None,
) -> _View:
    return _update(db, environment_id, backend_id, payload, max_tlp)


def remove_telemetry_backend(
    db: Session, environment_id: str, backend_id: str, *, max_tlp: str | None = None
) -> None:
    _remove(db, environment_id, TelemetryBackend, backend_id, max_tlp)


def add_telemetry_source(
    db: Session, environment_id: str, payload: TelemetrySourceInput, *, max_tlp: str | None = None
) -> _View:
    return _add(db, environment_id, payload, max_tlp)


def update_telemetry_source(
    db: Session,
    environment_id: str,
    source_id: str,
    payload: TelemetrySourceUpdate,
    *,
    max_tlp: str | None = None,
) -> _View:
    return _update(db, environment_id, source_id, payload, max_tlp)


def remove_telemetry_source(
    db: Session, environment_id: str, source_id: str, *, max_tlp: str | None = None
) -> None:
    _remove(db, environment_id, TelemetrySource, source_id, max_tlp)
