"""R30 stores declarations about coverage, never events. An environment is one sharing boundary."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import services
from insight.models import AuditEvent, TelemetryBackend, TelemetryEnvironment, TelemetrySource
from insight.schemas import (
    MAX_TELEMETRY_BACKENDS,
    MAX_TELEMETRY_SOURCES,
    TelemetryBackendInput,
    TelemetryBackendUpdate,
    TelemetryEnvironmentInput,
    TelemetryEnvironmentUpdate,
    TelemetrySourceInput,
    TelemetrySourceUpdate,
)

BACKEND = TelemetryBackendInput(language='elastic-eql', schema_profile='ecs')
SOURCE = TelemetrySourceInput(
    telemetry_family='endpoint-registry',
    product='Sysmon',
    data_components=['DC0063'],
    platforms=['Windows'],
    coverage_percent=0,
    retention_days=0,
    owner='Blue Team',
)


def _create(db: Session) -> dict[str, Any]:
    payload = TelemetryEnvironmentInput(name='Branch', tlp='GREEN', backends=[BACKEND], sources=[SOURCE])
    return services.create_telemetry_environment(db, payload, max_tlp='GREEN')


def test_independent_ids_even_when_a_hidden_inventory_has_the_same_name(db: Session) -> None:
    first = services.create_telemetry_environment(db, TelemetryEnvironmentInput(name='Branch'))
    other = _create(db)
    assert first['id'] != other['id']
    [summary] = services.list_telemetry_environments(db, max_tlp='GREEN')
    assert summary['id'] == other['id']
    assert 'sources' not in summary
    assert 'backends' not in summary
    identifier = first['id']
    with pytest.raises(LookupError):
        services.get_telemetry_environment(db, identifier, max_tlp='GREEN')
    with pytest.raises(LookupError):
        services.add_telemetry_backend(db, identifier, BACKEND, max_tlp='GREEN')
    with pytest.raises(LookupError):
        services.delete_telemetry_environment(db, identifier, max_tlp='GREEN')
    with pytest.raises(LookupError):
        services.update_telemetry_source(
            db, identifier, other['sources'][0]['id'], TelemetrySourceUpdate(retention_days=1)
        )
    with pytest.raises(LookupError):
        services.remove_telemetry_backend(db, identifier, other['backends'][0]['id'])
    assert services.get_telemetry_environment(db, identifier) == first
    assert services.get_telemetry_environment(db, other['id']) == other


def test_page_boundaries_do_not_count_hidden_environments(db: Session) -> None:
    services.create_telemetry_environment(db, TelemetryEnvironmentInput(name='Alpha'))
    first = _create(db)
    last = services.create_telemetry_environment(db, TelemetryEnvironmentInput(name='West', tlp='GREEN'))
    assert services.list_telemetry_environments(db, max_tlp='GREEN', limit=1)[0]['id'] == first['id']
    assert services.list_telemetry_environments(db, max_tlp='GREEN', offset=1)[0]['id'] == last['id']
    with pytest.raises(ValueError, match='page'):
        services.list_telemetry_environments(db, limit=201)


def test_combined_label_is_checked_before_any_part_of_a_create_is_written(db: Session) -> None:
    payload = TelemetryEnvironmentInput(
        name='Branch',
        tlp='CLEAR',
        backends=[BACKEND],
        sources=[SOURCE, TelemetrySourceInput.model_validate(SOURCE.model_dump() | {'owner': 'SOC TLP:RED'})],
    )
    with pytest.raises(services.TlpNotPermitted):
        services.create_telemetry_environment(db, payload, max_tlp='AMBER+STRICT')
    for table in (TelemetryEnvironment, TelemetrySource, TelemetryBackend, AuditEvent):
        assert db.scalar(select(table.id)) is None
    created = services.create_telemetry_environment(db, payload, max_tlp='RED')
    assert created['tlp'] == 'RED'
    assert {item['tlp'] for item in created['sources']} == {'CLEAR', 'RED'}
    assert services.list_telemetry_environments(db, max_tlp='AMBER+STRICT') == []


def test_sticky_parent_and_current_markings_bound_an_explicit_relabel(db: Session) -> None:
    created = _create(db)
    identifier = created['id']
    source = created['sources'][0]['id']
    lower = TelemetryEnvironmentUpdate(tlp='CLEAR')
    values = TelemetrySourceUpdate(platforms=['Windows TLP:AMBER+STRICT'], coverage_percent=100)
    with pytest.raises(services.TlpNotPermitted):
        services.update_telemetry_source(db, identifier, source, values, max_tlp='AMBER')
    assert services.get_telemetry_environment(db, identifier) == created
    updated = services.update_telemetry_source(db, identifier, source, values)
    assert updated['tlp'] == 'AMBER+STRICT'
    assert updated['coverage_percent'] == 100
    assert updated['retention_days'] == 0
    with pytest.raises(LookupError):
        services.remove_telemetry_source(db, identifier, source, max_tlp='AMBER')
    services.update_telemetry_source(db, identifier, source, TelemetrySourceUpdate(tlp='CLEAR'))
    assert services.update_telemetry_environment(db, identifier, lower)['tlp'] == 'AMBER+STRICT'
    services.remove_telemetry_source(db, identifier, source)
    assert services.get_telemetry_environment(db, identifier)['tlp'] == 'AMBER+STRICT'
    name = TelemetryEnvironmentUpdate(name='Branch TLP:AMBER', tlp='GREEN')
    assert services.update_telemetry_environment(db, identifier, name)['tlp'] == 'AMBER'
    assert services.update_telemetry_environment(db, identifier, lower)['tlp'] == 'AMBER'
    reset = TelemetryEnvironmentUpdate(name='West', tlp='GREEN')
    assert services.update_telemetry_environment(db, identifier, reset)['tlp'] == 'GREEN'


def test_backend_changes_share_the_environment_ceiling(db: Session) -> None:
    environment = _create(db)
    identifier = environment['id']
    backend = TelemetryBackendInput(language='kql', schema_profile='ASIM', tlp='AMBER')
    with pytest.raises(services.TlpNotPermitted):
        services.add_telemetry_backend(db, identifier, backend, max_tlp='GREEN')
    item = services.add_telemetry_backend(db, identifier, backend)
    assert services.list_telemetry_environments(db, max_tlp='GREEN') == []
    with pytest.raises(services.TlpNotPermitted):
        services.update_telemetry_backend(
            db, identifier, item['id'], TelemetryBackendUpdate(tlp='RED'), max_tlp='AMBER'
        )
    services.update_telemetry_backend(db, identifier, item['id'], TelemetryBackendUpdate(tlp='CLEAR'))
    assert services.get_telemetry_environment(db, identifier)['tlp'] == 'AMBER'
    services.remove_telemetry_backend(db, identifier, item['id'])
    assert services.get_telemetry_environment(db, identifier)['tlp'] == 'AMBER'


def test_detail_takes_one_snapshot(db: Session, count_queries: Any) -> None:
    """Regression: separate reads could pair a new AMBER source with an earlier GREEN label."""
    environment = _create(db)
    identifier = environment['id']
    second = TelemetrySourceInput.model_validate(SOURCE.model_dump() | {'tlp': 'AMBER', 'owner': 'Team B'})
    services.add_telemetry_source(db, identifier, second)
    services.add_telemetry_backend(
        db, identifier, TelemetryBackendInput(language='kql', schema_profile='ASIM')
    )
    db.flush()
    with count_queries(db.get_bind()) as statements:
        detail = services.get_telemetry_environment(db, identifier, max_tlp='AMBER')
    assert len(statements) == 1
    assert detail['tlp'] == 'AMBER'
    assert sorted(s['tlp'] for s in detail['sources']) == ['AMBER', 'CLEAR']
    assert sorted(b['language'] for b in detail['backends']) == ['elastic-eql', 'kql']


def test_corrupt_child_label_fails_closed_even_for_a_cached_environment(db: Session) -> None:
    environment = _create(db)
    identifier = environment['id']
    source = db.scalars(select(TelemetrySource)).one()
    source.tlp = 'RED'
    assert services.list_telemetry_environments(db, max_tlp='GREEN') == []
    with pytest.raises(LookupError):
        services.get_telemetry_environment(db, identifier, max_tlp='GREEN')
    with pytest.raises(LookupError):
        services.delete_telemetry_environment(db, identifier, max_tlp='GREEN')
    source.tlp = 'UNKNOWN'
    assert services.list_telemetry_environments(db) == []


def test_incremental_adds_respect_the_same_limits_as_bulk_input(db: Session) -> None:
    full = TelemetryEnvironmentInput(
        name='Lab', backends=[BACKEND] * MAX_TELEMETRY_BACKENDS, sources=[SOURCE] * MAX_TELEMETRY_SOURCES
    )
    identifier = services.create_telemetry_environment(db, full)['id']
    with pytest.raises(ValueError, match='limit'):
        services.add_telemetry_backend(db, identifier, BACKEND)
    with pytest.raises(ValueError, match='limit'):
        services.add_telemetry_source(db, identifier, SOURCE)
    detail = services.get_telemetry_environment(db, identifier)
    assert len(detail['backends']) == MAX_TELEMETRY_BACKENDS
    assert len(detail['sources']) == MAX_TELEMETRY_SOURCES


def test_writes_have_an_actor_and_minimal_audit_detail(db: Session) -> None:
    services.set_actor(db, 'operator')
    identifier = services.create_telemetry_environment(db, TelemetryEnvironmentInput(name='Branch'))['id']
    services.set_actor(db, 'editor')
    services.update_telemetry_environment(db, identifier, TelemetryEnvironmentUpdate(name='West'))
    backend = services.add_telemetry_backend(db, identifier, BACKEND)
    source = services.add_telemetry_source(db, identifier, SOURCE)
    services.update_telemetry_backend(
        db, identifier, backend['id'], TelemetryBackendUpdate(language='elastic-esql')
    )
    change = TelemetrySourceUpdate(owner='West Team')
    services.update_telemetry_source(db, identifier, source['id'], change)
    services.update_telemetry_source(db, identifier, source['id'], change)  # Same values, no new event.
    services.remove_telemetry_backend(db, identifier, backend['id'])
    services.remove_telemetry_source(db, identifier, source['id'])
    services.delete_telemetry_environment(db, identifier)
    events = services.audit_events(db)
    assert len(events) == 9
    assert {e.action for e in events} == {
        'telemetry.create',
        'telemetry.update',
        'telemetry.delete',
        'telemetry.backend.add',
        'telemetry.backend.update',
        'telemetry.backend.remove',
        'telemetry.source.add',
        'telemetry.source.update',
        'telemetry.source.remove',
    }
    for event in events:
        assert event.object_id == identifier
        assert event.actor == ('operator' if event.action == 'telemetry.create' else 'editor')
        assert not any(label in event.detail for label in ('Branch', 'Sysmon', 'West', 'editor', 'elastic'))


@pytest.mark.parametrize(
    ('field', 'invalid'),
    [
        ('telemetry_family', 'file events'),
        ('product', 'event\ncontent'),
        ('owner', ' '),
        ('owner', 'TLP:\nRED'),
        ('product', 'https://example.test'),
        ('product', 'event_id=123'),
        ('data_components', ['DC9999']),
        ('data_components', ['DC0063'] * 2),
        ('data_components', []),
        ('platforms', ['Windows', 'windows']),
        ('platforms', []),
        ('platforms', ['X' * 81]),
        ('retention_days', 36501),
        ('retention_days', -1),
        ('retention_days', True),
        ('coverage_percent', '5'),
        ('coverage_percent', -1),
        ('coverage_percent', 101),
        ('coverage_percent', 1.5),
        ('events', ['raw']),
        ('query', 'search'),
        ('token', 'private'),
    ],
)
def test_only_bounded_source_metadata_is_accepted(field: str, invalid: object) -> None:
    with pytest.raises(ValidationError):
        TelemetrySourceInput.model_validate(SOURCE.model_dump() | {field: invalid})
    with pytest.raises(ValidationError):
        TelemetrySourceUpdate.model_validate({field: invalid})


@pytest.mark.parametrize(
    'invalid',
    [{'language': 'sql'}, {'schema_profile': 'a=b'}, {'endpoint': 'example.test'}, {'password': 'private'}],
)
def test_backends_have_no_connection_or_query_fields(invalid: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        TelemetryBackendInput.model_validate(BACKEND.model_dump() | invalid)
    with pytest.raises(ValidationError):
        TelemetryBackendUpdate.model_validate(invalid)
