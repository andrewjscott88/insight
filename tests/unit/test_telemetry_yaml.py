"""Inventory YAML is a bounded spelling of the JSON input model."""

from __future__ import annotations

import pytest

from insight import telemetry_yaml
from insight.schemas import MAX_TELEMETRY_BACKENDS, MAX_TELEMETRY_SOURCES, TelemetryEnvironmentInput
from insight.telemetry_yaml import MAX_TELEMETRY_YAML_BYTES, parse_telemetry_yaml

INVENTORY = b"""---
name: Branch
backends:
  - language: spl
    schema_profile: CIM
sources:
  - telemetry_family: process
    product: Sysmon
    data_components: [DC0032]
    platforms: [Windows]
    coverage_percent: 80
    retention_days: 30
    owner: SOC
...
"""


def _reject(data: bytes) -> None:
    with pytest.raises(ValueError, match=r'^Invalid telemetry inventory\.$') as error:
        parse_telemetry_yaml(data)
    # Exceptions from YAML and Pydantic include fragments of the private inventory.
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_inventory_uses_the_json_schema_and_defaults() -> None:
    environment = parse_telemetry_yaml(INVENTORY)
    assert isinstance(environment, TelemetryEnvironmentInput)
    assert environment.name == 'Branch'
    assert environment.tlp == 'AMBER'
    assert environment.backends[0].language == 'spl'
    assert environment.backends[0].schema_profile == 'CIM'
    assert environment.backends[0].tlp == 'CLEAR'
    assert environment.sources[0].model_dump() == {
        'telemetry_family': 'process',
        'product': 'Sysmon',
        'data_components': ['DC0032'],
        'platforms': ['Windows'],
        'coverage_percent': 80,
        'retention_days': 30,
        'owner': 'SOC',
        'tlp': 'CLEAR',
    }


def test_utf8_flow_maps_and_quoted_labels_are_text() -> None:
    data = '{name: "Montréal", tlp: GREEN, backends: [{language: elastic-esql, schema_profile: ECS}]}'
    parsed = parse_telemetry_yaml(data.encode())
    assert parsed.name == 'Montréal'
    assert parsed.tlp == 'GREEN'
    assert parsed.backends[0].language == 'elastic-esql'
    assert parsed.sources == []
    assert parse_telemetry_yaml(b'name: "on"').name == 'on'
    assert parse_telemetry_yaml(b"name: '2026-01-10'").name == '2026-01-10'


@pytest.mark.parametrize(
    'data',
    [
        b'',
        b'# no inventory',
        b'[]',
        b'name: \xff',
        'name: Branch'.encode('utf-16'),
        b'name: "private label',
        b'name: "\\ud800"',
        b'name: "\\Uffffffff"',
        b'name: One\n---\nname: Two',
        b'name: One\n---',
        b'name: A\nname: B',
        b'name: A\n"\\u006eame": B',
        b'name: A\ntlp: RED\ntlp: CLEAR',
        INVENTORY.replace(b'owner: SOC', b'owner: SOC\n    owner: Other'),
        b'? [name]\n: A',
        b'1: A',
        b'<<: {name: A}',
        b'"<<": {name: A}',
        b'&mapping {name: A}',
        b'name: &unused A',
        b'name: *missing',
        b'name: &loop [*loop]',
        b'name: A\nbackends: &empty []\nsources: *empty',
        b'name: !!str A',
        b'name: ! A',
        b'!!map {name: A}',
        b'name: !!python/object:unknown {}',
        b'%TAG !t! tag:example.org,2026:\n---\nname: A',
        b'%YAML 1.1\n---\nname: A',
        b'%RESERVED ignored\n---\nname: A',
        b'name: A\nunrecognised: private label',
        b'name: A\nbackends: [{language: unsupported, schema_profile: Private}]',
        INVENTORY.replace(b'80', b'101'),
        INVENTORY.replace(b'80', b'"80"'),
        INVENTORY.replace(b'80', b'0x50'),
        INVENTORY.replace(b'30', b'1:20'),
        INVENTORY.replace(b'30', b'03'),
        INVENTORY.replace(b'30', b'3_0'),
        INVENTORY.replace(b'30', b'30.0'),
    ],
)
def test_invalid_documents_return_only_a_generic_error(data: bytes) -> None:
    _reject(data)


@pytest.mark.parametrize('scalar', [b'on', b'YES', b'true', b'null', b'2026-01-10', b'0x20', b'1.25'])
def test_implicit_typed_scalars_cannot_become_labels(scalar: bytes) -> None:
    _reject(b'name: ' + scalar)


def test_body_limit_includes_comments_and_counts_wire_bytes() -> None:
    document = 'name: Montréal\n#'.encode().ljust(MAX_TELEMETRY_YAML_BYTES)
    assert parse_telemetry_yaml(document).name == 'Montréal'
    _reject(document + b' ')


def test_total_node_budget_also_applies_to_individually_small_collections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(telemetry_yaml, '_MAX_NODES', 8)
    _reject(INVENTORY)


def test_structure_is_bounded_before_schema_validation() -> None:
    _reject(b'name: ' + b'[' * 10_000 + b']' * 10_000)
    _reject(b'name: ' + b'7' * 100_000)
    _reject(b'name: A\nsources: [' + b'{},' * 40_000 + b']')
    _reject(b'name: A\n' + b''.join(f'k{i}: A\n'.encode() for i in range(50)))
    _reject(
        b'name: A\nbackends:\n' + b'- {language: spl, schema_profile: CIM}\n' * (MAX_TELEMETRY_BACKENDS + 1)
    )
    source = INVENTORY.split(b'sources:\n')[1].removesuffix(b'...\n')
    valid = b'name: A\nsources:\n' + source * MAX_TELEMETRY_SOURCES
    assert len(parse_telemetry_yaml(valid).sources) == MAX_TELEMETRY_SOURCES
    _reject(valid + source)
