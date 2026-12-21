"""R18 data contract, historical-byte compatibility and fail-closed package-resource validation."""

from __future__ import annotations

import hashlib
import json
import socket
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import asdict
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from scripts import check_hunt_templates

from insight import hunt_template_catalog as templates
from insight.hunt_events import effective_tier
from insight.hunt_queries import QUERY_PAIRS, TEMPLATES
from insight.hunt_query_elastic import QUERY_PAIRS as ELASTIC
from insight.hunt_query_text import QUERY_PAIRS as DEFENDER_SPLUNK
from insight.hunt_template_schema import template_schema
from insight.hunt_template_sources import fixture_schema, source_schema

ROOT = Path(__file__).resolve().parents[1]
RESOURCE = files('insight')
TEMPLATE_PATH = RESOURCE.joinpath('hunt_templates/encoded-powershell.yml')


@pytest.fixture(autouse=True)
def _clear_catalog() -> Iterator[None]:
    templates.catalog.cache_clear()
    yield
    templates.catalog.cache_clear()


def _raw() -> dict[str, Any]:
    raw: dict[str, Any] = json.loads(TEMPLATE_PATH.read_text(encoding='utf-8'))
    return raw


def _bytes(raw: dict[str, Any]) -> bytes:
    return json.dumps(raw).encode('utf-8')


def test_all_legacy_records_query_bytes_and_public_dictionary_orders_are_unchanged() -> None:
    """Regression: moving fixed searches to data must preserve syntax, prose, priority and selection."""
    legacy = json.loads((ROOT / 'fixtures/hunt_templates_legacy.json').read_text())
    assert [template.key for template in TEMPLATES] == [item['id'] for item in legacy['templates']]
    assert list(QUERY_PAIRS) == legacy['query_key_order']
    assert list(ELASTIC) == list(DEFENDER_SPLUNK) == list(QUERY_PAIRS)
    assert len(TEMPLATES) == 8
    assert sum(len(template.queries) for template in TEMPLATES) == 32
    for template, expected in zip(TEMPLATES, legacy['templates'], strict=True):
        original = asdict(template)
        for added in ('effort', 'data_components', 'telemetry_family', 'platforms'):
            original.pop(added)
        payload = json.dumps(original, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
        assert hashlib.sha256(payload.encode()).hexdigest() == expected['record_sha256'], template.key
        assert template.queries == DEFENDER_SPLUNK[template.key] + ELASTIC[template.key]
        for query, digest in zip(template.queries, expected['queries'], strict=True):
            assert (query.language, query.title) == (digest['language'], digest['title'])
            assert hashlib.sha256(query.text.encode()).hexdigest() == digest['sha256']


def test_catalog_has_pinned_components_real_sources_and_unevaluated_fixtures() -> None:
    records = templates.catalog()
    assert {record.telemetry_family for record in records} == {
        'endpoint-process',
        'endpoint-registry',
        'endpoint-module-load',
    }
    assert {component.id for record in records for component in record.data_components} == {
        'DC0016',
        'DC0032',
        'DC0063',
    }
    for record in records:
        assert record.platforms == ('Windows',)
        assert record.attack_source.version == '20.1'
        assert '/a8db2f52eb933c9c99060c123e088b3326d3a607/' in record.attack_source.url
        assert record.sigma_source.status == 'source_only'
        assert record.fixtures.status == 'unverified_expectations'
        assert record.tier == effective_tier(record.id)  # R21: metadata matches the verified event log
        assert record.sigma_source.limitations
        assert record.fixtures.limitations
        assert tuple(item.language for item in record.backend_overrides) == templates.QUERY_LANGUAGES
        assert all(item.reason and item.schema_profile for item in record.backend_overrides)
        source, fixtures = templates.source_material(record)
        assert source.id == fixtures.sigma_rule_id == record.sigma_source.rule_id
        assert fixtures.evaluation == 'not_run'
        assert {case.expected for case in fixtures.cases} == {'candidate', 'no_candidate'}


def test_both_published_schemas_validate_every_packaged_record() -> None:
    schema = template_schema()
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert json.loads(RESOURCE.joinpath('data/hunt-template.schema.json').read_text()) == schema
    documented = ROOT.parent / 'docs/schemas/insight-hunt-template-1.schema.json'
    assert json.loads(documented.read_text()) == schema
    for record in templates.catalog():
        raw = json.loads(RESOURCE.joinpath(f'hunt_templates/{record.id}.yml').read_text())
        validator.validate(raw)
    invalid = _raw()
    invalid['backend_overrides'][0]['extra'] = 'not a declared field'
    assert list(validator.iter_errors(invalid))


def test_source_and_fixture_schemas_validate_every_packaged_input() -> None:
    schemas = [('hunt-template-sigma', source_schema()), ('hunt-template-fixtures', fixture_schema())]
    for name, schema in schemas:
        Draft202012Validator.check_schema(schema)
        assert json.loads(RESOURCE.joinpath(f'data/{name}.schema.json').read_text()) == schema
        documented = ROOT.parent / f'docs/schemas/insight-{name}-1.schema.json'
        assert json.loads(documented.read_text()) == schema
    cases = 0
    for record in templates.catalog():
        source, fixtures = templates.source_material(record)
        Draft202012Validator(source_schema()).validate(source.model_dump(mode='json'))
        Draft202012Validator(fixture_schema()).validate(fixtures.model_dump(mode='json'))
        cases += len(fixtures.cases)
    assert cases == 27


@pytest.mark.parametrize(
    'case',
    [
        'format',
        'unknown_field',
        'missing_field',
        'bad_id',
        'unicode_technique',
        'no_components',
        'duplicate_components',
        'duplicate_techniques',
        'duplicate_platforms',
        'duplicate_sources',
        'no_platform',
        'no_queries',
        'duplicate_language',
        'unknown_language',
        'oversized_query',
        'long_query_line',
        'many_query_lines',
        'query_control',
        'empty_query',
        'wrong_hash',
        'prose_control',
        'prose_surrogate',
        'blank_prose',
        'long_prose',
        'unicode_key',
        'integer_title',
        'boolean_priority',
        'string_priority',
        'float_priority',
        'http_source',
        'credential_source',
        'port_source',
        'fragment_source',
        'blank_source',
        'unknown_nested_field',
        'silver_claim',
        'gold_claim',
        'available_sigma_claim',
        'available_fixture_claim',
        'bad_source_digest',
    ],
)
def test_invalid_template_edits_fail_explicitly(case: str) -> None:
    raw = _raw()
    query = raw['backend_overrides'][0]
    changes: dict[str, Any] = {
        'format': ('format', 'unknown'),
        'bad_id': ('id', '../outside'),
        'unicode_key': ('id', 'encodéd'),
        'unicode_technique': ('technique_ids', ['T١٠٥٩.٠٠١']),
        'no_components': ('data_components', []),
        'no_platform': ('platforms', []),
        'no_queries': ('backend_overrides', []),
        'prose_control': ('hypothesis', 'bad\x00text'),
        'prose_surrogate': ('hypothesis', 'bad\ud800text'),
        'blank_prose': ('hypothesis', ' '),
        'long_prose': ('hypothesis', 'x' * 1_201),
        'integer_title': ('title', 123),
        'boolean_priority': ('priority', True),
        'string_priority': ('priority', '10'),
        'float_priority': ('priority', 10.0),
        'retired_unverified_tier': ('tier', 'unverified'),
        'unknown_tier': ('tier', 'platinum'),
    }
    query_changes = {
        'unknown_language': ('language', 'python'),
        'oversized_query': ('text', 'x' * 2_501),
        'long_query_line': ('text', 'x' * 101),
        'many_query_lines': ('text', '\n'.join('x' for _ in range(41))),
        'query_control': ('text', 'first\tsecond'),
        'empty_query': ('text', ' '),
        'wrong_hash': ('sha256', '0' * 64),
    }
    sources = {
        'http_source': 'http://attack.mitre.org/techniques/T1059/001/',
        'credential_source': 'https://user:pass@attack.mitre.org/techniques/T1059/001/',
        'port_source': 'https://attack.mitre.org:443/techniques/T1059/001/',
        'fragment_source': 'https://attack.mitre.org/techniques/T1059/001/#part',
        'blank_source': ' ',
    }
    duplicates = {
        'duplicate_components': 'data_components',
        'duplicate_techniques': 'technique_ids',
        'duplicate_platforms': 'platforms',
        'duplicate_sources': 'sources',
        'duplicate_language': 'backend_overrides',
    }
    if case in changes:
        field, value = changes[case]
        raw[field] = value
    elif case in query_changes:
        field, value = query_changes[case]
        query[field] = value
    elif case in sources:
        raw['sources'][0] = sources[case]
    elif case in duplicates:
        items = raw[duplicates[case]]
        items.append(deepcopy(items[0]))
    elif case == 'missing_field':
        del raw['fixtures']
    elif case == 'unknown_nested_field':
        query['execute'] = True
    elif case == 'available_sigma_claim':
        raw['sigma_source']['status'] = 'verified'
    elif case == 'available_fixture_claim':
        raw['fixtures']['status'] = 'passed'
    elif case == 'bad_source_digest':
        raw['attack_source']['sha256'] = 'unknown'
    else:
        raw['unknown'] = 'field'
    with pytest.raises(ValidationError):
        templates.parse_template(_bytes(raw))


@pytest.mark.parametrize(
    'case', ['source', 'component_id', 'component_name', 'technique', 'witness', 'platform']
)
def test_catalog_checks_primary_source_and_component_platform_relationships(case: str) -> None:
    raw = _raw()
    if case == 'source':
        raw['attack_source']['sha256'] = '0' * 64
    elif case == 'component_id':
        raw['data_components'][0]['id'] = 'DC9999'
    elif case == 'component_name':
        raw['data_components'][0]['name'] = 'Wrong name'
    elif case == 'technique':
        raw['technique_ids'] = ['T9999']
    elif case == 'witness':
        raw['data_components'] = [{'id': 'DC0063', 'name': 'Windows Registry Key Modification'}]
    else:
        raw['platforms'] = ['Linux']
    message = {
        'source': 'source does not match the bundled snapshot',
        'component_id': 'Unknown or misnamed hunt template data component',
        'component_name': 'Unknown or misnamed hunt template data component',
        'technique': 'Unknown hunt template technique',
        'witness': 'lacks a bundled detection witness',
        'platform': 'lacks a bundled detection witness',
    }[case]
    with pytest.raises(ValueError, match=message):
        templates.parse_catalog([(raw['id'] + '.yml', _bytes(raw))])


@pytest.mark.parametrize(
    'content',
    [
        b'{"id":"first","id":"second"}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'\xff',
        b'[]',
        b'!!python/object/apply:os.system ["false"]',
        b'&anchor [*anchor]',
        b'[' * 2_000 + b']' * 2_000,
    ],
)
def test_non_json_yaml_duplicate_keys_and_nonfinite_values_are_rejected(content: bytes) -> None:
    with pytest.raises(ValueError, match=r'Duplicate keys|Non-finite|UTF-8|validation error|Expecting value'):
        templates.parse_template(content)


def test_whole_catalog_has_count_byte_name_and_identity_bounds() -> None:
    raw = _raw()
    content = _bytes(raw)
    pair = (raw['id'] + '.yml', content)
    with pytest.raises(ValueError, match='64,000-byte'):
        templates.parse_template(b' ' * (templates.MAX_TEMPLATE_BYTES + 1))
    with pytest.raises(ValueError, match='64-template'):
        templates.parse_catalog([pair] * 65)
    padded = content + b' ' * (templates.MAX_TEMPLATE_BYTES - len(content))
    with pytest.raises(ValueError, match='one-megabyte'):
        templates.parse_catalog([(pair[0], padded)] * 16)
    with pytest.raises(ValueError, match='at least one'):
        templates.parse_catalog([])
    with pytest.raises(ValueError, match='filename'):
        templates.parse_catalog([('../' + pair[0], content)])
    with pytest.raises(ValueError, match='Duplicate hunt template IDs'):
        templates.parse_catalog([pair, pair])
    raw['id'] = 'distinct-id'
    with pytest.raises(ValueError, match='ordering'):
        templates.parse_catalog([pair, ('distinct-id.yml', _bytes(raw))])


def test_file_order_and_json_whitespace_do_not_change_catalog_identity() -> None:
    original = templates.catalog()
    pairs = [(record.id + '.yml', record.model_dump_json().encode()) for record in reversed(original)]
    assert templates.parse_catalog(pairs) == original
    first = templates.catalog_sha256()
    templates.catalog.cache_clear()
    assert templates.catalog_sha256() == first
    assert len(first) == 64


def test_records_are_immutable_and_never_contact_source_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        pytest.fail('Static hunt templates must not contact the network')

    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    record = templates.catalog()[0]
    with pytest.raises(ValidationError, match='frozen'):
        record.title = 'changed'  # type: ignore[misc]
    assert len(templates.query_pairs(('kql',))[record.id]) == 1
    assert templates.query_pairs(())[record.id] == ()


def test_resource_read_is_bounded_and_skips_non_template_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / 'hunt_templates'
    folder.mkdir()
    (folder / 'ignore.txt').write_text('not a template')
    (folder / 'nested.yml').mkdir()
    (folder / 'large.yml').write_bytes(b' ' * (templates.MAX_TEMPLATE_BYTES + 100))
    monkeypatch.setattr(templates, 'files', lambda _: tmp_path)
    with pytest.raises(ValueError, match='64,000-byte'):
        templates.catalog()


def test_installed_resource_check_uses_packaged_schema_and_complete_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = check_hunt_templates.check_catalog()
    assert result['templates'] == 8
    assert result['backend_examples'] == 32
    assert result['sigma_drafts'] == 8
    assert result['unevaluated_fixtures'] == 27
    assert result['sha256'] == templates.catalog_sha256()
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data/hunt-template.schema.json').write_text('{}')
    monkeypatch.setattr(check_hunt_templates, 'files', lambda _: tmp_path)
    with pytest.raises(ValueError, match='Installed hunt template schema'):
        check_hunt_templates.check_catalog()
