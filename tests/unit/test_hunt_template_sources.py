"""Validate authored source and fixture inputs without evaluating any Sigma rule or backend search."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest

from insight import hunt_template_catalog as templates
from insight.hunt_template_schema import HuntTemplateRecord

RESOURCE = files('insight').joinpath('hunt_templates')


def _material() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    record: dict[str, Any] = json.loads(RESOURCE.joinpath('encoded-powershell.yml').read_text())
    source: dict[str, Any] = json.loads(RESOURCE.joinpath(record['sigma_source']['path']).read_text())
    fixtures: dict[str, Any] = json.loads(RESOURCE.joinpath(record['fixtures']['path']).read_text())
    return record, source, fixtures


def _write(
    root: Path, record: dict[str, Any], source: dict[str, Any], fixtures: dict[str, Any]
) -> HuntTemplateRecord:
    for name, value in [('sigma_source', source), ('fixtures', fixtures)]:
        content = json.dumps(value).encode()
        path = root / 'hunt_templates' / record[name]['path']
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        record[name]['sha256'] = hashlib.sha256(content).hexdigest()
    return templates.parse_template(json.dumps(record).encode())


@pytest.mark.parametrize(
    'case',
    [
        'source_id',
        'fixture_rule_id',
        'fixture_template_id',
        'missing_technique_tag',
        'extra_technique_tag',
        'undeclared_selection_field',
        'undeclared_event_field',
        'non_string_condition',
        'missing_condition',
        'unknown_condition_reference',
        'repeated_condition_reference',
        'unused_selection',
        'non_mapping_selection',
        'bad_modifier',
        'non_string_filter',
        'unknown_source_field',
        'source_status_claim',
        'invalid_date',
        'duplicate_source_fields',
        'duplicate_source_tags',
        'unknown_fixture_field',
        'execution_claim',
        'duplicate_case_id',
        'positive_only_cases',
        'no_cases',
        'unknown_case_outcome',
        'non_string_event',
        'control_in_event',
    ],
)
def test_invalid_sources_and_fixture_claims_fail_closed(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, source, fixtures = _material()
    other_id = '00000000-0000-4000-8000-000000000001'
    selection = source['detection']['selection_encoded']
    if case == 'source_id':
        source['id'] = other_id
    elif case == 'fixture_rule_id':
        fixtures['sigma_rule_id'] = other_id
    elif case == 'fixture_template_id':
        fixtures['template_id'] = 'other-template'
    elif case == 'missing_technique_tag':
        source['tags'] = ['attack.execution']
    elif case == 'extra_technique_tag':
        source['tags'].append('attack.t1047')
    elif case == 'undeclared_selection_field':
        source['fields'] = ['Image']
    elif case == 'undeclared_event_field':
        fixtures['cases'][0]['event']['UndeclaredField'] = 'synthetic'
    elif case == 'non_string_condition':
        source['detection']['condition'] = {'Image': 'synthetic'}
    elif case == 'missing_condition':
        del source['detection']['condition']
        source['detection']['selection_extra'] = deepcopy(selection)
    elif case == 'unknown_condition_reference':
        source['detection']['condition'] = 'selection_absent'
    elif case == 'repeated_condition_reference':
        source['detection']['condition'] = 'selection_encoded or selection_encoded'
    elif case == 'unused_selection':
        source['detection']['selection_extra'] = deepcopy(selection)
    elif case == 'non_mapping_selection':
        source['detection']['selection_encoded'] = 'text'
    elif case == 'bad_modifier':
        selection['CommandLine|expand'] = 'not supported'
    elif case == 'non_string_filter':
        selection['Image|endswith'] = 42
    elif case == 'unknown_source_field':
        source['execute'] = True
    elif case == 'source_status_claim':
        source['status'] = 'stable'
    elif case == 'invalid_date':
        source['date'] = '2026-02-30'
    elif case == 'duplicate_source_fields':
        source['fields'].append(source['fields'][0])
    elif case == 'duplicate_source_tags':
        source['tags'].append(source['tags'][0])
    elif case == 'unknown_fixture_field':
        fixtures['verified'] = True
    elif case == 'execution_claim':
        fixtures['evaluation'] = 'passed'
    elif case == 'duplicate_case_id':
        fixtures['cases'].append(deepcopy(fixtures['cases'][0]))
    elif case == 'positive_only_cases':
        for item in fixtures['cases']:
            item['expected'] = 'candidate'
    elif case == 'no_cases':
        fixtures['cases'] = []
    elif case == 'unknown_case_outcome':
        fixtures['cases'][0]['expected'] = 'malicious'
    elif case == 'non_string_event':
        fixtures['cases'][0]['event']['Image'] = 42
    else:
        fixtures['cases'][0]['event']['Image'] = 'synthetic\x00image'
    parsed = _write(tmp_path, record, source, fixtures)
    monkeypatch.setattr(templates, 'files', lambda _: tmp_path)
    message = {
        'source_id': 'Sigma identities do not agree',
        'fixture_rule_id': 'Sigma identities do not agree',
        'fixture_template_id': 'fixture template identity does not agree',
        'missing_technique_tag': 'Sigma technique tags do not agree',
        'extra_technique_tag': 'Sigma technique tags do not agree',
        'undeclared_selection_field': 'Sigma fields omit a selection field',
        'undeclared_event_field': 'fixture uses an undeclared Sigma field',
    }.get(case, 'validation error')
    with pytest.raises(ValueError, match=message):
        templates.source_material(parsed)


@pytest.mark.parametrize('resource', ['sigma_source', 'fixtures'])
def test_changed_or_oversized_source_bytes_are_never_silently_accepted(
    resource: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, source, fixtures = _material()
    parsed = _write(tmp_path, record, source, fixtures)
    monkeypatch.setattr(templates, 'files', lambda _: tmp_path)
    path = tmp_path / 'hunt_templates' / record[resource]['path']
    path.write_text('{}')
    with pytest.raises(ValueError, match='hash'):
        templates.source_material(parsed)
    path.write_bytes(b' ' * (templates.MAX_TEMPLATE_BYTES + 10))
    with pytest.raises(ValueError, match='64,000-byte'):
        templates.source_material(parsed)


def test_material_paths_are_bound_to_the_template_and_missing_material_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, source, fixtures = _material()
    parsed = _write(tmp_path, record, source, fixtures)
    monkeypatch.setattr(templates, 'files', lambda _: tmp_path)
    changed = deepcopy(record)
    changed['sigma_source']['path'] = 'sigma/other-template.yml'
    with pytest.raises(ValueError, match='paths'):
        templates.source_material(templates.parse_template(json.dumps(changed).encode()))
    (tmp_path / 'hunt_templates' / record['sigma_source']['path']).unlink()
    with pytest.raises(FileNotFoundError):
        templates.source_material(parsed)
