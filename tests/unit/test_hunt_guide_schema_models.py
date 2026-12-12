"""The typed guide contract keeps unverified planning, exact code, bounds and evidence links explicit."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError, asdict, fields
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import TypeAdapter, ValidationError

from insight.hunt_guide_hunts import (
    CatalogMappingEvidence,
    Criterion,
    DataRequirement,
    DetectionExample,
    Guardrail,
    Hypothesis,
    Pivot,
    PlannedHunt,
    ReportReferenceEvidence,
    ReportTagEvidence,
    SoftwareRelationshipEvidence,
    SourceEvidence,
    TechniqueReferenceEvidence,
    hunt_narrative_characters,
)
from insight.hunt_guide_schema import document_schema, validate_document


def _hunt() -> PlannedHunt:
    return PlannedHunt(
        id='hunt:encoded',
        title='Review encoded launches',
        hypotheses=(
            Hypothesis('A launch needs review.', technique_ids=('T1059.001',), evidence_ids=('tag',)),
        ),
        data_requirements=(DataRequirement('Process events with command lines.'),),
        detections=(
            DetectionExample(
                'query:kql',
                'Defender example',
                'kql',
                'DeviceProcessEvents\n| take 10',
                ('T1059.001',),
                ('tag',),
            ),
        ),
        success_criteria=(Criterion('Review a supporting event against approved use.'),),
        null_criteria=(Criterion('No result does not prove safety.'),),
        pivots=(Pivot('Inspect the parent process.', evidence_ids=('tag',)),),
        guardrails=(Guardrail('execution', 'Do not execute decoded scripts.', evidence_ids=('tag',)),),
        evidence=(
            ReportTagEvidence('tag', 'report-a', 'T1059.001', 'GREEN'),
            ReportReferenceEvidence('report', 'report-b', 'GREEN'),
            CatalogMappingEvidence('mapping', 'G0016', 'T1059.001', 'https://attack.mitre.org/groups/G0016/'),
            TechniqueReferenceEvidence(
                'technique', 'T1059.001', 'https://attack.mitre.org/techniques/T1059/001/'
            ),
            SoftwareRelationshipEvidence('software', 'S0001', 'T1059.001', 'https://example.org/software'),
            SourceEvidence('source', 'https://example.org/reference'),
        ),
        technique_ids=('T1059.001',),
        template_id='encoded-powershell',
        steps=('Inspect a known event first.',),
        selection_notes=('This is planning context.',),
    )


def _document() -> dict[str, Any]:
    return {
        'kind': 'actor',
        'ref': 'G0016',
        'title': 'Threat hunt guide',
        'summary': 'A plan to review leads.',
        'tlp': 'GREEN',
        'created_at': '2026-12-10T12:00:00+00:00',
        'sections': [{'title': 'Context', 'lines': ['Review the source.']}],
        'hunts': [asdict(_hunt())],
    }


def _rejects(data: object) -> None:
    try:
        validate_document(data)
    except ValidationError:
        return
    raise AssertionError('The invalid guide was accepted')


def test_model_roundtrip_and_published_schema_preserve_all_six_evidence_kinds() -> None:
    guide = validate_document(_document())
    encoded = guide.model_dump(mode='json')
    schema = document_schema()
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(encoded)
    assert validate_document(json.loads(json.dumps(encoded))) == guide
    assert {item.kind for item in guide.hunts[0].evidence} == {
        'report_tag',
        'report_reference',
        'catalog_mapping',
        'technique_reference',
        'software_relationship',
        'source',
    }
    assert guide.hunts[0].detections[0].text == 'DeviceProcessEvents\n| take 10'
    assert guide.hunts[0].detections[0].verification == 'unverified'
    assert guide.hunts[0].readiness == 'unverified_planning'


def test_independent_hunt_is_frozen_and_asdict_recurses_into_typed_members() -> None:
    hunt = _hunt()
    assert asdict(hunt)['evidence'][0]['report_id'] == 'report-a'
    for field in fields(hunt):
        value = 'Changed' if field.name == 'title' else getattr(hunt, field.name)
        try:
            setattr(hunt, field.name, value)
        except FrozenInstanceError:
            pass
        else:
            raise AssertionError(f'The frozen hunt allowed assignment to {field.name}')
    try:
        TypeAdapter(Hypothesis).validate_python({'statement': True})
    except ValidationError:
        pass
    else:
        raise AssertionError('A boolean was coerced into a hypothesis')


def test_unknown_fields_and_claimed_verification_are_rejected() -> None:
    for target, field, value in (
        ('guide', 'unexpected', 'extra'),
        ('hunt', 'readiness', 'gold'),
        ('query', 'verification', 'silver'),
        ('query', 'verified_at', '2026-12-10T12:00:00Z'),
        ('hypothesis', 'statement', True),
    ):
        data = _document()
        if target == 'guide':
            changed = data
        elif target == 'hunt':
            changed = data['hunts'][0]
        elif target == 'hypothesis':
            changed = data['hunts'][0]['hypotheses'][0]
        else:
            changed = data['hunts'][0]['detections'][0]
        changed[field] = value
        _rejects(data)


def test_query_whitespace_is_preserved_and_whole_query_limits_are_enforced() -> None:
    original = 'DeviceProcessEvents\n| where FileName == "a.exe"\n| take 10\n'
    data = _document()
    data['hunts'][0]['detections'][0]['text'] = original
    assert validate_document(data).hunts[0].detections[0].text == original
    schema = Draft202012Validator(document_schema())
    for query in (' ', '\n', 'x\ty', 'x\ry', 'x' * 101, '\n'.join(['x'] * 41), 'x\n' * 40, 'x' * 2_501):
        data = _document()
        data['hunts'][0]['detections'][0]['text'] = query
        _rejects(data)
        assert list(schema.iter_errors(json.loads(json.dumps(data)))), query


def test_evidence_references_ids_and_technique_relationships_are_local() -> None:
    for change in ('missing', 'duplicate', 'unselected', 'query-without-template', 'wrong-kind'):
        data = _document()
        hunt = data['hunts'][0]
        if change == 'missing':
            hunt['hypotheses'][0]['evidence_ids'] = ['missing']
        elif change == 'duplicate':
            hunt['evidence'] = [*hunt['evidence'], hunt['evidence'][0]]
        elif change == 'unselected':
            hunt['evidence'][0]['technique_id'] = 'T1003.001'
        elif change == 'query-without-template':
            hunt['template_id'] = ''
        else:
            hunt['evidence'][0]['kind'] = 'verified_query'
        _rejects(data)


def test_guide_cannot_lower_an_evidence_label_or_repeat_hunt_ids() -> None:
    data = _document()
    data['tlp'] = 'CLEAR'
    _rejects(data)
    data = _document()
    data['hunts'] *= 2
    _rejects(data)


def test_empty_internal_metadata_and_explicit_empty_hunts_are_supported() -> None:
    data = _document()
    data.update(hunts=[], created_at='', id='', content_hash='', valid_until='', attack_release='')
    found = validate_document(data)
    assert found.hunts == ()
    assert found.build_commit == 'unknown'
    assert found.schema_version == 'insight-hunt-guide-2'
    data['catalog_sources'] = [{'source_id': 'unknown', 'title': '', 'url': ''}]
    assert validate_document(data).catalog_sources[0].published_at == ''


def test_narrative_budget_counts_each_typed_field_and_rejects_an_excess() -> None:
    hunt = _hunt()
    expected = sum(
        len(value)
        for value in (
            hunt.hypotheses[0].statement,
            hunt.data_requirements[0].description,
            *hunt.steps,
            *hunt.selection_notes,
            hunt.success_criteria[0].statement,
            hunt.null_criteria[0].statement,
            hunt.pivots[0].description,
            hunt.guardrails[0].statement,
        )
    )
    assert hunt_narrative_characters((hunt,)) == expected
    data = _document()
    remaining = 40_000 - expected
    lines = ['x' * 1_200] * (remaining // 1_200) + ['x' * (remaining % 1_200)]
    data['sections'] = [{'title': 'Full context', 'lines': lines}]
    validate_document(data)
    data['sections'][0]['lines'].append('x')
    _rejects(data)


def test_section_hunt_query_and_timestamp_bounds_are_enforced() -> None:
    for change in ('lines', 'sections', 'hunts', 'queries', 'naive-time', 'backward-time', 'v1'):
        data = _document()
        if change == 'lines':
            data['sections'][0]['lines'] = ['x'] * 151
        elif change == 'sections':
            data['sections'] *= 26
        elif change == 'hunts':
            data['hunts'] = [{**data['hunts'][0], 'id': f'hunt:{i}'} for i in range(7)]
        elif change == 'queries':
            data['hunts'][0]['detections'] *= 5
        elif change == 'naive-time':
            data['created_at'] = '2026-12-10T12:00:00'
        elif change == 'backward-time':
            data['valid_until'] = '2026-12-10T11:59:59Z'
        else:
            data['schema_version'] = 'insight-hunt-guide-1'
        _rejects(data)


def test_schema_results_are_fresh_and_unknown_fields_are_forbidden_recursively() -> None:
    schema = document_schema()
    schema['$defs']['Hypothesis']['properties'].clear()
    fresh = document_schema()
    assert 'statement' in fresh['$defs']['Hypothesis']['properties']
    assert fresh['additionalProperties'] is False
    assert all(value['additionalProperties'] is False for value in fresh['$defs'].values())
