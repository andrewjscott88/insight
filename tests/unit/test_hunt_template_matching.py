"""Pinned detection witnesses and explicit inference constrain telemetry-family selection."""

from __future__ import annotations

from dataclasses import asdict, replace

import pytest
from pydantic import ValidationError

from insight.hunt_guide import HuntGuide, bounded, to_markdown
from insight.hunt_guide_coverage import guide_coverage
from insight.hunt_guide_identity import identify
from insight.hunt_guide_matches import TemplateMatch
from insight.hunt_guide_payload import to_document
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_schema import validate_document
from insight.hunt_guide_structured import structured_hunts
from insight.hunt_playbooks import actor_plan, select_playbooks
from insight.hunt_queries import TEMPLATES, HuntTemplate
from insight.hunt_template_matching import _pinned_library, template_matches
from insight.threat_library import library

POWERSHELL = next(template for template in TEMPLATES if template.key == 'encoded-powershell')


def test_exact_and_parent_matches_keep_their_own_detection_witnesses() -> None:
    found = template_matches(POWERSHELL, ('T1059.003', 'T1059.001', 'T1059', 'T9999', 'T1059'))
    assert [(item.technique_id, item.relation) for item in found] == [
        ('T1059', 'parent'),
        ('T1059.001', 'exact'),
    ]
    assert [item.detection_ids for item in found] == [('DET0516',), ('DET0455',)]
    assert all(item.component_ids == ('DC0032',) for item in found)
    assert all(item.template_technique_id == 'T1059.001' for item in found)
    source = _pinned_library().sources['attack']
    assert all(item.attack_source_sha256 == source['sha256'] for item in found)
    assert all(item.attack_version == source['version'] for item in found)


def test_child_to_parent_matching_never_matches_siblings() -> None:
    parent = replace(POWERSHELL, technique_ids=('T1059',))
    found = template_matches(parent, ('T1059.001', 'T1059.003', 'T1003.001'))
    assert {item.technique_id for item in found} == {'T1059.001', 'T1059.003'}
    assert {item.relation for item in found} == {'subtechnique'}
    assert not template_matches(POWERSHELL, ('T1059.003',))


@pytest.mark.parametrize('missing', ['technique', 'detection', 'component', 'platform', 'template'])
def test_every_match_needs_subject_and_template_detection_metadata(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    from insight import hunt_template_matching

    original = _pinned_library()
    techniques = dict(original.techniques)
    if missing == 'technique':
        techniques.pop('T1059')
    elif missing == 'template':
        techniques.pop('T1059.001')
    else:
        context = techniques['T1059']
        detection = context.detections[0]
        if missing == 'component':
            detection = replace(detection, components=('DC0002',))
        elif missing == 'platform':
            detection = replace(detection, platforms=('Linux',))
        techniques['T1059'] = replace(context, detections=() if missing == 'detection' else (detection,))
    monkeypatch.setattr(
        hunt_template_matching, '_pinned_library', lambda: replace(original, techniques=techniques)
    )
    assert not template_matches(POWERSHELL, ('T1059',))


@pytest.mark.parametrize(
    'template',
    [
        replace(POWERSHELL, data_components=()),
        replace(POWERSHELL, data_components=('DC9999',)),
        replace(POWERSHELL, data_components=('DC0032', 'DC0002')),
        replace(POWERSHELL, platforms=()),
        replace(POWERSHELL, platforms=('Windows', 'Android')),
        replace(POWERSHELL, telemetry_family=''),
        replace(POWERSHELL, technique_ids=('T9999',)),
    ],
)
def test_incomplete_or_incompatible_template_metadata_does_not_match(template: HuntTemplate) -> None:
    assert not template_matches(template, ('T1059.001',))


def test_exact_evidence_precedes_inference_after_linked_report_priority() -> None:
    inferred = replace(POWERSHELL, key='inferred-first', priority=0)
    exact = replace(POWERSHELL, key='exact-later', technique_ids=('T1059',), priority=100)
    selected = select_playbooks({'T1059'}, {}, (inferred, exact))
    assert selected.selected[0].template.key == 'exact-later'
    # A current explicit tag retains priority over catalog-only support for another family member.
    selected = select_playbooks({'T1059'}, {'T1003': ('report',)})
    assert selected.selected[0].template.key == 'lsass-dump-command'
    assert selected.selected[0].report_matches == (('T1003', ('report',)),)


def _guide(ids: tuple[str, ...], *, six_families: bool = False) -> HuntGuide:
    templates = (
        tuple(
            replace(
                POWERSHELL,
                key=f'synthetic-{number}',
                telemetry_family=f'synthetic-{number}',
                priority=number,
                queries=tuple(
                    replace(query, title=f'Example {number}: {query.title}') for query in POWERSHELL.queries
                ),
            )
            for number in range(8)
        )
        if six_families
        else (POWERSHELL,)
    )
    plan = actor_plan(ids, {}, attack_version='20.1', templates=templates)
    guide = HuntGuide(
        'actor',
        'synthetic',
        'Synthetic guide',
        'A plan.',
        'CLEAR',
        '2026-12-11T00:00:00+00:00',
        plan.sections,
        rank_techniques(ids, {}),
    )
    return identify(structured_hunts(bounded(guide), library(), plan=plan), attack_release='20.1')


def test_parent_inference_survives_typed_rendering_without_attributing_the_child() -> None:
    guide = _guide(('T1059',))
    document = to_document(guide)
    hunt = document.hunts[0]
    assert hunt.technique_ids == ('T1059',)
    assert hunt.template_matches[0].template_technique_id == 'T1059.001'
    assert hunt.template_matches[0].relation == 'parent'
    assert all(item.technique_ids == ('T1059',) for item in hunt.detections)
    assert {item.technique_id for item in hunt.evidence if item.kind == 'catalog_mapping'} == {'T1059'}
    assert hunt.telemetry_family == 'endpoint-process'
    assert 'Parent match: subject T1059; template T1059.001.' in to_markdown(guide)
    coverage = guide_coverage(guide)
    assert coverage.summary.techniques_with_examples == 1
    assert coverage.summary.techniques_with_exact_examples == 0
    assert coverage.summary.techniques_with_inferred_examples == 1
    assert coverage.summary.without_exact_template == 1
    assert coverage.techniques[0].template_matches[0].match == hunt.template_matches[0]
    assert coverage.summary.runnable_here is None
    assert hunt.readiness == 'unverified_planning'


def test_six_families_reach_the_typed_contract_and_all_24_query_blocks() -> None:
    guide = _guide(('T1059.001',), six_families=True)
    document = to_document(guide)
    assert len(document.hunts) == 6
    assert len({hunt.telemetry_family for hunt in document.hunts}) == 6
    assert sum(len(hunt.detections) for hunt in document.hunts) == 24
    markdown = to_markdown(guide)
    assert markdown.count('```') == 48
    assert all(query.text in markdown for hunt in document.hunts for query in hunt.detections)
    invalid = document.model_dump(mode='json')
    invalid['hunts'].append({**invalid['hunts'][0], 'id': 'seventh'})
    with pytest.raises(ValidationError):
        validate_document(invalid)


@pytest.mark.parametrize('change', ['relation', 'subject', 'duplicate', 'family', 'witness'])
def test_typed_matching_rejects_inconsistent_or_incomplete_provenance(change: str) -> None:
    data = to_document(_guide(('T1059',))).model_dump(mode='json')
    hunt = data['hunts'][0]
    match = hunt['template_matches'][0]
    if change == 'relation':
        match['relation'] = 'exact'
    elif change == 'subject':
        match['technique_id'] = 'T1003'
        match['template_technique_id'] = 'T1003.001'
    elif change == 'duplicate':
        hunt['template_matches'].append(match)
    elif change == 'family':
        hunt['telemetry_family'] = ''
    else:
        match['component_ids'] = []
    with pytest.raises(ValidationError):
        validate_document(data)


def test_selection_metadata_is_part_of_identity_and_old_typed_documents_still_read() -> None:
    guide = _guide(('T1059',))
    first = guide.hunts[0]
    match = replace(first.template_matches[0], attack_source_sha256='b' * 64)
    changed = identify(
        replace(guide, hunts=(replace(first, template_matches=(match,)),)), attack_release='20.1'
    )
    assert changed.content_hash != guide.content_hash
    data = to_document(guide).model_dump(mode='json')
    for hunt in data['hunts']:
        del hunt['template_matches']
        del hunt['telemetry_family']
    assert validate_document(data).hunts[0].template_matches == ()
    with pytest.raises(ValidationError):
        TemplateMatch(**{**asdict(match), 'component_ids': ('DC0032', 'DC0032')})
