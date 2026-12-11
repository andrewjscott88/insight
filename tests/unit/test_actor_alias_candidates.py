"""Exact catalog evidence seeds review candidates without changing catalog identity or names."""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path

import jsonschema
import pytest

from insight import threat_library
from insight.actor_alias_candidates import seed_alias_candidates
from insight.threat_library_build import build


def test_bundled_candidates_cover_three_previously_empty_groups_without_becoming_aliases() -> None:
    lib = threat_library.library()
    empty = [group for group in lib.groups.values() if not group.aliases]
    uncovered = [group for group in empty if not group.alias_candidates]
    assert len(empty) == 38
    assert len(uncovered) == 35
    assert sum(len(group.alias_candidates) for group in lib.groups.values()) == 7
    assert {group.id for group in empty if group.alias_candidates} == {'G1042', 'G1045', 'G1051'}
    assert not lib.search('RedMike')
    assert not lib.search('Spearwing')
    assert lib.group('G1042') != lib.group('G0096')
    raw = json.loads((Path(threat_library.__file__).parent / 'data/actors.json').read_text())
    for group in raw['groups']:
        current = lib.groups[group['id']]
        assert group.get('alias_candidates', []) == json.loads(
            json.dumps([asdict(candidate) for candidate in current.alias_candidates])
        )
        assert current.names == (group['name'], *group['aliases'])


@pytest.mark.parametrize(
    'case',
    ['unknown_id', 'missing_clause', 'missing_reference', 'http', 'credentials', 'control', 'bad_port'],
)
def test_candidate_recipes_fail_closed_when_their_exact_source_basis_is_missing(case: str) -> None:
    group = threat_library.library().groups['G1045']
    ref, description = group.id, group.description
    references = [(citation.name, citation.url) for citation in group.references]
    if case == 'unknown_id':
        ref = 'G9999'
    elif case == 'missing_clause':
        description = description.replace('activities resembling', 'identical activity by')
    elif case == 'missing_reference':
        references = [(name, url) for name, url in references if name != 'Cisco Salt Typhoon FEB 2025']
    else:
        invalid = {
            'http': 'http://example.com/source',
            'credentials': 'https://user@example.com/source',
            'control': 'https://example.com/source\nextra',
            'bad_port': 'https://example.com:wrong/source',
        }[case]
        references = [
            (name, invalid if name == 'Cisco Salt Typhoon FEB 2025' else url) for name, url in references
        ]
    assert seed_alias_candidates(ref, description, references, group.names) == ()


def test_relations_are_conservative_and_source_changes_get_a_different_approval_identity() -> None:
    lib = threat_library.library()
    salt, medusa = lib.groups['G1045'], lib.groups['G1051']
    assert {item.relation for item in salt.alias_candidates} == {'partial-overlap'}
    assert {item.relation for item in medusa.alias_candidates} == {'same-cluster'}
    references = [(citation.name, citation.url) for citation in salt.references]
    again = seed_alias_candidates(salt.id, salt.description, reversed(references), salt.names)
    assert again == salt.alias_candidates
    changed = [(name, url + '?revision=2') for name, url in references]
    newer = seed_alias_candidates(salt.id, salt.description, changed, salt.names)
    assert {item.id for item in newer}.isdisjoint(item.id for item in again)
    reduced = seed_alias_candidates(salt.id, salt.description, references, (*salt.names, 'redmike'))
    assert {item.name for item in reduced} == {'OPERATOR PANDA', 'GhostEmperor', 'UNC5807'}


@pytest.mark.parametrize('full', [False, True])
def test_catalog_rebuild_preserves_candidates_and_relations_in_both_editions(full: bool) -> None:
    group = threat_library.library().groups['G1045']
    source = group.alias_candidates[0]
    references = source.sources[1:]
    bundle = {
        'type': 'bundle',
        'objects': [
            {'type': 'x-mitre-collection', 'id': 'collection--1', 'x_mitre_version': '20.1'},
            {
                'type': 'intrusion-set',
                'id': 'intrusion-set--1',
                'name': group.name,
                'description': source.evidence + ''.join(f'(Citation: {ref.name})' for ref in references),
                'external_references': [
                    {'source_name': 'mitre-attack', 'external_id': group.id, 'url': group.url},
                    *({'source_name': ref.name, 'url': ref.url} for ref in references),
                ],
            },
        ],
    }
    built = build(bundle, None, full=full)
    assert built['groups'][0]['aliases'] == []
    assert built['groups'][0]['alias_candidates'] == [asdict(item) for item in group.alias_candidates]
    loaded = threat_library.parse(built, 'synthetic-source-fixture')
    assert loaded.groups[group.id].alias_candidates == group.alias_candidates
    assert not loaded.search('RedMike')


@pytest.mark.parametrize('change', ['relation', 'source', 'id', 'decision'])
def test_published_schema_rejects_malformed_or_preauthorized_candidate_metadata(change: str) -> None:
    root = Path(__file__).resolve().parents[2]
    schema = json.loads((root / 'docs/schemas/insight-threat-library-2.schema.json').read_text())
    raw = json.loads((Path(threat_library.__file__).parent / 'data/actors.json').read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(raw, schema)
    altered = deepcopy(raw)
    candidate = next(group for group in altered['groups'] if group['id'] == 'G1045')['alias_candidates'][0]
    if change == 'relation':
        candidate['relation'] = 'automatic-merge'
    elif change == 'source':
        del candidate['sources'][0]['url']
    elif change == 'id':
        candidate['id'] = 'unsourced'
    else:
        candidate['decision'] = 'approved'
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(altered, schema)
