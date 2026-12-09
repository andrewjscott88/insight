"""Curated source coverage, strict editing, and exact-ID behavior for R05 (ADR 0060)."""

from __future__ import annotations

import hashlib
import json
import socket
from collections.abc import Iterator
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from insight import actor_archetypes as archetypes
from insight import threat_library

DATA = Path(threat_library.__file__).parent / 'data'


@pytest.fixture(autouse=True)
def _clear_catalogs() -> Iterator[None]:
    yield
    archetypes.catalog.cache_clear()
    threat_library.library.cache_clear()


def _raw() -> dict[str, Any]:
    raw: dict[str, Any] = json.loads((DATA / 'actor_archetypes.json').read_text())
    return raw


def test_every_bundled_group_has_bounded_sourced_labels_and_direct_relationship_witnesses() -> None:
    content = (DATA / 'actors.json').read_bytes()
    source = json.loads(content)
    groups = {group['id']: group for group in source['groups']}
    mapping = archetypes.catalog()
    assert len(groups) == 178
    assert set(mapping.groups) == set(groups)
    assert mapping.bundled_catalog_sha256 == hashlib.sha256(content).hexdigest()
    assert mapping.attack_version == source['sources']['attack']['version']
    assert mapping.attack_sha256 == source['sources']['attack']['sha256']
    assert mapping.attack_url == source['sources']['attack']['url']
    assert {row['id']: row['name'] for row in _raw()['groups']} == {
        group_id: group['name'] for group_id, group in groups.items()
    }
    for group_id, labels in mapping.groups.items():
        group = groups[group_id]
        assert 1 <= len(labels) <= 3
        assert len({label.tag for label in labels}) == len(labels)
        for label in labels:
            assert label.tag in mapping.definitions
            assert label.evidence
            assert any(ref.url.rstrip('/') == group['url'].rstrip('/') for ref in label.references)
            assert all(ref.section for ref in label.references)
            # A campaign/software technique cannot silently become a direct actor technique witness.
            assert set(label.techniques) <= set(group['techniques'])
            assert set(label.software) <= set(group['software'])
    assert {label.tag for labels in mapping.groups.values() for label in labels} == set(mapping.definitions)


@pytest.mark.parametrize(
    ('group_id', 'expected'),
    [
        ('G0046', {'ecrime', 'ransomware'}),
        ('G1015', {'ecrime', 'identity-cloud'}),
        ('G1024', {'ecrime', 'ransomware'}),
        ('G0016', {'endpoint-apt', 'identity-cloud'}),
        ('G1017', {'edge-network'}),
        ('G1045', {'edge-network'}),
        ('G0034', {'ics'}),
        ('G0088', {'ics'}),
        ('G1004', {'ecrime', 'identity-cloud'}),
        ('G0002', {'endpoint-intrusion'}),
        ('G0013', {'endpoint-intrusion'}),
        ('G0050', {'endpoint-intrusion'}),
        ('G0055', {'endpoint-intrusion'}),
        ('G1038', {'endpoint-intrusion'}),
        ('G1042', {'endpoint-intrusion'}),
        ('G1030', {'ransomware'}),
    ],
)
def test_reviewed_archetypes_preserve_material_distinctions(group_id: str, expected: set[str]) -> None:
    """No ICS from industry alone, no ransomware from extortion alone, no APT from a familiar name."""
    assert {label.tag for label in archetypes.catalog().for_group(group_id)} == expected


def test_names_aliases_descriptions_and_inline_labels_cannot_classify_a_new_group() -> None:
    raw = json.loads((DATA / 'actors.json').read_text())
    known = next(group for group in raw['groups'] if group['id'] == 'G0046')
    unknown = deepcopy(known)
    unknown.update(id='G9999', name='FIN7 ransomware ICS', archetypes=['ransomware', 'ics'])
    known.update(name='Unrelated display name', aliases=['Salt Typhoon'], description='mobile ICS cloud')
    raw['groups'] = [known, unknown]
    library = threat_library.parse(raw, 'synthetic')
    assert {label.tag for label in library.groups['G0046'].archetypes} == {'ecrime', 'ransomware'}
    assert library.groups['G9999'].archetypes == ()
    assert archetypes.catalog().for_group('g0046') == ()


def test_analysts_can_edit_static_labels_without_changing_or_classifying_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = _raw()
    row = deepcopy(raw['groups'][0])
    row['id'] = 'G9999'
    row['labels'] = [row['labels'][0]]
    row['labels'][0]['tag'] = 'endpoint-intrusion'
    raw['groups'] = [row]
    (tmp_path / 'data').mkdir()
    path = tmp_path / 'data/actor_archetypes.json'
    path.write_text(json.dumps(raw))
    monkeypatch.setattr(archetypes, 'files', lambda _: tmp_path)
    archetypes.catalog.cache_clear()
    first = archetypes.catalog()
    assert first.for_group('G9999')[0].tag == 'endpoint-intrusion'
    raw['groups'][0]['labels'][0]['tag'] = 'endpoint-apt'
    path.write_text(json.dumps(raw))
    assert archetypes.catalog().for_group('G9999')[0].tag == 'endpoint-intrusion'
    threat_library.reload()
    assert archetypes.catalog().for_group('G9999')[0].tag == 'endpoint-apt'
    assert archetypes.catalog().sha256 != first.sha256


@pytest.mark.parametrize(
    'case',
    [
        'unknown_format',
        'duplicate_group',
        'bad_id',
        'unicode_group_id',
        'duplicate_tag',
        'undefined_tag',
        'no_tags',
        'four_tags',
        'no_reference',
        'http_reference',
        'credential_url',
        'blank_evidence',
        'control_text',
        'long_text',
        'bad_technique',
        'unicode_technique_id',
        'duplicate_technique',
        'bad_software',
        'unicode_software_id',
        'bad_source_hash',
        'bad_review_date',
        'duplicate_definition',
        'missing_field',
    ],
)
def test_invalid_edits_fail_explicitly_instead_of_guessing_labels(case: str) -> None:
    raw = _raw()
    group = raw['groups'][0]
    label = group['labels'][0]
    if case == 'unknown_format':
        raw['format'] = 'unrecognized'
    elif case == 'duplicate_group':
        raw['groups'].append(deepcopy(group))
    elif case == 'bad_id':
        group['id'] = 'Axiom'
    elif case == 'unicode_group_id':
        group['id'] = 'G١٢٣٤'
    elif case == 'duplicate_tag':
        group['labels'].append(deepcopy(label))
    elif case == 'undefined_tag':
        label['tag'] = 'assumed-from-name'
    elif case == 'no_tags':
        group['labels'] = []
    elif case == 'four_tags':
        group['labels'] *= 4
    elif case == 'no_reference':
        label['references'] = []
    elif case == 'http_reference':
        label['references'][0]['url'] = 'http://example.org/source'
    elif case == 'credential_url':
        label['references'][0]['url'] = 'https://person:secret@example.org/source'
    elif case == 'blank_evidence':
        label['evidence'] = ' '
    elif case == 'control_text':
        label['evidence'] = 'Evidence\x00here'
    elif case == 'long_text':
        label['evidence'] = 'x' * 1001
    elif case == 'bad_technique':
        label['techniques'] = ['PowerShell']
    elif case == 'unicode_technique_id':
        label['techniques'] = ['T١٠٥٩.٠٠١']
    elif case == 'duplicate_technique':
        label['techniques'] = ['T1059.001', 'T1059.001']
    elif case == 'bad_software':
        label['software'] = ['G0001']
    elif case == 'unicode_software_id':
        label['software'] = ['S٠٠١٢']
    elif case == 'bad_source_hash':
        raw['sources']['attack']['sha256'] = 'unknown'
    elif case == 'bad_review_date':
        raw['reviewed_on'] = '2026-02-30'
    elif case == 'duplicate_definition':
        raw['taxonomy'].append(deepcopy(raw['taxonomy'][0]))
    else:
        del label['evidence']
    with pytest.raises(ValueError, match=r'(?i)archetype|day is out of range'):
        archetypes.parse(raw)


def test_packaged_data_rejects_duplicate_json_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data/actor_archetypes.json').write_text('{"format":"first","format":"second"}')
    monkeypatch.setattr(archetypes, 'files', lambda _: tmp_path)
    archetypes.catalog.cache_clear()
    with pytest.raises(ValueError, match='Duplicate JSON keys'):
        archetypes.catalog()


def test_labels_are_immutable_and_load_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        pytest.fail('Static actor labels must not contact their source URLs')

    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    archetypes.catalog.cache_clear()
    mapping = archetypes.catalog()
    with pytest.raises(TypeError):
        mapping.groups['G9999'] = ()  # type: ignore[index]
    assert mapping.for_group('G0088')[0].tag == 'ics'


def test_oversized_packaged_mapping_fails_before_json_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data/actor_archetypes.json').write_bytes(b' ' * 1_000_001)
    monkeypatch.setattr(archetypes, 'files', lambda _: tmp_path)
    archetypes.catalog.cache_clear()
    with pytest.raises(ValueError, match='one-megabyte bound'):
        archetypes.catalog()
