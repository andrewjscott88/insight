"""Semantic manifests are bounded, canonical and explicit about the scope of a comparison."""

from __future__ import annotations

import hashlib
import json

import pytest

from insight.hunt_guide_changes import (
    MAX_GUIDE_SNAPSHOT_BYTES,
    GuideDependency,
    GuideMember,
    GuideSnapshotData,
    MemberKind,
    decode_snapshot,
    encode_snapshot,
    guide_deltas,
    member_digest,
)


def capture(*members: GuideMember, **changes: object) -> GuideSnapshotData:
    return GuideSnapshotData.model_validate(
        {
            'guide_id': 'guide-1',
            'kind': 'theme',
            'ref': 'ransomware',
            'guide_schema': 'insight-hunt-guide-1',
            'content_hash': 'a' * 64,
            'created_at': '2026-12-10T12:00:00+00:00',
            'valid_until': '2026-12-11T12:00:00+00:00',
            'tlp': 'GREEN',
            'members': members,
            'dependencies': (),
            **changes,
        }
    )


def member(kind: MemberKind, identifier: str, label: str) -> GuideMember:
    return GuideMember(kind=kind, id=identifier, label=label, digest=member_digest(label))


def test_four_member_sets_have_stable_added_removed_and_changed_members() -> None:
    """Regression: a digest alone cannot recover an old guide, and prose must never be parsed as evidence."""
    kinds: tuple[MemberKind, ...] = ('techniques', 'hunts', 'sources', 'indicators')
    before = capture(*(member(kind, 'old', 'Historical fact') for kind in kinds))
    after = capture(*(member(kind, 'new', 'Current fact') for kind in kinds), content_hash='b' * 64)
    deltas = guide_deltas(before, after)
    assert tuple(delta.kind for delta in deltas) == kinds
    assert all([item.id for item in delta.added] == ['new'] for delta in deltas)
    assert all([item.id for item in delta.removed] == ['old'] for delta in deltas)
    changed = guide_deltas(
        capture(member('hunts', 'same', 'First query')), capture(member('hunts', 'same', 'Revised query'))
    )[1]
    assert changed.added[0].id == changed.removed[0].id == 'same'
    assert changed.added[0].digest != changed.removed[0].digest


def test_hash_or_schema_change_does_not_invent_semantic_deltas() -> None:
    """Regression: a changed hash must not imply that four empty member lists prove whole-guide equality."""
    before = capture(member('sources', 'doc', 'A report'))
    after = capture(*before.members, guide_schema='insight-hunt-guide-2', content_hash='b' * 64)
    assert before.content_hash != after.content_hash
    assert all(not delta.added and not delta.removed for delta in guide_deltas(before, after))
    with pytest.raises(ValueError, match='same guide'):
        guide_deltas(before, capture(ref='phishing'))


def test_canonical_roundtrip_rejects_tampering_and_unvalidated_payloads() -> None:
    source = capture(member('sources', 'report:one', 'A retained source'))
    payload, digest = encode_snapshot(source)
    assert decode_snapshot(payload, digest) == source
    with pytest.raises(ValueError, match='Saved guide comparison is unavailable'):
        decode_snapshot(payload.replace('retained', 'altered'), digest)
    pretty = json.dumps(json.loads(payload), indent=2)
    with pytest.raises(ValueError, match='Saved guide comparison is unavailable'):
        decode_snapshot(pretty, hashlib.sha256(pretty.encode()).hexdigest())
    too_big = ' ' * (MAX_GUIDE_SNAPSHOT_BYTES + 1)
    with pytest.raises(ValueError, match='Saved guide comparison is unavailable'):
        decode_snapshot(too_big, hashlib.sha256(too_big.encode()).hexdigest())
    with pytest.raises(ValueError, match='needs a time zone'):
        capture(created_at='2026-12-10T12:00:00')
    with pytest.raises(ValueError, match='review window must end after capture'):
        capture(valid_until='2026-12-09T12:00:00+00:00')
    with pytest.raises(ValueError, match='Extra inputs are not permitted'):
        capture(unknown_field='not silently accepted')


def test_duplicate_sources_members_and_oversized_complete_captures_are_rejected() -> None:
    one = member('indicators', 'entity-1', 'domain: example[.]test')
    with pytest.raises(ValueError, match='repeats a member'):
        capture(one, one)
    dependency = GuideDependency(kind='document', id='doc-1', requirement='current')
    with pytest.raises(ValueError, match='repeats a dependency'):
        capture(dependencies=(dependency, dependency))
    with pytest.raises(ValueError, match='dependencies'):
        capture(dependencies=tuple(GuideDependency(kind='document', id=str(n)) for n in range(4097)))
    large = capture(*(member('sources', str(n), 'x' * 400) for n in range(2048)))
    with pytest.raises(ValueError, match='too much source history'):
        encode_snapshot(large)
