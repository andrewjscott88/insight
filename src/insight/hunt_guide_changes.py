"""Bounded semantic guide captures and deterministic diffs; no access decisions or execution."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .schemas import TLP

MAX_GUIDE_HISTORY = 32
MAX_GUIDE_DEPENDENCIES = 4_096
MAX_GUIDE_SNAPSHOT_BYTES = 524_288
Hash = Annotated[str, Field(pattern=r'^[0-9a-f]{64}$')]
GuideKind = Literal[
    'theme', 'actor', 'software', 'cve', 'document', 'exploit', 'indicator', 'campaign', 'industry'
]
MemberKind = Literal['techniques', 'hunts', 'sources', 'indicators']
SourceKind = Literal[
    'document',
    'actor',
    'alias_review',
    'actor_link',
    'software_link',
    'claim',
    'assessment',
    'campaign',
    'threat_link',
    'observation',
    'entity',
    'technique_tag',
    'exploit_signal',
]


class _CaptureModel(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class GuideMember(_CaptureModel):
    """A historical member, never a claim that an indicator or example is usable now."""

    kind: MemberKind
    id: Annotated[str, Field(min_length=1, max_length=180)]
    label: Annotated[str, Field(min_length=1, max_length=400)]
    digest: Hash


class GuideDependency(_CaptureModel):
    """A retained source and its capture basis; historical reads recheck access, not old eligibility."""

    kind: SourceKind
    id: Annotated[str, Field(min_length=1, max_length=120)]
    requirement: Literal['visible', 'current', 'accepted', 'not_rejected'] = 'visible'


class GuideSnapshotData(_CaptureModel):
    format: Literal['insight-guide-snapshot-1'] = 'insight-guide-snapshot-1'
    guide_id: Annotated[str, Field(min_length=1, max_length=36)]
    kind: GuideKind
    ref: Annotated[str, Field(min_length=1, max_length=120)]
    guide_schema: Annotated[str, Field(min_length=1, max_length=80)]
    content_hash: Hash
    created_at: Annotated[str, Field(max_length=40)]
    valid_until: Annotated[str, Field(max_length=40)]
    tlp: TLP
    members: Annotated[tuple[GuideMember, ...], Field(max_length=2_048)]
    dependencies: Annotated[tuple[GuideDependency, ...], Field(max_length=MAX_GUIDE_DEPENDENCIES)]

    @field_validator('created_at', 'valid_until')
    @classmethod
    def _aware_time(cls, value: str) -> str:
        when = datetime.fromisoformat(value)
        if when.tzinfo is None:
            raise ValueError('A capture time needs a time zone')
        return value

    @model_validator(mode='after')
    def _consistent(self) -> Self:
        if datetime.fromisoformat(self.valid_until) <= datetime.fromisoformat(self.created_at):
            raise ValueError('A review window must end after capture')
        keys = [(member.kind, member.id) for member in self.members]
        if len(keys) != len(set(keys)):
            raise ValueError('A capture repeats a member')
        dependencies = [(item.kind, item.id) for item in self.dependencies]
        if len(dependencies) != len(set(dependencies)):
            raise ValueError('A capture repeats a dependency')
        return self


class GuideDelta(_CaptureModel):
    kind: MemberKind
    added: tuple[GuideMember, ...]
    removed: tuple[GuideMember, ...]


class GuideCaptureInfo(_CaptureModel):
    snapshot_id: str | None
    revision: int | None
    guide_id: str
    kind: GuideKind
    ref: str
    content_hash: Hash
    guide_schema: str
    created_at: str
    valid_until: str
    captured_tlp: TLP


class GuideChanges(_CaptureModel):
    package_id: str
    available: bool
    tlp: TLP
    before: GuideCaptureInfo | None = None
    after: GuideCaptureInfo | None = None
    content_changed: bool = False
    expired: bool = False
    deltas: tuple[GuideDelta, ...] = ()
    notice: str = (
        'Changes show historical guide membership. Removed indicators are not active IOC recommendations. '
        'This comparison runs no hunt or detection rule.'
    )


def member_digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def encode_snapshot(snapshot: GuideSnapshotData) -> tuple[str, str]:
    """Canonical payload and integrity digest. Integrity does not grant access."""
    payload = json.dumps(
        snapshot.model_dump(mode='json'),
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(payload.encode()) > MAX_GUIDE_SNAPSHOT_BYTES:
        raise ValueError('The guide has too much source history to save a comparison')
    return payload, hashlib.sha256(payload.encode()).hexdigest()


def decode_snapshot(payload: str, digest: str) -> GuideSnapshotData:
    """Refuse corrupt or oversized stored data before exposing any member."""
    if (
        len(payload.encode()) > MAX_GUIDE_SNAPSHOT_BYTES
        or hashlib.sha256(payload.encode()).hexdigest() != digest
    ):
        raise ValueError('Saved guide comparison is unavailable')
    result = GuideSnapshotData.model_validate_json(payload)
    if encode_snapshot(result) != (payload, digest):
        raise ValueError('Saved guide comparison is unavailable')
    return result


def guide_deltas(before: GuideSnapshotData, after: GuideSnapshotData) -> tuple[GuideDelta, ...]:
    """Compare four declared member sets. A changed member is removed and added with the same stable ID."""
    if (before.guide_id, before.kind, before.ref) != (after.guide_id, after.kind, after.ref):
        raise ValueError('Only captures of the same guide can be compared')
    kinds: tuple[MemberKind, ...] = ('techniques', 'hunts', 'sources', 'indicators')
    result = []
    for kind in kinds:
        old = {item.id: item for item in before.members if item.kind == kind}
        new = {item.id: item for item in after.members if item.kind == kind}
        result.append(
            GuideDelta(
                kind=kind,
                added=tuple(new[key] for key in sorted(new) if key not in old or new[key] != old[key]),
                removed=tuple(old[key] for key in sorted(old) if key not in new or old[key] != new[key]),
            )
        )
    return tuple(result)
