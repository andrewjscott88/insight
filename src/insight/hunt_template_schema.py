"""Closed, bounded data contract for packaged hunt templates; tiers are granted only through hunt_events."""

from __future__ import annotations

import hashlib
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

from .hunt_effort import HuntEffort


def _plain(value: str) -> str:
    if value != value.strip() or not value.isprintable():
        raise ValueError('Template text must be nonblank, printable text without edge whitespace')
    return value


def _url(value: str) -> str:
    parts = urlsplit(value)
    if (
        parts.scheme != 'https'
        or not parts.hostname
        or parts.netloc != parts.hostname
        or not parts.path.startswith('/')
        or parts.fragment
        or any(char.isspace() for char in value)
    ):
        raise ValueError('Template source must be an HTTPS URL without credentials, a port or a fragment')
    return value


def _query(value: str) -> str:
    lines = value.split('\n')
    if (
        not value.strip()
        or len(lines) > 40
        or any(len(line) > 100 for line in lines)
        or any(char != '\n' and not ' ' <= char <= '~' for char in value)
    ):
        raise ValueError('Template query must fit the existing printable ASCII query bounds')
    return value


Text = Annotated[StrictStr, Field(min_length=1, max_length=1_200), AfterValidator(_plain)]
Title = Annotated[StrictStr, Field(min_length=1, max_length=120), AfterValidator(_plain)]
Key = Annotated[StrictStr, Field(pattern=r'^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$', max_length=80)]
TechniqueId = Annotated[StrictStr, Field(pattern=r'^T[0-9]{4}(?:\.[0-9]{3})?$')]
ComponentId = Annotated[StrictStr, Field(pattern=r'^DC[0-9]{4}$')]
Digest = Annotated[StrictStr, Field(pattern=r'^[0-9a-f]{64}$')]
RuleId = Annotated[
    StrictStr, Field(pattern=r'^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
]
SourceUrl = Annotated[
    StrictStr, Field(min_length=1, max_length=1_000), AfterValidator(_plain), AfterValidator(_url)
]
QueryText = Annotated[StrictStr, Field(min_length=1, max_length=2_500), AfterValidator(_query)]
QueryLanguage = Literal['kql', 'spl', 'elastic-eql', 'security-onion']
Lines = Annotated[tuple[Text, ...], Field(min_length=1, max_length=16)]


class _Record(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class AttackSource(_Record):
    """A pinned primary source, checked against the shipped ATT&CK snapshot by the loader."""

    version: Annotated[StrictStr, Field(pattern=r'^[0-9]+\.[0-9]+$', max_length=20)]
    url: SourceUrl
    sha256: Digest


class DataComponent(_Record):
    id: ComponentId
    name: Title


class SigmaReference(_Record):
    """An authored source draft; a source file is not evidence that a backend query is equivalent."""

    status: Literal['source_only']
    path: Annotated[StrictStr, Field(pattern=r'^sigma/[a-z][a-z0-9-]{0,79}\.yml$')]
    sha256: Digest
    rule_id: RuleId
    derivation: Text
    limitations: Text


class FixtureReference(_Record):
    status: Literal['unverified_expectations']
    path: Annotated[StrictStr, Field(pattern=r'^fixtures/[a-z][a-z0-9-]{0,79}\.json$')]
    sha256: Digest
    limitations: Text


class BackendOverride(_Record):
    language: QueryLanguage
    title: Title
    schema_profile: Key
    text: QueryText
    sha256: Digest
    reason: Text

    @model_validator(mode='after')
    def _content_digest(self) -> Self:
        if hashlib.sha256(self.text.encode('utf-8')).hexdigest() != self.sha256:
            raise ValueError('Template query hash does not match its exact text')
        return self


class HuntTemplateRecord(_Record):
    """Current planning examples only; future conversion and verification need their own contracts."""

    format: Literal['insight-hunt-template-1']
    id: Key
    order: Annotated[StrictInt, Field(ge=0, le=63)]
    title: Title
    technique_ids: Annotated[tuple[TechniqueId, ...], Field(min_length=1, max_length=16)]
    data_components: Annotated[tuple[DataComponent, ...], Field(min_length=1, max_length=16)]
    telemetry_family: Key
    platforms: Annotated[tuple[Title, ...], Field(min_length=1, max_length=16)]
    attack_source: AttackSource
    family: Key
    priority: Annotated[StrictInt, Field(ge=0, le=10_000)]
    hypothesis: Text
    prerequisites: Lines
    steps: Lines
    false_positives: Lines
    triage: Lines
    limits: Text
    sources: Annotated[tuple[SourceUrl, ...], Field(min_length=1, max_length=16)]
    sigma_source: SigmaReference
    backend_overrides: Annotated[tuple[BackendOverride, ...], Field(min_length=1, max_length=4)]
    fixtures: FixtureReference
    tier: Literal['bronze', 'silver', 'gold']
    effort: HuntEffort

    @model_validator(mode='after')
    def _unique_members(self) -> Self:
        collections = (
            self.technique_ids,
            tuple(component.id for component in self.data_components),
            self.platforms,
            self.sources,
            tuple(override.language for override in self.backend_overrides),
        )
        if any(len(items) != len(set(items)) for items in collections):
            raise ValueError('Template lists must not contain duplicate identities')
        return self


def template_schema() -> dict[str, Any]:
    """Published structural schema; content hashes and ATT&CK links also require loader validation."""
    return {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        '$id': 'urn:insight:hunt-template:1',
        **HuntTemplateRecord.model_json_schema(),
    }
