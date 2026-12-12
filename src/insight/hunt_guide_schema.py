"""The version 2 guide contract, without service reads, catalog lookups or rendering side effects."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .hunt_guide_hunts import (
    GENERATED_NOTICES,
    TLP,
    PlannedHunt,
    QueryLanguage,
    QueryText,
    TechniqueId,
    hunt_narrative_characters,
    valid_query_text,
)

SCHEMA_VERSION: Final = 'insight-hunt-guide-2'
GuideKind = Literal[
    'theme', 'actor', 'software', 'cve', 'document', 'exploit', 'indicator', 'campaign', 'industry'
]
_TLP_ORDER = ('CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED')
_Line = Annotated[str, Field(strict=True, max_length=1_200)]
_Short = Annotated[str, Field(strict=True, max_length=120)]
_Reference = Annotated[str, Field(strict=True, max_length=128)]
_Time = Annotated[str, Field(strict=True, max_length=64)]


class _DocumentModel(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class NarrativeQuery(_DocumentModel):
    title: Annotated[str, Field(strict=True, min_length=1, max_length=120)]
    language: QueryLanguage
    text: QueryText

    @field_validator('text')
    @classmethod
    def _whole_query(cls, value: str) -> str:
        return valid_query_text(value)


class NarrativeSection(_DocumentModel):
    title: _Short
    lines: Annotated[tuple[_Line, ...], Field(max_length=150)]
    queries: Annotated[tuple[NarrativeQuery, ...], Field(max_length=4)] = ()
    reference_urls: Annotated[tuple[_Line, ...], Field(max_length=64)] = ()
    code_identifiers: Annotated[tuple[_Short, ...], Field(max_length=64)] = ()


class RankedTechnique(_DocumentModel):
    id: TechniqueId
    name: _Line
    tactics: Annotated[tuple[_Short, ...], Field(max_length=32)]
    report_ids: Annotated[tuple[_Reference, ...], Field(max_length=20)]
    evidence_kind: _Short
    has_playbook: Annotated[bool, Field(strict=True)]
    catalog_groups: Annotated[int, Field(strict=True, ge=0)]
    catalog_group_total: Annotated[int, Field(strict=True, ge=0)]
    reason: Annotated[str, Field(strict=True, max_length=4_000)]
    source_url: _Line
    software_ids: Annotated[tuple[_Reference, ...], Field(max_length=4_096)] = ()

    @model_validator(mode='after')
    def _frequency(self) -> Self:
        if self.catalog_groups > self.catalog_group_total:
            raise ValueError('A catalog frequency cannot exceed its denominator')
        return self


class CatalogSource(_DocumentModel):
    source_id: Annotated[str, Field(strict=True, max_length=80)]
    title: Annotated[str, Field(strict=True, max_length=160)]
    url: Annotated[str, Field(strict=True, max_length=600)]
    publisher: Annotated[str, Field(strict=True, max_length=100)] = ''
    published_at: Annotated[str, Field(strict=True, max_length=32)] = ''
    linked: Annotated[bool, Field(strict=True)] = False


class HuntGuideV2(_DocumentModel):
    kind: GuideKind
    ref: _Reference
    title: Annotated[str, Field(strict=True, max_length=300)]
    summary: _Line
    tlp: TLP
    created_at: _Time
    sections: Annotated[tuple[NarrativeSection, ...], Field(max_length=25)]
    techniques: Annotated[tuple[RankedTechnique, ...], Field(max_length=4_096)] = ()
    catalog_sources: Annotated[tuple[CatalogSource, ...], Field(max_length=25)] = ()
    id: Annotated[
        str,
        Field(
            strict=True,
            pattern=r'^(?:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})?$',
        ),
    ] = ''
    schema_version: Literal['insight-hunt-guide-2'] = SCHEMA_VERSION
    content_hash: Annotated[str, Field(strict=True, pattern=r'^(?:[0-9a-f]{64})?$')] = ''
    build_commit: Annotated[str, Field(strict=True, pattern=r'^(?:unknown|[0-9a-f]{40})?$')] = 'unknown'
    attack_release: _Reference = ''
    valid_until: _Time = ''
    hunts: Annotated[tuple[PlannedHunt, ...], Field(max_length=6)] = ()

    @field_validator('created_at', 'valid_until')
    @classmethod
    def _aware_time(cls, value: str) -> str:
        if value:
            when = datetime.fromisoformat(value)
            if when.tzinfo is None or when.utcoffset() is None:
                raise ValueError('A supplied guide time must include its time zone')
        return value

    @model_validator(mode='after')
    def _bounds_and_references(self) -> Self:
        narrative = sum(
            len(line) for section in self.sections for line in section.lines if line not in GENERATED_NOTICES
        )
        if narrative + hunt_narrative_characters(self.hunts) > 40_000:
            raise ValueError('The combined narrative exceeds the guide text budget')
        query_sections = sum(bool(section.queries) for section in self.sections)
        query_hunts = sum(bool(hunt.detections) for hunt in self.hunts)
        queries = sum(len(section.queries) for section in self.sections)
        queries += sum(len(hunt.detections) for hunt in self.hunts)
        if query_sections + query_hunts > 6 or queries > 24:
            raise ValueError('The guide exceeds the supported query group or example count')
        if len({hunt.id for hunt in self.hunts}) != len(self.hunts):
            raise ValueError('Hunt IDs must be unique within a guide')
        ceiling = _TLP_ORDER.index(self.tlp)
        if any(_TLP_ORDER.index(item.tlp) > ceiling for hunt in self.hunts for item in hunt.evidence):
            raise ValueError('Evidence labels exceed the guide sharing label')
        if (
            self.created_at
            and self.valid_until
            and datetime.fromisoformat(self.valid_until) < datetime.fromisoformat(self.created_at)
        ):
            raise ValueError('A guide review deadline cannot precede its creation time')
        return self


def validate_document(data: object) -> HuntGuideV2:
    """Validate a complete bounded projection; validation never supplies missing intelligence."""
    return HuntGuideV2.model_validate(data)


def document_schema() -> dict[str, Any]:
    """Return a fresh schema object, so a caller cannot alter later schema responses."""
    schema = HuntGuideV2.model_json_schema(mode='serialization')
    return {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        '$id': 'urn:insight:hunt-guide:2',
        **schema,
    }
