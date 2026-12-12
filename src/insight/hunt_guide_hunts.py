"""Bounded, immutable planning facts; no stored intelligence reads or verification claims."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import ConfigDict, Field, field_validator
from pydantic.dataclasses import dataclass

from .hunt_effort import HuntEffort, effort_lines
from .hunt_guide_matches import TemplateMatch

TLP = Literal['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED']
QueryLanguage = Literal['kql', 'spl', 'elastic-eql', 'security-onion']
Text = Annotated[str, Field(strict=True, min_length=1, max_length=1_200, pattern=r'\S')]
Identifier = Annotated[str, Field(strict=True, min_length=1, max_length=160)]
Reference = Annotated[str, Field(strict=True, min_length=1, max_length=128)]
TechniqueId = Annotated[str, Field(strict=True, pattern=r'^T[0-9]{4}(?:\.[0-9]{3})?$')]
SourceUrl = Annotated[str, Field(strict=True, min_length=1, max_length=1_200)]
CodeIdentifier = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=120,
        pattern=r'^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$',
    ),
]
QueryText = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=2_500,
        pattern=r'^[\x20-\x7e\n]+$',
        json_schema_extra={
            'allOf': [
                {'pattern': r'^[ -~]{0,100}(?:\n[ -~]{0,100}){0,39}(?![\s\S])'},
                {'pattern': r'[!-~]'},
            ],
        },
    ),
]
TechniqueIds = Annotated[tuple[TechniqueId, ...], Field(max_length=4_096)]
EvidenceIds = Annotated[tuple[Identifier, ...], Field(max_length=512)]
_CONFIG = ConfigDict(extra='forbid')

SIZE_NOTICE = 'Some text was shortened to keep this guide small. Open the source report or profile for more.'
QUERY_NOTICE = 'An example query was omitted because it exceeds the supported size or format.'
GENERATED_NOTICES = frozenset((SIZE_NOTICE, QUERY_NOTICE))


def valid_query_text(value: str) -> str:
    """Validate a whole query without modifying its whitespace, string literals or operators."""
    if (
        not 0 < len(value) <= 2_500
        or not value.strip()
        or any(char != '\n' and not ' ' <= char <= '~' for char in value)
        or len(value.split('\n')) > 40
        or any(len(line) > 100 for line in value.split('\n'))
    ):
        raise ValueError('A query must keep the supported whole-query format and line bounds')
    return value


@dataclass(frozen=True, slots=True, config=_CONFIG)
class Hypothesis:
    statement: Text
    basis: Literal['fixed_planning', 'catalog_mapping', 'report_tag', 'software_planning'] = 'fixed_planning'
    technique_ids: TechniqueIds = ()
    evidence_ids: EvidenceIds = ()


@dataclass(frozen=True, slots=True, config=_CONFIG)
class DataRequirement:
    description: Text
    platforms: Annotated[tuple[Reference, ...], Field(max_length=8)] = ()
    table_identifiers: Annotated[tuple[CodeIdentifier, ...], Field(max_length=32)] = ()
    field_identifiers: Annotated[tuple[CodeIdentifier, ...], Field(max_length=64)] = ()
    availability: Literal['not_assessed'] = 'not_assessed'
    evidence_ids: EvidenceIds = ()


@dataclass(frozen=True, slots=True, config=_CONFIG)
class DetectionExample:
    id: Identifier
    title: Annotated[str, Field(strict=True, min_length=1, max_length=120)]
    language: QueryLanguage
    text: QueryText
    technique_ids: TechniqueIds = ()
    evidence_ids: EvidenceIds = ()
    verification: Literal['unverified'] = 'unverified'

    @field_validator('text')
    @classmethod
    def _whole_query(cls, value: str) -> str:
        return valid_query_text(value)


@dataclass(frozen=True, slots=True, config=_CONFIG)
class Criterion:
    statement: Text
    origin: Literal['fixed_guidance', 'template'] = 'fixed_guidance'
    status: Literal['planning'] = 'planning'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class Pivot:
    description: Text
    evidence_ids: EvidenceIds = ()


@dataclass(frozen=True, slots=True, config=_CONFIG)
class Guardrail:
    category: Literal[
        'authorization', 'execution', 'interpretation', 'sharing', 'coverage', 'false_positive', 'query_limit'
    ]
    statement: Text
    evidence_ids: EvidenceIds = ()


@dataclass(frozen=True, slots=True, config=_CONFIG)
class ReportTagEvidence:
    id: Identifier
    report_id: Reference
    technique_id: TechniqueId
    tlp: TLP
    kind: Literal['report_tag'] = 'report_tag'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class ReportReferenceEvidence:
    id: Identifier
    report_id: Reference
    tlp: TLP
    kind: Literal['report_reference'] = 'report_reference'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class CatalogMappingEvidence:
    id: Identifier
    subject_ref: Reference
    technique_id: TechniqueId
    source_url: SourceUrl
    tlp: TLP = 'CLEAR'
    kind: Literal['catalog_mapping'] = 'catalog_mapping'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class TechniqueReferenceEvidence:
    id: Identifier
    technique_id: TechniqueId
    source_url: SourceUrl
    tlp: TLP = 'CLEAR'
    kind: Literal['technique_reference'] = 'technique_reference'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class SoftwareRelationshipEvidence:
    id: Identifier
    software_id: Reference
    technique_id: TechniqueId
    source_url: SourceUrl
    tlp: TLP = 'CLEAR'
    kind: Literal['software_relationship'] = 'software_relationship'


@dataclass(frozen=True, slots=True, config=_CONFIG)
class SourceEvidence:
    id: Identifier
    source_url: SourceUrl
    source_id: Annotated[str, Field(strict=True, max_length=160)] = ''
    title: Annotated[str, Field(strict=True, max_length=300)] = ''
    tlp: TLP = 'CLEAR'
    kind: Literal['source'] = 'source'


Evidence = Annotated[
    ReportTagEvidence
    | ReportReferenceEvidence
    | CatalogMappingEvidence
    | TechniqueReferenceEvidence
    | SoftwareRelationshipEvidence
    | SourceEvidence,
    Field(discriminator='kind'),
]


@dataclass(frozen=True, slots=True, config=_CONFIG)
class PlannedHunt:
    id: Identifier
    title: Annotated[str, Field(strict=True, min_length=1, max_length=120)]
    hypotheses: Annotated[tuple[Hypothesis, ...], Field(min_length=1, max_length=16)]
    data_requirements: Annotated[tuple[DataRequirement, ...], Field(max_length=32)] = ()
    detections: Annotated[tuple[DetectionExample, ...], Field(max_length=4)] = ()
    success_criteria: Annotated[tuple[Criterion, ...], Field(max_length=16)] = ()
    null_criteria: Annotated[tuple[Criterion, ...], Field(max_length=16)] = ()
    pivots: Annotated[tuple[Pivot, ...], Field(max_length=32)] = ()
    guardrails: Annotated[tuple[Guardrail, ...], Field(max_length=32)] = ()
    evidence: Annotated[tuple[Evidence, ...], Field(max_length=512)] = ()
    technique_ids: TechniqueIds = ()
    template_id: Annotated[str, Field(strict=True, max_length=160)] = ''
    readiness: Literal['unverified_planning'] = 'unverified_planning'
    steps: Annotated[tuple[Text, ...], Field(max_length=32)] = ()
    selection_notes: Annotated[tuple[Text, ...], Field(max_length=80)] = ()
    effort: HuntEffort | None = None
    telemetry_family: Annotated[str, Field(strict=True, max_length=80)] = ''
    template_matches: Annotated[tuple[TemplateMatch, ...], Field(max_length=512)] = ()

    def __post_init__(self) -> None:
        """Evidence references are local to this hunt and never imply a verification event."""
        evidence_ids = {item.id for item in self.evidence}
        if len(evidence_ids) != len(self.evidence):
            raise ValueError('Evidence IDs must be unique within a hunt')
        if len({item.id for item in self.detections}) != len(self.detections):
            raise ValueError('Detection IDs must be unique within a hunt')
        if self.detections and not self.template_id:
            raise ValueError('A query example requires an explicit static template identity')
        linked: tuple[Hypothesis | DataRequirement | DetectionExample | Pivot | Guardrail, ...] = (
            *self.hypotheses,
            *self.data_requirements,
            *self.detections,
            *self.pivots,
            *self.guardrails,
        )
        if any(not set(item.evidence_ids) <= evidence_ids for item in linked):
            raise ValueError('A hunt references evidence outside its own evidence list')
        selected = set(self.technique_ids)
        if len(selected) != len(self.technique_ids):
            raise ValueError('A hunt technique list must not contain duplicates')
        if self.template_matches:
            if not self.template_id or not self.telemetry_family:
                raise ValueError('Template matches require a template and telemetry family')
            if {match.technique_id for match in self.template_matches} != selected:
                raise ValueError('Template matches must describe the selected subject techniques')
            identities = [
                (match.technique_id, match.template_technique_id) for match in self.template_matches
            ]
            if len(identities) != len(set(identities)):
                raise ValueError('Template match relationships must be unique')
        technique_links: tuple[Hypothesis | DetectionExample, ...] = (*self.hypotheses, *self.detections)
        if any(not set(item.technique_ids) <= selected for item in technique_links):
            raise ValueError('A hypothesis or example references an unselected hunt technique')
        if any(
            item.technique_id not in selected
            for item in self.evidence
            if not isinstance(item, (SourceEvidence, ReportReferenceEvidence))
        ):
            raise ValueError('Evidence references an unselected hunt technique')


def hunt_narrative_characters(hunts: tuple[PlannedHunt, ...]) -> int:
    """Count typed prose under the shared 40,000-character budget, without counting query code."""
    total = 0
    for hunt in hunts:
        lines = (
            *effort_lines(hunt.effort),
            *(item.statement for item in hunt.hypotheses),
            *(item.description for item in hunt.data_requirements),
            *hunt.steps,
            *hunt.selection_notes,
            *(item.statement for item in (*hunt.success_criteria, *hunt.null_criteria)),
            *(item.description for item in hunt.pivots),
            *(item.statement for item in hunt.guardrails),
        )
        total += sum(len(line) for line in lines if line not in GENERATED_NOTICES)
    return total
