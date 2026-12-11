"""Structural contracts for authored Sigma drafts and synthetic expectations; never evaluate a rule."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal, Self

from pydantic import AfterValidator, Field, StrictStr, model_validator

from .hunt_template_schema import Key, RuleId, SourceUrl, Text, Title, _plain, _Record


def _date(value: str) -> str:
    date.fromisoformat(value)
    return value


FieldName = Annotated[StrictStr, Field(pattern=r'^[A-Z][A-Za-z0-9]{0,79}$')]
FieldMatcher = Annotated[
    StrictStr, Field(pattern=r'^[A-Z][A-Za-z0-9]{0,79}(?:\|(?:endswith|contains|re(?:\|i)?))?$')
]
FieldValue = Annotated[StrictStr, Field(min_length=1, max_length=1_000), AfterValidator(_plain)]
FilterValue = FieldValue | Annotated[tuple[FieldValue, ...], Field(min_length=1, max_length=16)]
Selection = Annotated[dict[FieldMatcher, FilterValue], Field(min_length=1, max_length=16)]
SelectionName = Annotated[
    StrictStr, Field(pattern=r'^(?:condition|selection_[a-z][a-z0-9_]*)$', max_length=80)
]
Tag = Annotated[StrictStr, Field(pattern=r'^attack\.(?:[a-z_]+|t[0-9]{4}(?:\.[0-9]{3})?)$', max_length=80)]
LogsourceName = Annotated[StrictStr, Field(pattern=r'^[a-z][a-z0-9_]*$', max_length=80)]


class SigmaLogsource(_Record):
    category: LogsourceName
    product: LogsourceName
    definition: Text


class SigmaDraft(_Record):
    """A closed subset of Sigma 2.1 suitable for the eight legacy Windows starter intents."""

    title: Title
    id: RuleId
    status: Literal['experimental']
    description: Text
    license: Literal['MIT']
    references: Annotated[tuple[SourceUrl, ...], Field(min_length=1, max_length=16)]
    author: Title
    date: Annotated[StrictStr, Field(pattern=r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$'), AfterValidator(_date)]
    tags: Annotated[tuple[Tag, ...], Field(min_length=1, max_length=16)]
    logsource: SigmaLogsource
    detection: Annotated[dict[SelectionName, Text | Selection], Field(min_length=2, max_length=17)]
    fields: Annotated[tuple[FieldName, ...], Field(min_length=1, max_length=16)]
    falsepositives: Annotated[tuple[Text, ...], Field(min_length=1, max_length=16)]
    level: Literal['informational']

    @model_validator(mode='after')
    def _condition_references(self) -> Self:
        condition = self.detection.get('condition')
        selectors = set(self.detection) - {'condition'}
        if not isinstance(condition, str):
            raise ValueError('Sigma draft must declare a string condition')
        tokens = condition.split(' or ')
        if set(tokens) != selectors or len(tokens) != len(set(tokens)):
            raise ValueError('Sigma draft condition must reference each declared selection exactly once')
        if any(not isinstance(self.detection[name], dict) for name in selectors):
            raise ValueError('Sigma draft selections must be field maps')
        if len(set(self.fields)) != len(self.fields) or len(set(self.tags)) != len(self.tags):
            raise ValueError('Sigma draft fields and tags must be unique')
        return self


class SyntheticCase(_Record):
    id: Key
    description: Text
    expected: Literal['candidate', 'no_candidate']
    event: Annotated[dict[FieldName, FieldValue], Field(min_length=1, max_length=16)]


class TemplateFixtures(_Record):
    format: Literal['insight-hunt-template-fixtures-1']
    template_id: Key
    sigma_rule_id: RuleId
    evaluation: Literal['not_run']
    limitations: Text
    cases: Annotated[tuple[SyntheticCase, ...], Field(min_length=2, max_length=32)]

    @model_validator(mode='after')
    def _case_identity_and_expectations(self) -> Self:
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError('Fixture case IDs must be unique')
        if {case.expected for case in self.cases} != {'candidate', 'no_candidate'}:
            raise ValueError('Fixture declarations need positive and negative expectations')
        return self


def source_schema() -> dict[str, Any]:
    return {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        '$id': 'urn:insight:hunt-template-sigma:1',
        **SigmaDraft.model_json_schema(),
    }


def fixture_schema() -> dict[str, Any]:
    return {
        '$schema': 'https://json-schema.org/draft/2020-12/schema',
        '$id': 'urn:insight:hunt-template-fixtures:1',
        **TemplateFixtures.model_json_schema(),
    }
