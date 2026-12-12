"""Self-contained template selection facts; rendering never consults a live catalog."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import ConfigDict, Field
from pydantic.dataclasses import dataclass

_Technique = Annotated[str, Field(strict=True, pattern=r'^T[0-9]{4}(?:\.[0-9]{3})?$')]
_Component = Annotated[str, Field(strict=True, pattern=r'^DC[0-9]{4}$')]
_Detection = Annotated[str, Field(strict=True, pattern=r'^DET[0-9]{4}$')]
MatchRelation = Literal['exact', 'parent', 'subtechnique']


@dataclass(frozen=True, slots=True, config=ConfigDict(extra='forbid'))
class TemplateMatch:
    """The subject's actual method and a separate template method, with pinned detection witnesses."""

    technique_id: _Technique
    template_technique_id: _Technique
    relation: MatchRelation
    component_ids: Annotated[tuple[_Component, ...], Field(min_length=1, max_length=16)]
    detection_ids: Annotated[tuple[_Detection, ...], Field(min_length=1, max_length=64)]
    attack_version: Annotated[str, Field(strict=True, min_length=1, max_length=20)]
    attack_source_sha256: Annotated[str, Field(strict=True, pattern=r'^[0-9a-f]{64}$')]

    def __post_init__(self) -> None:
        subject, template = self.technique_id, self.template_technique_id
        valid = {
            'exact': subject == template,
            'parent': '.' not in subject and template.startswith(subject + '.'),
            'subtechnique': '.' not in template and subject.startswith(template + '.'),
        }
        if not valid[self.relation]:
            raise ValueError('Template match relation must describe the supplied technique IDs')
        for values in (self.component_ids, self.detection_ids):
            if len(values) != len(set(values)):
                raise ValueError('Template match witnesses must be unique')


def match_notes(matches: tuple[TemplateMatch, ...], telemetry_family: str) -> tuple[str, ...]:
    """Explain supplied matches without turning a parent inference into subject attribution."""
    lines = [f'Telemetry family: {telemetry_family.replace("-", " ")}.']
    exact = tuple(dict.fromkeys(match.technique_id for match in matches if match.relation == 'exact'))
    if exact:
        lines.append('Exact technique matches: ' + ', '.join(exact))
    for match in matches:
        if match.relation != 'exact':
            label = 'Parent match' if match.relation == 'parent' else 'Sub-technique match'
            lines.append(
                f'{label}: subject {match.technique_id}; template {match.template_technique_id}. '
                'This is a planning inference, not a new method attributed to the subject.'
            )
        lines.append(
            f'Match basis for {match.technique_id}: {", ".join(match.component_ids)} in '
            f'{", ".join(match.detection_ids)} (ATT&CK {match.attack_version}).'
        )
    return tuple(lines)
