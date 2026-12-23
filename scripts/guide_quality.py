"""Policy ``guide-quality-documentation-1``: documentation-coverage scoring of hunt-guide sections.

The census now scores with ``guide-quality-evidence-2`` (``scripts/guide_quality_evidence.py``, ADR 0088),
which reuses this module's actionability, context and telemetry components and shared arithmetic. This
policy is kept unchanged for comparison: it awards no verification, relevance or freshness credit, and its
historical reason codes (for example ``unverified_pending_r21``) describe that policy, not current R21 state.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from fractions import Fraction
from typing import Any, TypedDict
from urllib.parse import urlsplit

from insight.actor_archetypes import catalog
from scripts.guide_archetypes import buckets

POLICY = 'guide-quality-documentation-1'
DISPLAY_SCALE = 10_000
WEIGHTS = {
    'actionability': 30,
    'verification': 20,
    'relevance': 15,
    'context': 15,
    'telemetry': 10,
    'freshness': 10,
}
_ACTION_FIELDS = {
    'hypothesis': re.compile(r'^Hypothesis:\s*(.*)$'),
    'steps': re.compile(r'^Step [1-9][0-9]*\.\s*(.*)$'),
    'other_causes': re.compile(r'^Other possible cause:\s*(.*)$'),
    'triage': re.compile(r'^Review a match:\s*(.*)$'),
    'limits': re.compile(r'^Limits:\s*(.*)$'),
}
_REQUIRES = re.compile(r'^Requires:\s*(.*)$')
_SOURCE = re.compile(r'(?:^|\. )Source:\s+(https?://[^\s<>]+)')
_PLACEHOLDER = re.compile(r'^(?:todo|tbd|n/?a|none|unknown|not available|not documented)(?:\b|$)', re.I)


class Rational(TypedDict):
    numerator: int
    denominator: int


class Component(TypedDict):
    weight: int
    numerator: int
    denominator: int
    score: float
    score_units: int
    score_exact: Rational
    status: str
    reasons: list[str]
    checks: dict[str, int]


class QualityScore(TypedDict):
    policy: str
    status: str
    score: float
    score_units: int
    score_exact: Rational
    components: dict[str, Component]
    inputs: dict[str, int]


def _exact(value: Fraction) -> Rational:
    return {'numerator': value.numerator, 'denominator': value.denominator}


def _fraction(value: Rational) -> Fraction:
    return Fraction(value['numerator'], value['denominator'])


def _units(value: Fraction) -> int:
    return value.numerator * DISPLAY_SCALE // value.denominator


def _component(
    name: str,
    numerator: int,
    denominator: int,
    *,
    status: str = 'measured_documentation',
    reasons: Iterable[str] = (),
    checks: dict[str, int] | None = None,
) -> Component:
    # A zero denominator means no eligible examples, not complete coverage. Missing credit is not moved.
    points = Fraction(WEIGHTS[name] * numerator, denominator) if denominator else Fraction(0)
    return {
        'weight': WEIGHTS[name],
        'numerator': numerator,
        'denominator': denominator,
        'score': _units(points) / DISPLAY_SCALE,
        'score_units': _units(points),
        'score_exact': _exact(points),
        'status': status,
        'reasons': list(reasons),
        'checks': checks or {},
    }


def _sections(guide: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Read the existing JSON projection; reject malformed shapes instead of making up a measurement."""
    sections = guide.get('sections')
    if not isinstance(sections, (list, tuple)):
        raise ValueError('Guide JSON needs a sections array')
    found: list[Mapping[str, Any]] = []
    for section in sections:
        if not isinstance(section, dict) or not isinstance(section.get('title'), str):
            raise ValueError('Guide sections need a title')
        lines, queries = section.get('lines'), section.get('queries')
        if not isinstance(lines, (list, tuple)) or not all(isinstance(line, str) for line in lines):
            raise ValueError('Guide section lines must be strings')
        if not isinstance(queries, (list, tuple)) or not all(
            isinstance(query, dict)
            and all(isinstance(query.get(key), str) for key in ('title', 'language', 'text'))
            for query in queries
        ):
            raise ValueError('Guide query examples need title, language and text strings')
        found.append(section)
    return found


def _content(value: str) -> bool:
    """Empty/punctuation-only text and explicit placeholder markers earn no presence credit."""
    text = value.strip()
    return any(character.isalnum() for character in text) and not _PLACEHOLDER.match(text)


def _field(lines: Iterable[str], pattern: re.Pattern[str]) -> bool:
    return any((match := pattern.match(' '.join(line.split()))) and _content(match[1]) for line in lines)


def _source(line: str) -> bool:
    for match in _SOURCE.finditer(' '.join(line.split())):
        try:
            if urlsplit(match[1].rstrip('.,;)')).hostname:
                return True
        except ValueError:
            continue
    return False


def _queries(section: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    # Exact query text is never whitespace-normalized: indentation and literals can be significant.
    return tuple(sorted({(query['language'], query['text']) for query in section['queries']}))


def _distinct_playbooks(sections: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    unique: dict[tuple[tuple[str, ...], tuple[tuple[str, str], ...]], Mapping[str, Any]] = {}
    for section in sections:
        if section['queries']:
            # Cosmetic title, duplicate lines, their order and repeated query blocks cannot create a new unit.
            key = (tuple(sorted({' '.join(line.split()) for line in section['lines']})), _queries(section))
            unique.setdefault(key, section)
    return list(unique.values())


def score_guide(guide: Mapping[str, Any]) -> QualityScore:
    """Score documented slots in guide JSON, never interpreting query or publisher prose as evidence.

    A printed query-bearing section is one actionability/telemetry unit; extra language examples in
    that section cannot earn extra credit. Numbered steps need text but are not judged for correctness.
    """
    sections = _sections(guide)
    playbooks = _distinct_playbooks(sections)
    count = len(playbooks)
    examples = len({query for section in playbooks for query in _queries(section)})
    usable = [
        section
        for section in playbooks
        if any(_content(query['text']) and _content(query['language']) for query in section['queries'])
    ]
    action = {
        name: sum(_field(section['lines'], pattern) for section in usable)
        for name, pattern in _ACTION_FIELDS.items()
    }
    context = {
        'rationale': int(
            any(
                section['title'] == 'Why this hunt matters'
                and any(_content(line) for line in section['lines'])
                for section in sections
            )
        ),
        'source_reference': int(any(_source(line) for section in sections for line in section['lines'])),
        'limits': int(
            any(
                section['title'] == 'Gaps and limits' and any(_content(line) for line in section['lines'])
                for section in sections
            )
        ),
    }
    requirements = sum(_field(section['lines'], _REQUIRES) for section in usable)
    absent = ['no_printed_query_sections'] if not count else []
    components = {
        'actionability': _component(
            'actionability',
            sum(action.values()),
            len(_ACTION_FIELDS) * count,
            status='measured_documentation' if count else 'no_examples',
            reasons=absent + [f'missing_{name}' for name, present in action.items() if present < count],
            checks=action,
        ),
        'context': _component(
            'context',
            sum(context.values()),
            len(context),
            reasons=[f'missing_{name}' for name, present in context.items() if not present],
            checks=context,
        ),
        'telemetry': _component(
            'telemetry',
            requirements,
            count,
            status='measured_documentation' if count else 'no_examples',
            reasons=absent + (['missing_requirements'] if requirements < count else []),
            checks={'requirements': requirements},
        ),
    }
    # The current DTO has only query title/language/text. In particular, "Exact technique matches",
    # "Basis", "silver", "gold" and any date in prose are not structured, query-bound provenance.
    for name, reason in (
        ('verification', 'unverified_pending_r21'),
        ('relevance', 'missing_structured_query_relevance'),
        ('freshness', 'missing_query_verification_time'),
    ):
        components[name] = _component(
            name,
            0,
            examples,
            status='unavailable',
            reasons=[reason, *(['no_printed_query_examples'] if not examples else [])],
        )
    total = sum((_fraction(component['score_exact']) for component in components.values()), Fraction(0))
    units = sum(component['score_units'] for component in components.values())
    return {
        'policy': POLICY,
        'status': 'partial_provenance_unavailable',
        'score': units / DISPLAY_SCALE,
        'score_units': units,
        'score_exact': _exact(total),
        'components': components,
        'inputs': {
            'printed_query_sections': sum(bool(section['queries']) for section in sections),
            'distinct_query_sections': count,
            'nonplaceholder_query_sections': len(usable),
            'printed_query_examples': sum(len(section['queries']) for section in sections),
            'distinct_query_examples': examples,
        },
    }


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [row['metrics']['gqs'] for row in rows if row['status'] == 'built']
    values = [_fraction(score['score_exact']) for score in scored]
    mean = sum(values, Fraction(0)) / len(values) if values else None
    reported = (
        Fraction(sum(score['score_units'] for score in scored), DISPLAY_SCALE * len(scored))
        if scored
        else None
    )
    component_means = {
        name: sum((_fraction(score['components'][name]['score_exact']) for score in scored), Fraction(0))
        / len(scored)
        if scored
        else None
        for name in WEIGHTS
    }
    units = _units(reported) if reported is not None else None
    return {
        'attempted': len(rows),
        'scored': len(scored),
        'subject_missing': sum(row['status'] == 'subject_missing' for row in rows),
        'mean': units / DISPLAY_SCALE if units is not None else None,
        'mean_units': units,
        'mean_reported_exact': _exact(reported) if reported is not None else None,
        'mean_exact': _exact(mean) if mean is not None else None,
        'minimum': min(score['score'] for score in scored) if scored else None,
        'maximum': max(score['score'] for score in scored) if scored else None,
        'minimum_exact': _exact(min(values)) if values else None,
        'maximum_exact': _exact(max(values)) if values else None,
        'component_means': {
            name: {
                'score_exact': _exact(value) if value is not None else None,
                'unavailable_guides': sum(
                    score['components'][name]['status'] == 'unavailable' for score in scored
                ),
            }
            for name, value in component_means.items()
        },
    }


def summarize(
    rows: list[dict[str, Any]],
    *,
    policy: str = POLICY,
    status: str = 'partial_pending_query_provenance',
    maximum: int = 55,
) -> dict[str, Any]:
    """Equal weight per built guide within a dataset/kind; missing subjects are never zero-score guides.

    Defaults keep the documentation-1 summary; the evidence-2 census passes its own policy and maximum.
    """
    identities = set()
    for row in rows:
        identity = (row['dataset'], row['kind'], row['ref'])
        if identity in identities:
            raise ValueError('Quality summaries need unique dataset/kind/subject rows')
        identities.add(identity)
        if row['status'] not in ('built', 'subject_missing'):
            raise ValueError('Unknown guide status cannot enter a quality summary')
        if row['status'] == 'built' and row['metrics']['gqs']['policy'] != policy:
            raise ValueError('Quality summaries cannot mix scoring policies')
    datasets = sorted({row['dataset'] for row in rows})
    kinds = sorted({row['kind'] for row in rows})
    return {
        'policy': policy,
        'status': status,
        'weights': WEIGHTS.copy(),
        'display': {
            'units_per_point': DISPLAY_SCALE,
            'rounding': 'floor_each_component_then_sum',
            'aggregate_mean': 'floor_mean_of_reported_guide_totals',
        },
        'maximum_with_current_provenance': maximum,
        'archetype_status': 'curated_static_mapping_with_explicit_unknowns',
        'archetype_mapping_version': catalog().version,
        'archetype_membership': 'non-exclusive; one actor per explicit tag; bucket totals are not additive',
        'by_dataset': {
            dataset: {
                'by_kind': {
                    kind: _aggregate(
                        [row for row in rows if row['dataset'] == dataset and row['kind'] == kind]
                    )
                    for kind in kinds
                },
                'by_archetype': {tag: _aggregate(group) for tag, group in buckets(rows, dataset).items()},
                'non_actor_attempts_excluded_from_archetypes': sum(
                    row['dataset'] == dataset and row['kind'] != 'actor' for row in rows
                ),
            }
            for dataset in datasets
        },
    }
