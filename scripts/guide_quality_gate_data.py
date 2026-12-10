"""Strict measurements for the partial R03 gate; no verified hunt metric is inferred."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from fractions import Fraction
from typing import Any

from tests.quality.fixture_db import FIXED_NOW, FIXTURE_VERSION, SAVED_KINDS

from scripts.guide_quality import POLICY, WEIGHTS

FORMAT = 'insight-guide-quality-baseline-1'
CENSUS_FORMAT = 'insight-guide-census-3'
DATASETS = ('empty', 'seeded')
KINDS = frozenset({'actor', 'software', 'theme', 'industry', *SAVED_KINDS})
UNAVAILABLE = {
    'verified_runnable_actor_share': 'unverified_pending_r21',
    'gold_share': 'unverified_pending_r21',
    'full_gqs': 'missing_structured_query_provenance',
}
_META = {'census_format', 'fixture', 'now', 'policy', 'catalog_sha256', 'archetypes_sha256'}
_HASH = re.compile(r'[a-f0-9]{64}')


def _finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError('Non-finite numbers cannot enter guide quality evidence')
    if isinstance(value, dict):
        for item in value.values():
            _finite(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _finite(item)


def _integer(value: Any, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError('Guide quality counts must be bounded non-negative integers')
    return value


def rational(value: Any, *, maximum: int = 100) -> Fraction:
    if not isinstance(value, dict) or set(value) != {'numerator', 'denominator'}:
        raise ValueError('A guide quality value needs an exact rational')
    result = Fraction(_integer(value['numerator']), _integer(value['denominator'], minimum=1))
    if result > maximum:
        raise ValueError('A guide quality value exceeds its permitted maximum')
    return result


def _exact(value: Fraction) -> dict[str, int]:
    return {'numerator': value.numerator, 'denominator': value.denominator}


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _score(metrics: Mapping[str, Any]) -> Fraction:
    score = metrics['gqs']
    if score['policy'] != POLICY or score['status'] != 'partial_provenance_unavailable':
        raise ValueError('Unknown or incompatible guide quality policy')
    components = score['components']
    if set(components) != set(WEIGHTS):
        raise ValueError('Every guide quality component must remain present')
    for name in ('actionability', 'context', 'telemetry'):
        component = components[name]
        expected_status = (
            'no_examples'
            if name != 'context' and _integer(component['denominator']) == 0
            else 'measured_documentation'
        )
        if component['status'] != expected_status:
            raise ValueError('Measured documentation component status differs from the reviewed policy')
    for name, reason in (
        ('verification', 'unverified_pending_r21'),
        ('relevance', 'missing_structured_query_relevance'),
        ('freshness', 'missing_query_verification_time'),
    ):
        component = components[name]
        if (
            component['status'] != 'unavailable'
            or reason not in component['reasons']
            or rational(component['score_exact']) != 0
            or _integer(component['numerator']) != 0
        ):
            raise ValueError('Unavailable provenance cannot become a measured zero or earn credit')
    total = Fraction(0)
    units = 0
    for name, component in components.items():
        if component['weight'] != WEIGHTS[name]:
            raise ValueError('Guide quality weights changed')
        numerator, denominator = _integer(component['numerator']), _integer(component['denominator'])
        if numerator > denominator:
            raise ValueError('Guide quality credit exceeds its available units')
        points = Fraction(WEIGHTS[name] * numerator, denominator) if denominator else Fraction(0)
        if rational(component['score_exact'], maximum=WEIGHTS[name]) != points:
            raise ValueError('Guide quality component arithmetic is inconsistent')
        part_units = points.numerator * 10_000 // points.denominator
        if _integer(component['score_units']) != part_units or component['score'] != part_units / 10_000:
            raise ValueError('Guide quality display arithmetic is inconsistent')
        total += points
        units += part_units
    if (
        rational(score['score_exact'], maximum=55) != total
        or _integer(score['score_units']) != units
        or score['score'] != units / 10_000
    ):
        raise ValueError('Guide quality total arithmetic is inconsistent')
    return total


def _tiers(metrics: Mapping[str, Any]) -> None:
    tiers = metrics['runnable_hunts_by_tier']
    if (
        set(tiers) != {'status', 'silver', 'gold', 'unrated_examples', 'queries_executed'}
        or tiers['status'] != 'unverified_pending_r21'
        or tiers['silver'] is not None
        or tiers['gold'] is not None
        or tiers['queries_executed'] is not False
        or _integer(tiers['unrated_examples']) != _integer(metrics['query_examples'])
    ):
        raise ValueError('Verified tier data must stay explicitly unavailable pending R21')
    if _integer(metrics['playbooks']) > _integer(metrics['query_examples']):
        raise ValueError('A printed playbook needs at least one query example')


def snapshot(
    census: Mapping[str, Any],
    expected_subjects: set[tuple[str, str]],
    goldens: Mapping[str, dict[str, Any]],
) -> dict[str, Any]:
    """Recompute means from every actual row; aggregate summaries are never the gate's authority."""
    _finite(census)
    if (
        census['format'] != CENSUS_FORMAT
        or census['fixture'] != FIXTURE_VERSION
        or census['now'] != FIXED_NOW.isoformat()
        or census['max_tlp'] != 'CLEAR'
        or census['scope']['network'] is not False
        or census['scope']['database'] != 'disposable-in-memory-sqlite'
    ):
        raise ValueError('Guide quality input format, clock or isolation differs from the reviewed fixture')
    if {kind for kind, _ in expected_subjects} != KINDS:
        raise ValueError('Guide quality needs the complete nine-kind subject population')
    rows = census['guides']
    expected = {(dataset, kind, ref) for dataset in DATASETS for kind, ref in expected_subjects}
    identities = [(row['dataset'], row['kind'], row['ref']) for row in rows]
    if len(identities) != len(set(identities)) or set(identities) != expected:
        raise ValueError('Guide quality rows must cover each expected subject and dataset exactly once')
    populations: dict[str, dict[str, Any]] = {}
    means: dict[str, dict[str, int] | None] = {}
    shares: dict[str, dict[str, int]] = {}
    for dataset in DATASETS:
        for kind in sorted(KINDS):
            group = [row for row in rows if row['dataset'] == dataset and row['kind'] == kind]
            values = []
            examples = 0
            for row in group:
                missing = dataset == 'empty' and kind in SAVED_KINDS
                if row['status'] != ('subject_missing' if missing else 'built'):
                    raise ValueError('An unexpected build or missing status cannot disappear from a mean')
                if missing:
                    if row['metrics'] is not None:
                        raise ValueError('A missing subject cannot have guide metrics')
                    continue
                if row['tlp'] != 'CLEAR':
                    raise ValueError('Guide quality fixtures must remain TLP:CLEAR')
                _tiers(row['metrics'])
                values.append(_score(row['metrics']))
                examples += int(row['metrics']['playbooks'] > 0)
            key = f'{dataset}/{kind}'
            populations[key] = {
                'attempted': len(group),
                'built': len(values),
                'subject_missing': len(group) - len(values),
                'subjects_sha256': digest(sorted(row['ref'] for row in group)),
            }
            means[key] = _exact(sum(values, Fraction(0)) / len(values)) if values else None
            if kind == 'actor':
                shares[dataset] = _exact(Fraction(examples, len(group)))
    result = {
        'format': FORMAT,
        'metadata': {
            'census_format': census['format'],
            'fixture': census['fixture'],
            'now': census['now'],
            'policy': POLICY,
            'catalog_sha256': census['catalog']['sha256'],
            'archetypes_sha256': census['catalog']['archetypes']['sha256'],
        },
        'populations': populations,
        'documentation_means': means,
        'unrated_actor_playbook_share': shares,
        'golden_playbooks': dict(goldens),
        'unavailable': UNAVAILABLE.copy(),
    }
    validate(result)
    return result


def validate(value: Mapping[str, Any]) -> None:
    """Reject malformed baselines, missing categories and incompatible unavailable metric states."""
    _finite(value)
    if (
        set(value)
        != {
            'format',
            'metadata',
            'populations',
            'documentation_means',
            'unrated_actor_playbook_share',
            'golden_playbooks',
            'unavailable',
        }
        or value['format'] != FORMAT
    ):
        raise ValueError('Unknown guide quality baseline format or fields')
    metadata = value['metadata']
    if set(metadata) != _META or (
        metadata['census_format'],
        metadata['fixture'],
        metadata['now'],
        metadata['policy'],
    ) != (CENSUS_FORMAT, FIXTURE_VERSION, FIXED_NOW.isoformat(), POLICY):
        raise ValueError('Incompatible guide quality baseline metadata')
    if any(
        not isinstance(metadata[key], str) or not _HASH.fullmatch(metadata[key])
        for key in ('catalog_sha256', 'archetypes_sha256')
    ):
        raise ValueError('Guide quality baseline needs exact input digests')
    keys = {f'{dataset}/{kind}' for dataset in DATASETS for kind in KINDS}
    if set(value['populations']) != keys or set(value['documentation_means']) != keys:
        raise ValueError('Guide quality baseline must retain both datasets and every kind')
    for key, population in value['populations'].items():
        if set(population) != {'attempted', 'built', 'subject_missing', 'subjects_sha256'}:
            raise ValueError('Guide quality population fields are incomplete')
        count = _integer(population['attempted'], minimum=1)
        built, missing = _integer(population['built']), _integer(population['subject_missing'])
        if (
            count != built + missing
            or not isinstance(population['subjects_sha256'], str)
            or not _HASH.fullmatch(population['subjects_sha256'])
        ):
            raise ValueError('Guide quality population counts or identity are invalid')
        expected_missing = key.startswith('empty/') and key.split('/')[1] in SAVED_KINDS
        if missing != (count if expected_missing else 0):
            raise ValueError('Guide quality baseline has an unexpected missing-subject state')
        mean = value['documentation_means'][key]
        if (mean is None) != (built == 0):
            raise ValueError('Only an empty built population may have an unavailable mean')
        if mean is not None:
            rational(mean, maximum=55)
    if set(value['unrated_actor_playbook_share']) != set(DATASETS):
        raise ValueError('Both datasets need their unrated actor playbook share')
    for share in value['unrated_actor_playbook_share'].values():
        rational(share, maximum=1)
    if value['unavailable'] != UNAVAILABLE:
        raise ValueError('Unavailable verified metrics must not be omitted or converted to zero')
    if not isinstance(value['golden_playbooks'], dict) or not value['golden_playbooks']:
        raise ValueError('Guide quality needs named golden cases, including empty cases')
    for name, playbooks in value['golden_playbooks'].items():
        if not isinstance(name, str) or not name or not isinstance(playbooks, dict):
            raise ValueError('Golden cases need unique names and playbook mappings')
        for key, playbook in playbooks.items():
            if not isinstance(key, str) or not key or set(playbook) != {'techniques', 'languages'}:
                raise ValueError('A golden playbook needs an identity and complete projection')
            for entries in playbook.values():
                if (
                    not isinstance(entries, list)
                    or not entries
                    or any(not isinstance(x, str) or not x for x in entries)
                ):
                    raise ValueError('Golden playbook entries must be nonempty strings')
                if len(entries) != len(set(entries)):
                    raise ValueError('Golden playbook entries must be unique')
