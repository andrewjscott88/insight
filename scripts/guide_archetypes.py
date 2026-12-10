"""Non-exclusive actor buckets and pooled R01 measurements from explicit static labels (R05)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from insight.actor_archetypes import UNCLASSIFIED, catalog


def buckets(rows: list[dict[str, Any]], dataset: str) -> dict[str, list[dict[str, Any]]]:
    """Count an actor once per declared tag. Unknown mappings have their own explicit bucket."""
    known = catalog().definitions
    result: dict[str, list[dict[str, Any]]] = {tag: [] for tag in (*known, UNCLASSIFIED)}
    for row in rows:
        if row['dataset'] != dataset:
            continue
        tags = row.get('archetypes', [])
        if not isinstance(tags, list) or len(tags) > 3 or any(not isinstance(tag, str) for tag in tags):
            raise ValueError('Archetype measurements need a bounded list of explicit tags')
        if len(set(tags)) != len(tags) or any(tag not in known for tag in tags):
            raise ValueError('Archetype measurements need unique, defined tags')
        if row['kind'] != 'actor':
            if tags:
                raise ValueError('Only actor subjects can carry actor archetype tags')
            continue
        for tag in tags or [UNCLASSIFIED]:
            result[tag].append(row)
    return result


def _coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    built = [row['metrics'] for row in rows if row['status'] == 'built']
    languages: Counter[str] = Counter()
    for metrics in built:
        languages.update(metrics['query_examples_by_language'])
    return {
        'actor_ids': sorted(row['ref'] for row in rows),
        'attempted': len(rows),
        'built': len(built),
        'subject_missing': sum(row['status'] == 'subject_missing' for row in rows),
        'actors_with_playbooks': sum(metrics['playbooks'] > 0 for metrics in built),
        'playbooks': sum(metrics['playbooks'] for metrics in built),
        'query_examples': sum(metrics['query_examples'] for metrics in built),
        'query_examples_by_language': dict(sorted(languages.items())),
        'runnable_hunts_by_tier': {
            'status': 'unverified_pending_r21',
            'silver': None,
            'gold': None,
            'unrated_examples': sum(metrics['query_examples'] for metrics in built),
            'queries_executed': False,
        },
        'techniques': {
            key: sum(metrics['techniques'][key] for metrics in built)
            for key in ('available', 'shown', 'playbook_covered')
        },
        'log_sources': {
            key: sum(metrics['log_sources'][key] for metrics in built) for key in ('available', 'shown')
        },
        'references': {
            key: sum(metrics['references'][key] for metrics in built)
            for key in ('available', 'shown', 'additional_shown')
        },
        'description': {
            'available': sum(metrics['description']['available_characters'] > 0 for metrics in built),
            'complete_shown': sum(metrics['description']['complete_shown'] is True for metrics in built),
            'incomplete_shown': sum(metrics['description']['complete_shown'] is False for metrics in built),
            'not_applicable': sum(metrics['description']['complete_shown'] is None for metrics in built),
        },
    }


def summarize_coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Pool guide counts and actor/technique, actor/log and actor/reference pairs, never tag totals."""
    identities: set[tuple[str, str, str]] = set()
    for row in rows:
        identity = (row['dataset'], row['kind'], row['ref'])
        if identity in identities or row['status'] not in ('built', 'subject_missing'):
            raise ValueError('Archetype measurements need unique subjects and known build statuses')
        identities.add(identity)
    return {
        'mapping_version': catalog().version,
        'membership': 'non-exclusive; one actor per explicit tag; bucket totals are not additive',
        'coverage_weighting': 'pooled actor/item pairs; ratios need a nonzero available denominator',
        'by_dataset': {
            dataset: {
                'by_archetype': {tag: _coverage(group) for tag, group in buckets(rows, dataset).items()},
                'actor_attempts': sum(row['dataset'] == dataset and row['kind'] == 'actor' for row in rows),
                'non_actor_attempts_excluded': sum(
                    row['dataset'] == dataset and row['kind'] != 'actor' for row in rows
                ),
            }
            for dataset in sorted({row['dataset'] for row in rows})
        },
    }
