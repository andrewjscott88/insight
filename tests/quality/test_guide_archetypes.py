"""R05 pooled coverage counts: overlapping labels, explicit unknowns and separate populations."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest
from scripts.guide_archetypes import buckets, summarize_coverage


def _row(ref: str, tags: list[str], *, dataset: str = 'empty', missing: bool = False) -> dict[str, Any]:
    return {
        'dataset': dataset,
        'kind': 'actor',
        'ref': ref,
        'archetypes': tags,
        'status': 'subject_missing' if missing else 'built',
        'metrics': None
        if missing
        else {
            'playbooks': 1,
            'query_examples': 2,
            'query_examples_by_language': {'spl': 1, 'kql': 1},
            'techniques': {'available': 5, 'shown': 2, 'playbook_covered': 1},
            'log_sources': {'available': 4, 'shown': 2},
            'references': {'available': 10, 'shown': 3, 'additional_shown': 1},
            'description': {'available_characters': 30, 'complete_shown': False},
            'runnable_hunts_by_tier': _tiers(silver=1, planning=1, examples=2),
        },
    }


def _tiers(*, silver: int = 0, gold: int = 0, planning: int = 0, examples: int = 0) -> dict[str, Any]:
    return {
        'status': 'r21_effective_tier',
        'printed_hunts': silver + gold + planning,
        'template_hunts': silver + gold,
        'planning_only_hunts': planning,
        'silver': silver,
        'gold': gold,
        'silver_examples': examples if silver else 0,
        'gold_examples': examples if gold and not silver else 0,
        'silver_template_ids': ['run-key'] * silver,
        'gold_template_ids': ['scheduled-task'] * gold,
        'unrated_examples': 0,
        'queries_executed': False,
    }


def test_pooled_pairs_count_each_actor_once_per_tag_without_combining_datasets() -> None:
    first = _row('G9001', ['ecrime', 'ransomware'])
    second = _row('G9002', ['ecrime'])
    second['metrics'].update(playbooks=0, query_examples=0, query_examples_by_language={})
    second['metrics']['runnable_hunts_by_tier'] = _tiers(planning=1)
    second['metrics']['techniques'] = {'available': 20, 'shown': 0, 'playbook_covered': 0}
    second['metrics']['description'] = {'available_characters': 0, 'complete_shown': None}
    third = _row('G9003', ['ecrime'], missing=True)
    unknown = _row('G9999', [])
    seeded = _row('G9001', ['ecrime', 'ransomware'], dataset='seeded')
    non_actor = _row('telecommunications', [])
    non_actor['kind'] = 'industry'
    rows = [first, second, third, unknown, seeded, non_actor]
    before = deepcopy(rows)
    result = summarize_coverage(rows)
    assert rows == before
    empty = result['by_dataset']['empty']
    crime = empty['by_archetype']['ecrime']
    assert crime['actor_ids'] == ['G9001', 'G9002', 'G9003']
    assert (crime['attempted'], crime['built'], crime['subject_missing']) == (3, 2, 1)
    assert crime['actors_with_playbooks'] == crime['playbooks'] == 1
    assert crime['query_examples'] == 2
    assert crime['query_examples_by_language'] == {'kql': 1, 'spl': 1}
    # Pooled coverage is 1/25 actor-technique pairs, not the macro mean of 1/5 and 0/20.
    assert crime['techniques'] == {'available': 25, 'shown': 2, 'playbook_covered': 1}
    assert crime['log_sources'] == {'available': 8, 'shown': 4}
    assert crime['references'] == {'available': 20, 'shown': 6, 'additional_shown': 2}
    assert crime['description'] == {
        'available': 1,
        'complete_shown': 0,
        'incomplete_shown': 1,
        'not_applicable': 1,
    }
    # Printed hunts by current R21 tier, pooled over built guides; planning hunts carry no tier.
    assert crime['runnable_hunts_by_tier'] == {
        'status': 'r21_effective_tier',
        'guides': 2,
        'guides_with_tiered_hunts': 1,
        'printed_hunts': 3,
        'template_hunts': 1,
        'planning_only_hunts': 2,
        'silver': 1,
        'gold': 0,
        'silver_examples': 2,
        'gold_examples': 0,
        'unrated_examples': 0,
        'queries_executed': False,
    }
    assert empty['by_archetype']['ransomware']['actor_ids'] == ['G9001']
    assert empty['by_archetype']['unclassified_no_mapping']['actor_ids'] == ['G9999']
    assert empty['actor_attempts'] == 4
    assert empty['non_actor_attempts_excluded'] == 1
    assert sum(bucket['attempted'] for bucket in empty['by_archetype'].values()) == 5
    assert result['by_dataset']['seeded']['by_archetype']['ecrime']['techniques']['available'] == 5
    assert empty['by_archetype']['ics']['built'] == 0
    assert empty['by_archetype']['ics']['techniques'] == {'available': 0, 'shown': 0, 'playbook_covered': 0}


@pytest.mark.parametrize('tags', [['ecrime', 'ecrime'], ['guessed-apt'], None, 'ecrime', [1], ['ecrime'] * 4])
def test_ambiguous_or_invalid_membership_cannot_inflate_a_bucket(tags: Any) -> None:
    row = _row('G9001', [])
    row['archetypes'] = tags
    with pytest.raises(ValueError, match='Archetype measurements'):
        buckets([row], 'empty')


def test_non_actor_tags_are_rejected_and_absent_actor_mapping_stays_unknown() -> None:
    actor = _row('FIN7 name alone is insufficient', [])
    del actor['archetypes']
    assert buckets([actor], 'empty')['unclassified_no_mapping'] == [actor]
    industry = _row('telecommunications', ['edge-network'])
    industry['kind'] = 'industry'
    with pytest.raises(ValueError, match='Only actor'):
        buckets([industry], 'empty')


@pytest.mark.parametrize('case', ['duplicate', 'unknown_status'])
def test_duplicate_subjects_or_unknown_build_statuses_fail(case: str) -> None:
    row = _row('G9001', ['ecrime'])
    rows = [row, deepcopy(row)] if case == 'duplicate' else [row]
    if case == 'unknown_status':
        row['status'] = 'failed'
    with pytest.raises(ValueError, match='unique subjects and known build statuses'):
        summarize_coverage(rows)
