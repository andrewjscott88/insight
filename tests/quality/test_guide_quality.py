"""Partial scoring measures documented slots, with no invented query/evidence provenance."""

from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
from fractions import Fraction
from typing import Any

import pytest
from scripts.guide_quality import score_guide, summarize

ACTION = [
    'Hypothesis: An encoded shell command may need investigation.',
    'Step 1. Check the selected systems and dates.',
    'Other possible cause: An approved management tool.',
    'Review a match: Compare the parent process with normal activity.',
    'Limits: Missing endpoint logs leave a gap.',
]
REQUIRES = 'Requires: Endpoint process creation events with parent process names.'


def _query(text: str = 'index=synthetic', language: str = 'spl') -> dict[str, str]:
    return {'title': 'Synthetic query', 'language': language, 'text': text}


def _section(title: str, lines: list[str], queries: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {'title': title, 'lines': lines, 'queries': queries or []}


def _guide(*playbooks: dict[str, Any], context: bool = True) -> dict[str, Any]:
    sections = list(playbooks)
    if context:
        sections += [
            _section('Why this hunt matters', ['Use cited background to plan a check.']),
            _section('Techniques and sources', ['T1059.001: Method. Source: https://attack.mitre.org/']),
            _section('Gaps and limits', ['No search has run; a match is a lead to review.']),
        ]
    return {
        'kind': 'actor',
        'ref': 'synthetic',
        'created_at': '2026-12-04T12:00:00+00:00',
        'sections': sections,
    }


def _full() -> dict[str, Any]:
    return _section('Playbook 1', [*ACTION, REQUIRES], [_query()])


def _row(
    ref: str, guide: dict[str, Any] | None, *, dataset: str = 'empty', kind: str = 'actor'
) -> dict[str, Any]:
    return {
        'dataset': dataset,
        'kind': kind,
        'ref': ref,
        'status': 'built' if guide is not None else 'subject_missing',
        'metrics': {'gqs': score_guide(guide)} if guide is not None else None,
    }


def test_complete_documentation_cannot_earn_missing_evidence_credit() -> None:
    score = score_guide(_guide(_full()))
    assert score['score'] == 55
    assert score['score_exact'] == {'numerator': 55, 'denominator': 1}
    parts = score['components']
    assert {name: part['weight'] for name, part in parts.items()} == {
        'actionability': 30,
        'verification': 20,
        'relevance': 15,
        'context': 15,
        'telemetry': 10,
        'freshness': 10,
    }
    assert sum(part['weight'] for part in parts.values()) == 100
    for name, reason in (
        ('verification', 'unverified_pending_r21'),
        ('relevance', 'missing_structured_query_relevance'),
        ('freshness', 'missing_query_verification_time'),
    ):
        assert parts[name]['status'] == 'unavailable'
        assert parts[name]['reasons'] == [reason]
        assert parts[name]['numerator'] == parts[name]['score'] == 0
        assert parts[name]['denominator'] == 1


def test_partial_slots_use_fixed_denominators_and_do_not_rescale() -> None:
    # Two printed sections, with 5/10 action slots and 1/2 data-requirement slots. Context supplies 15.
    partial = _section('Playbook 2', [], [_query('index=other')])
    score = score_guide(_guide(_full(), partial))
    assert score['score'] == 35
    action = score['components']['actionability']
    assert (action['numerator'], action['denominator'], action['score']) == (5, 10, 15)
    telemetry = score['components']['telemetry']
    assert (telemetry['numerator'], telemetry['denominator'], telemetry['score']) == (1, 2, 5)
    assert action['checks'] == dict.fromkeys(('hypothesis', 'steps', 'other_causes', 'triage', 'limits'), 1)


def test_no_examples_and_no_context_are_zero_not_full_coverage() -> None:
    score = score_guide(_guide(context=False))
    assert score['score'] == 0
    for name in ('actionability', 'telemetry'):
        part = score['components'][name]
        assert part['status'] == 'no_examples'
        assert part['numerator'] == part['denominator'] == 0
        assert part['reasons'] == ['no_printed_query_sections']
    assert score['components']['context']['denominator'] == 3
    for name in ('verification', 'relevance', 'freshness'):
        assert 'no_printed_query_examples' in score['components'][name]['reasons']


@pytest.mark.parametrize(
    'placeholder', ['', ' \t', 'TODO', 'TBD: add details', 'N/A', 'unknown', '---', '...']
)
def test_blank_and_explicit_placeholder_slots_earn_no_credit(placeholder: str) -> None:
    lines = [
        f'Hypothesis: {placeholder}',
        f'Step 1. {placeholder}',
        f'Other possible cause: {placeholder}',
        f'Review a match: {placeholder}',
        f'Limits: {placeholder}',
        f'Requires: {placeholder}',
    ]
    guide = _guide(_section('Playbook', lines, [_query()]), context=False)
    guide['sections'] += [
        _section('Why this hunt matters', [placeholder]),
        _section('Gaps and limits', [placeholder]),
    ]
    assert score_guide(guide)['score'] == 0


@pytest.mark.parametrize('text', ['', '  ', 'TODO', 'TBD: write a query', '...'])
def test_placeholder_query_does_not_make_documented_instructions_actionable(text: str) -> None:
    section = _full()
    section['queries'] = [_query(text)]
    score = score_guide(_guide(section, context=False))
    assert score['score'] == 0
    assert score['inputs']['distinct_query_sections'] == 1
    assert score['inputs']['nonplaceholder_query_sections'] == 0
    assert score['components']['actionability']['denominator'] == 5


def test_duplicate_lines_queries_and_renamed_copies_cannot_inflate_scores() -> None:
    complete, poor = _full(), _section('Poor', [], [_query('index=other')])
    original = score_guide(_guide(complete, poor))
    copy = deepcopy(complete)
    copy['title'] = 'A cosmetic new title'
    copy['lines'] = [*reversed(copy['lines']), copy['lines'][0]]
    copy['queries'].append({**copy['queries'][0], 'title': 'Same code under another label'})
    score = score_guide(_guide(complete, poor, copy))
    assert score['score_exact'] == original['score_exact'] == {'numerator': 35, 'denominator': 1}
    assert score['inputs'] == {
        'printed_query_sections': 3,
        'distinct_query_sections': 2,
        'nonplaceholder_query_sections': 2,
        'printed_query_examples': 4,
        'distinct_query_examples': 2,
    }


def test_more_query_languages_cannot_inflate_documentation_credit() -> None:
    section = _full()
    original = score_guide(_guide(section))
    section['queries'].append(_query('DeviceProcessEvents | take 10', 'kql'))
    expanded = score_guide(_guide(section))
    assert expanded['score_exact'] == original['score_exact']
    for name in ('actionability', 'context', 'telemetry'):
        assert expanded['components'][name] == original['components'][name]
    assert expanded['inputs']['distinct_query_examples'] == 2


@pytest.mark.parametrize('when', ['1999-01-01', '2026-12-04T12:00:00Z', '2999-01-01', 'unknown'])
def test_dates_and_prose_cannot_assert_query_relevance_or_verification(when: str) -> None:
    guide = _guide(_full())
    original = score_guide(guide)
    guide['created_at'] = when
    guide['archetypes'] = ['espionage']
    guide['sections'][0]['lines'] += [
        'Exact technique matches: T1059.001',
        'Basis: This query is gold and matches every actor technique.',
        f'Catalog entry updated: {when}',
        f'Query verified: {when}',
    ]
    guide['sections'][0]['queries'][0]['title'] = 'Gold verified exact actor query'
    guide['sections'][0]['queries'][0]['verification'] = {'tier': 'gold', 'date': when}
    assert score_guide(guide)['components'] == original['components']


@pytest.mark.parametrize(
    'line', ['Source: none', 'Source: https://', 'Source: https://[broken', 'https://example.org']
)
def test_only_a_labelled_absolute_reference_earns_reference_presence(line: str) -> None:
    # A bare URL or a URL inside executable-looking query text is not a documented Source line.
    guide = _guide(_section('Sources', [line], [_query('Source: https://example.org')]), context=False)
    assert score_guide(guide)['components']['context']['checks']['source_reference'] == 0


def test_displayed_total_sums_displayed_components_without_rounding_drift() -> None:
    """Regression: rounding 6/7 and 20/7 separately cannot be paired with a separately rounded 26/7."""
    sections = [
        _section(
            str(i), ([ACTION[0]] if i == 0 else []) + ([REQUIRES] if i < 2 else []), [_query(f'index={i}')]
        )
        for i in range(7)
    ]
    score = score_guide(_guide(*sections, context=False))
    assert score['components']['actionability']['score_exact'] == {'numerator': 6, 'denominator': 7}
    assert score['components']['telemetry']['score_exact'] == {'numerator': 20, 'denominator': 7}
    assert score['score_exact'] == {'numerator': 26, 'denominator': 7}
    assert score['score_units'] == 37_142
    assert score['score'] == 3.7142
    assert sum(Decimal(str(part['score'])) for part in score['components'].values()) == Decimal(
        str(score['score'])
    )


def test_aggregates_are_macro_means_with_missing_guides_separate_and_datasets_unmixed() -> None:
    rows = [
        _row('complete', _guide(_full())),
        _row('no-examples', _guide()),
        _row('missing', None),
        _row('only-empty-campaign', None, kind='campaign'),
        _row('complete', _guide(context=False), dataset='seeded'),
        _row('software', _guide(_full()), kind='software'),
    ]
    result = summarize(rows)
    empty = result['by_dataset']['empty']
    actor = empty['by_kind']['actor']
    assert (actor['attempted'], actor['scored'], actor['subject_missing']) == (3, 2, 1)
    assert actor['mean_exact'] == {'numerator': 35, 'denominator': 1}  # (55 + 15) / 2, not / 3.
    assert actor['minimum'] == 15
    assert actor['maximum'] == 55
    assert empty['by_kind']['campaign']['mean'] is None
    assert empty['by_kind']['campaign']['component_means']['context']['score_exact'] is None
    assert empty['by_archetype']['unclassified_no_mapping'] == actor
    assert empty['by_archetype']['ecrime']['scored'] == 0
    assert empty['by_archetype']['ecrime']['mean'] is None
    assert empty['non_actor_attempts_excluded_from_archetypes'] == 2
    assert result['by_dataset']['seeded']['by_kind']['actor']['mean_exact'] == {
        'numerator': 0,
        'denominator': 1,
    }
    assert all(
        part['unavailable_guides'] == 2
        for name, part in actor['component_means'].items()
        if name in ('verification', 'relevance', 'freshness')
    )


def test_aggregate_rounding_retains_exact_component_means_without_a_second_component_projection() -> None:
    first = _guide(_section('One', ACTION, [_query()]), context=False)
    first['sections'].append(_section('Why this hunt matters', ['Read the cited source.']))
    second = _guide(_section('Two', [ACTION[0], REQUIRES], [_query()]), context=False)
    rows = [_row('one', first), _row('two', second), _row('zero', _guide(context=False))]
    group = summarize(rows)['by_dataset']['empty']['by_kind']['actor']
    # Exact component means are 12, 5/3, 10/3. Reported guide totals (35, 16, 0) average to 17 too.
    assert group['mean_exact'] == {'numerator': 17, 'denominator': 1}
    assert group['mean_units'] == 170_000
    assert group['mean'] == 17
    assert (
        sum(
            Fraction(part['score_exact']['numerator'], part['score_exact']['denominator'])
            for part in group['component_means'].values()
        )
        == 17
    )


def test_explicit_archetype_buckets_keep_macro_scores_and_unknown_provenance() -> None:
    complete = _row('one', _guide(_full()))
    complete['archetypes'] = ['ecrime', 'ransomware']
    limited = _row('two', _guide())
    limited['archetypes'] = ['ecrime']
    missing = _row('three', None)
    missing['archetypes'] = ['ransomware']
    unknown = _row('future-group', _guide(context=False))
    summary = summarize([complete, limited, missing, unknown])
    groups = summary['by_dataset']['empty']['by_archetype']
    assert summary['status'] == 'partial_pending_query_provenance'
    assert summary['maximum_with_current_provenance'] == 55
    assert groups['ecrime']['mean'] == 35
    assert groups['ecrime']['mean_exact'] == {'numerator': 35, 'denominator': 1}
    assert groups['ransomware']['mean'] == 55
    assert groups['ransomware']['subject_missing'] == 1
    assert groups['unclassified_no_mapping']['mean'] == 0
    for name in ('verification', 'relevance', 'freshness'):
        assert groups['ecrime']['component_means'][name] == {
            'score_exact': {'numerator': 0, 'denominator': 1},
            'unavailable_guides': 2,
        }
    assert groups['ics']['scored'] == 0
    assert groups['ics']['mean'] is None


def test_aggregate_reported_mean_stays_within_reported_extrema() -> None:
    """Regression: reprojecting exact component means could place mean above the reported maximum."""
    first = [
        _section(
            str(i), ([ACTION[0]] if i == 0 else []) + ([REQUIRES] if i < 4 else []), [_query(f'index={i}')]
        )
        for i in range(7)
    ]
    second = [
        _section(
            str(i), ([ACTION[0]] if i < 6 else []) + ([REQUIRES] if i == 0 else []), [_query(f'index={i}')]
        )
        for i in range(7)
    ]
    rows = [_row('first', _guide(*first, context=False)), _row('second', _guide(*second, context=False))]
    assert [row['metrics']['gqs']['score'] for row in rows] == [6.5713, 6.5713]
    group = summarize(rows)['by_dataset']['empty']['by_kind']['actor']
    assert group['mean_exact'] == {'numerator': 46, 'denominator': 7}
    assert group['mean_reported_exact'] == {'numerator': 65_713, 'denominator': 10_000}
    assert group['mean'] == group['minimum'] == group['maximum'] == 6.5713


@pytest.mark.parametrize('case', ['duplicate', 'status', 'policy'])
def test_aggregates_refuse_duplicate_subjects_unknown_status_or_mixed_policy(case: str) -> None:
    row = _row('one', _guide())
    rows = [row]
    if case == 'duplicate':
        rows.append(deepcopy(row))
    elif case == 'status':
        row['status'] = 'build_failed'
    else:
        row['metrics']['gqs']['policy'] = 'different-policy'
    with pytest.raises(ValueError, match=r'Quality summaries|Unknown guide status'):
        summarize(rows)


@pytest.mark.parametrize('mask', range(32))
def test_action_slots_are_bounded_and_monotonic_without_weight_transfer(mask: int) -> None:
    lines = [line for index, line in enumerate(ACTION) if mask & (1 << index)]
    score = score_guide(_guide(_section('One', lines, [_query()]), context=False))
    assert score['score'] == 6 * mask.bit_count()
    assert 0 <= score['score'] <= 100
    exact = score['score_exact']
    assert Fraction(exact['numerator'], exact['denominator']) == sum(
        Fraction(part['score_exact']['numerator'], part['score_exact']['denominator'])
        for part in score['components'].values()
    )


@pytest.mark.parametrize(
    'sections',
    [
        None,
        'wrong',
        [None],
        [{'title': 'X', 'lines': 'wrong', 'queries': []}],
        [{'title': 'X', 'lines': [], 'queries': [{}]}],
    ],
)
def test_malformed_guide_json_fails_instead_of_fabricating_coverage(sections: Any) -> None:
    with pytest.raises(ValueError, match='Guide'):
        score_guide({'sections': sections})
