"""R02 evidence policy: query-bound verification, structured relevance and dated freshness (ADR 0088)."""

from __future__ import annotations

import hashlib
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime
from fractions import Fraction
from typing import Any

import pytest
from scripts import guide_quality_evidence as policy
from scripts.guide_quality import WEIGHTS, summarize
from scripts.guide_quality_evidence import (
    VerificationRecord,
    freshness_units,
    score_guide,
    verification_records,
)
from tests.quality.fixture_db import FIXED_NOW, fixture_db, isolated_catalog
from tests.quality.test_guide_census import _amber_report

from insight.hunt_events import GENESIS, VERIFIER, HuntEvent
from insight.hunt_queries import TEMPLATES
from insight.hunt_verify import evidence_sha256
from insight.services.hunt_guides import _guide_parts

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)
ACTION = [
    'Hypothesis: An encoded shell command may need investigation.',
    'Step 1. Check the selected systems and dates.',
    'Other possible cause: An approved management tool.',
    'Review a match: Compare the parent process with normal activity.',
    'Limits: Missing endpoint logs leave a gap.',
    'Requires: Endpoint process creation events with parent process names.',
]
QUERIES = {
    'alpha': ('kql', 'DeviceProcessEvents\n| where FileName =~ "alpha.exe"'),
    'bravo': ('spl', 'index=synthetic sourcetype=bravo'),
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode('ascii')).hexdigest()


def _hunt(
    template: str, *, relation: str = 'exact', evidence: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    language, text = QUERIES[template]
    technique = 'T1059.001' if template == 'alpha' else 'T1547.001'
    subject_technique = technique.split('.')[0] if relation == 'parent' else technique
    items = evidence if evidence is not None else [
        {'id': f'catalog:G9001:{subject_technique}', 'kind': 'catalog_mapping', 'subject_ref': 'G9001',
         'technique_id': subject_technique},
    ]  # fmt: skip
    return {
        'id': f'hunt-{template}',
        'title': f'Synthetic {template} hunt naming G9001 and {technique}',
        'template_id': template,
        'technique_ids': [subject_technique],
        'template_matches': [
            {'technique_id': subject_technique, 'template_technique_id': technique, 'relation': relation}
        ],
        'evidence': items,
        'detections': [
            {'id': f'{template}-{language}', 'language': language, 'text': text,
             'technique_ids': [subject_technique], 'evidence_ids': [item['id'] for item in items]},
        ],
    }  # fmt: skip


def _guide(*hunts: dict[str, Any], sections: bool = True) -> dict[str, Any]:
    playbooks = [
        {'title': f'Playbook {index}', 'lines': ACTION,
         'queries': [{'title': 'q', 'language': d['language'], 'text': d['text']}
                     for d in hunt['detections']]}
        for index, hunt in enumerate(hunts, start=1)
    ]  # fmt: skip
    context = [
        {'title': 'Why this hunt matters', 'lines': ['Use cited background to plan a check.'], 'queries': []},
        {'title': 'Sources', 'lines': ['T1059.001. Source: https://attack.mitre.org/'], 'queries': []},
        {'title': 'Gaps and limits', 'lines': ['A match is a lead to review.'], 'queries': []},
    ]
    return {
        'kind': 'actor',
        'ref': 'G9001',
        'sections': (playbooks if sections else []) + context,
        'hunts': list(hunts),
    }


def _record(template: str, tier: str = 'gold', verified_on: str | None = '2026-12-20') -> VerificationRecord:
    language, text = QUERIES[template]
    return VerificationRecord(template, tier, verified_on, frozenset({(language, _sha(text))}), None, 0)


RECORDS = {'alpha': _record('alpha'), 'bravo': _record('bravo', 'silver')}


def _part(score: dict[str, Any], name: str) -> tuple[int, int, float]:
    item = score['components'][name]
    return item['numerator'], item['denominator'], item['score']


# --------------------------------------------------------------------------- full credit and mixed tiers


def test_a_fully_supported_synthetic_guide_reaches_100() -> None:
    score = score_guide(_guide(_hunt('alpha')), now=NOW, records=RECORDS)
    assert score['score'] == 100
    assert score['score_exact'] == {'numerator': 100, 'denominator': 1}
    assert score['score_units'] == 100 * 10_000
    assert all(item['reasons'] == [] for item in score['components'].values())
    assert {name: item['weight'] for name, item in score['components'].items()} == WEIGHTS
    for name in ('verification', 'relevance', 'freshness'):
        assert score['components'][name]['basis'] == policy.BASIS[name]
        assert score['components'][name]['status'] == 'measured_evidence'


def test_mixed_gold_and_silver_hunts_earn_differentiated_credit() -> None:
    score = score_guide(_guide(_hunt('alpha'), _hunt('bravo')), now=NOW, records=RECORDS)
    assert _part(score, 'verification') == (3, 4, 15.0)  # gold 2 + silver 1 of 2 x 2 units
    assert score['components']['verification']['reasons'] == ['silver_half_credit_needs_gold_review']
    assert _part(score, 'relevance') == (4, 4, 15.0)
    assert _part(score, 'freshness') == (550, 550, 10.0)
    assert score['score'] == 95
    details = {item['template_id']: item for item in score['components']['verification']['details']}
    assert details['alpha']['verification'] == 'gold'
    assert details['bravo']['verification_units'] == 1


# --------------------------------------------------------------------------- verification evidence states


def _document(template: str, *, fixtures: bool = True, problems: bool = False) -> dict[str, Any]:
    language, text = QUERIES[template]
    return {
        'template_id': template,
        'queries': [{'language': language, 'sha256': _sha(text), 'problems': ['bad'] if problems else []}],
        'syntax_and_fields_pass': not problems,
        'fixtures_pass': fixtures,
    }


def _event(
    number: int, template: str, to_tier: str, recorded: str, document: dict[str, Any], **extra: Any
) -> HuntEvent:
    from_tier = extra.pop('from_tier', 'bronze')
    reviewer = to_tier == 'gold'
    return HuntEvent(
        format='insight-hunt-event-1', sequence=number, template_id=template,
        change=extra.pop('change', 'promote'), from_tier=from_tier, to_tier=to_tier,
        actor_type='reviewer' if reviewer else 'automated', actor='someone' if reviewer else VERIFIER,
        reason='Synthetic.', evidence_sha256=extra.pop('digest', evidence_sha256(document)),
        recorded=recorded,
        previous_sha256=GENESIS,
    )  # fmt: skip


def test_missing_bronze_stale_future_and_unsupported_evidence_earn_nothing() -> None:
    documents = {name: _document(name) for name in ('alpha', 'bravo')}
    cases = {
        'missing': ([], 'bronze'),
        'bronze': ([_event(1, 'alpha', 'silver', '2026-12-01', documents['alpha']),
                    _event(2, 'alpha', 'bronze', '2026-12-02', documents['alpha'], from_tier='silver',
                           change='demote')], 'bronze'),
        'stale': ([_event(1, 'alpha', 'silver', '2026-12-01', documents['alpha'], digest='0' * 64)],
                  'stale_evidence'),
        'future': ([_event(1, 'alpha', 'silver', '2026-12-30', documents['alpha'])],
                   'verification_after_measurement_date'),
    }  # fmt: skip
    for name, (log, reason) in cases.items():
        record = verification_records(NOW, log=log, documents=documents)['alpha']
        assert (record.tier, record.reason, record.verified_on) == ('bronze', reason, None), name
        score = score_guide(_guide(_hunt('alpha')), now=NOW, records={'alpha': record})
        assert _part(score, 'verification')[0] == 0
        assert _part(score, 'freshness')[0] == 0
        assert reason in score['components']['verification']['reasons']
        assert 'no_verification_credit' in score['components']['freshness']['reasons']
    unsupported = {**documents, 'alpha': _document('alpha', fixtures=False)}
    gold = [_event(1, 'alpha', 'gold', '2026-12-01', unsupported['alpha'], from_tier='silver')]
    record = verification_records(NOW, log=gold, documents=unsupported)['alpha']
    assert (record.tier, record.reason) == ('bronze', 'evidence_no_longer_supports_tier')


def test_gold_eligibility_alone_never_earns_gold_and_future_events_are_ignored() -> None:
    document = _document('alpha')  # passing fixtures: eligible for gold
    log = [
        _event(1, 'alpha', 'silver', '2026-12-10', document),
        _event(2, 'alpha', 'gold', '2026-12-30', document, from_tier='silver'),
    ]
    record = verification_records(NOW, log=log, documents={'alpha': document})['alpha']
    assert (record.tier, record.verified_on, record.future_events) == ('silver', '2026-12-10', 1)
    later = verification_records(datetime(2026, 12, 31, tzinfo=UTC), log=log, documents={'alpha': document})
    assert (later['alpha'].tier, later['alpha'].verified_on) == ('gold', '2026-12-30')


def test_verification_must_cover_the_exact_printed_queries() -> None:
    hunt = _hunt('alpha')
    hunt['detections'][0]['text'] += ' '  # one byte differs from the verified query
    score = score_guide(_guide(hunt), now=NOW, records=RECORDS)
    assert _part(score, 'verification')[0] == 0
    assert score['components']['verification']['reasons'] == ['printed_query_not_covered_by_evidence']
    assert _part(score, 'freshness')[0] == 0
    with_problem = verification_records(
        NOW,
        log=[_event(1, 'alpha', 'silver', '2026-12-01', _document('alpha', problems=True))],
        documents={'alpha': _document('alpha', problems=True)},
    )['alpha']
    assert with_problem.query_sha256 == frozenset()
    missing = score_guide(_guide(_hunt('alpha')), now=NOW, records={})
    assert missing['components']['verification']['reasons'] == ['missing_verification_record']


# --------------------------------------------------------------------------- relevance


@pytest.mark.parametrize(
    ('relation', 'evidence', 'units', 'note'),
    [
        ('exact', None, 2, 'direct_exact'),
        ('exact', [{'id': 'report:r1:T1059.001', 'kind': 'report_tag', 'technique_id': 'T1059.001'}], 2,
         'direct_exact'),
        ('exact', [{'id': 'catalog:G0001:T1059.001', 'kind': 'catalog_mapping', 'subject_ref': 'G0001',
                    'technique_id': 'T1059.001'}], 1, 'inferred_one_step'),
        ('exact', [{'id': 'software:S0001:T1059.001', 'kind': 'software_relationship', 'software_id': 'S0001',
                    'technique_id': 'T1059.001'}], 1, 'inferred_one_step'),
        ('parent', None, 1, 'inferred_one_step'),
        ('parent', [{'id': 'software:S0001:T1059', 'kind': 'software_relationship', 'software_id': 'S0001',
                     'technique_id': 'T1059'}], 0, 'match_without_subject_evidence'),
        ('exact', [], 0, 'match_without_subject_evidence'),
    ],
)  # fmt: skip
def test_relevance_distinguishes_direct_from_inferred_evidence(
    relation: str, evidence: list[dict[str, Any]] | None, units: int, note: str
) -> None:
    hunt = _hunt('alpha', relation=relation, evidence=evidence)
    assert policy.relevance_units(hunt, 'G9001') == (units, note)


def test_relevance_ignores_prose_names_and_needs_linked_printed_queries() -> None:
    hunt = _hunt('alpha')
    no_match = {**hunt, 'template_matches': []}
    assert policy.relevance_units(no_match, 'G9001') == (0, 'no_structured_template_match')
    words = {**hunt, 'evidence': [], 'title': 'G9001 uses T1059.001 PowerShell (Salt Typhoon)'}
    words['detections'] = [{**hunt['detections'][0], 'evidence_ids': [], 'text': 'G9001 T1059.001'}]
    assert policy.relevance_units(words, 'G9001')[0] == 0
    unlinked = deepcopy(hunt)
    unlinked['detections'][0]['evidence_ids'] = []
    assert policy.relevance_units(unlinked, 'G9001') == (0, 'printed_query_not_linked_to_relevance_evidence')
    # A query citing only a weaker match's support earns that weaker credit, never the stronger one.
    mixed = _hunt('alpha', relation='parent')
    mixed['template_matches'].append(
        {'technique_id': 'T1059.001', 'template_technique_id': 'T1059.001', 'relation': 'exact'}
    )
    direct = {'kind': 'catalog_mapping', 'subject_ref': 'G9001', 'technique_id': 'T1059.001'}
    mixed['evidence'].append({'id': 'catalog:G9001:T1059.001', **direct})
    assert policy.relevance_units(mixed, 'G9001') == (1, 'inferred_one_step')
    mixed['detections'][0]['evidence_ids'].append('catalog:G9001:T1059.001')
    assert policy.relevance_units(mixed, 'G9001') == (2, 'direct_exact')


# --------------------------------------------------------------------------- freshness


@pytest.mark.parametrize(
    ('verified_on', 'units', 'reason', 'age'),
    [
        (None, 0, 'missing_verification_date', None),
        ('2026-12-23', 0, 'future_dated_verification', -1),
        ('2026-12-22', 275, None, 0),
        ('2026-09-23', 275, None, 90),
        ('2026-09-22', 274, 'aging_verification', 91),
        ('2025-12-23', 1, 'aging_verification', 364),
        ('2025-12-22', 0, 'stale_verification', 365),
        ('2020-01-01', 0, 'stale_verification', 2547),
    ],
)
def test_freshness_boundaries_and_future_dates(
    verified_on: str | None, units: int, reason: str, age: int
) -> None:
    assert freshness_units(verified_on, NOW) == (units, reason, age)


def test_freshness_decay_is_exact() -> None:
    records = {'alpha': _record('alpha', verified_on='2026-06-05')}  # 200 days old: 165 of 275 units
    score = score_guide(_guide(_hunt('alpha')), now=NOW, records=records)
    assert _part(score, 'freshness') == (165, 275, 6.0)
    assert score['components']['freshness']['score_exact'] == {'numerator': 6, 'denominator': 1}
    records = {'alpha': _record('alpha', verified_on='2026-06-04')}  # 201 days: 164/275 x 10 = 328/55
    exact = score_guide(_guide(_hunt('alpha')), now=NOW, records=records)['components']['freshness']
    assert Fraction(exact['score_exact']['numerator'], exact['score_exact']['denominator']) == Fraction(
        328, 55
    )
    assert exact['score'] == 5.9636


# --------------------------------------------------------------------------- planning-only and duplicates


def test_planning_only_guides_score_no_evidence_and_redistribute_nothing() -> None:
    planning = {'id': 'plan', 'template_id': '', 'detections': [], 'template_matches': [], 'evidence': []}
    score = score_guide(_guide(planning, sections=False), now=NOW, records=RECORDS)
    assert score['score'] == 15  # documented context only
    for name in ('verification', 'relevance', 'freshness'):
        item = score['components'][name]
        assert (item['numerator'], item['denominator'], item['status']) == (0, 0, 'no_examples')
        assert item['reasons'] == ['no_printed_template_hunts']
    assert score['inputs']['distinct_template_hunts'] == 0


def test_duplicates_languages_and_repeated_examples_cannot_inflate_scores() -> None:
    baseline = score_guide(_guide(_hunt('alpha'), _hunt('bravo')), now=NOW, records=RECORDS)
    repeated = _hunt('bravo')
    repeated['detections'] = repeated['detections'] * 2
    duplicated = score_guide(
        _guide(_hunt('alpha'), _hunt('bravo'), _hunt('bravo'), _hunt('bravo')), now=NOW, records=RECORDS
    )
    assert duplicated['score_exact'] == baseline['score_exact']
    again = score_guide(_guide(_hunt('alpha'), repeated), now=NOW, records=RECORDS)
    assert again['score_exact'] == baseline['score_exact']
    assert duplicated['inputs']['distinct_template_hunts'] == 2
    # A second language that the evidence does not cover removes credit instead of adding it.
    extra = _hunt('alpha')
    extra['detections'].append({**extra['detections'][0], 'id': 'alpha-spl', 'language': 'spl'})
    score = score_guide(_guide(extra), now=NOW, records=RECORDS)
    assert _part(score, 'verification')[0] == 0
    # A duplicate copy cannot hide an unlinked detection behind a linked one.
    weak = deepcopy(_hunt('alpha'))
    weak['detections'][0]['evidence_ids'] = []
    assert _part(score_guide(_guide(_hunt('alpha'), weak), now=NOW, records=RECORDS), 'relevance')[0] == 0


# --------------------------------------------------------------------------- arithmetic and aggregation


def _row(ref: str, guide: dict[str, Any] | None, records: dict[str, VerificationRecord]) -> dict[str, Any]:
    return {
        'dataset': 'empty', 'kind': 'actor', 'ref': ref, 'archetypes': ['ecrime'],
        'status': 'built' if guide else 'subject_missing',
        'metrics': {'gqs': score_guide(guide, now=NOW, records=records)} if guide else None,
    }  # fmt: skip


def test_aggregation_uses_exact_means_and_keeps_missing_subjects_separate() -> None:
    rows = [
        _row('G9001', _guide(_hunt('alpha')), RECORDS),  # 100
        _row('G9002', _guide(_hunt('alpha'), _hunt('bravo')), RECORDS),  # 95
        _row('G9003', _guide(_hunt('alpha', relation='parent')), {'alpha': _record('alpha', 'silver')}),
        _row('G9004', None, RECORDS),
    ]
    third = rows[2]['metrics']['gqs']
    assert third['score'] == 82.5  # 30 + 10 + 7.5 + 15 + 10 + 10
    assert third['score_exact'] == {'numerator': 165, 'denominator': 2}
    summary = summarize(rows, policy=policy.POLICY, status='scored_with_structured_evidence', maximum=100)
    group = summary['by_dataset']['empty']['by_kind']['actor']
    assert (group['scored'], group['subject_missing']) == (3, 1)
    assert group['mean_exact'] == {'numerator': 185, 'denominator': 2}  # (100 + 95 + 82.5) / 3 = 555/6
    assert group['mean'] == 92.5
    assert summary['maximum_with_current_provenance'] == 100
    with pytest.raises(ValueError, match='mix scoring policies'):
        summarize(rows)


# --------------------------------------------------------------------------- real guides


def test_hidden_amber_evidence_does_not_change_clear_scores() -> None:
    records = policy.current_records(NOW)
    technique_ids = sorted({tid for template in TEMPLATES for tid in template.technique_ids})
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=True, now=FIXED_NOW) as db:
        before = score_guide(asdict(_guide_parts(db, 'actor', 'G1045', max_tlp='CLEAR', now=NOW)[0]), now=NOW,
                             records=records)  # fmt: skip
        _amber_report(db, technique_ids)
        after = score_guide(asdict(_guide_parts(db, 'actor', 'G1045', max_tlp='CLEAR', now=NOW)[0]), now=NOW,
                            records=records)  # fmt: skip
    assert after == before
    assert before['score'] == 90


def test_the_old_census_clock_predates_every_verification_event() -> None:
    """Transparency: on 4 December 2026 no R21 event existed, so none can earn credit at that time."""
    early = policy.current_records(FIXED_NOW)
    assert {(item.tier, item.reason, item.future_events) for item in early.values()} == {
        ('bronze', 'verification_after_measurement_date', 1)
    }
    current = policy.current_records(NOW)
    assert {(item.tier, item.verified_on) for item in current.values()} == {('silver', '2026-12-21')}
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=False, now=FIXED_NOW) as db:
        guide = asdict(_guide_parts(db, 'actor', 'G0046', max_tlp='CLEAR', now=FIXED_NOW)[0])
    assert score_guide(guide, now=FIXED_NOW, records=early)['score'] == 70  # relevance only, no verification
    assert score_guide(guide, now=NOW, records=current)['score'] == 90
    assert score_guide(guide, now=NOW, records=current) == score_guide(guide, now=NOW, records=current)
