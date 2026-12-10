"""Partial R03 gates preserve populations, honest unavailable states and exact regression thresholds."""

from __future__ import annotations

import json
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from scripts import guide_quality_gate as gate
from scripts.guide_quality import score_guide
from scripts.guide_quality_gate_data import CENSUS_FORMAT, DATASETS, KINDS, UNAVAILABLE, snapshot, validate
from scripts.guide_quality_gate_policy import compare, load_baseline
from tests.quality.fixture_db import FIXED_NOW, FIXTURE_VERSION, SAVED_KINDS


def source() -> tuple[dict[str, Any], set[tuple[str, str]], dict[str, Any]]:
    guide = {
        'sections': [
            {'title': 'Why this hunt matters', 'lines': ['A documented rationale.'], 'queries': []},
            {'title': 'Gaps and limits', 'lines': ['Source: https://example.com/limitations'], 'queries': []},
            {
                'title': 'Synthetic playbook',
                'lines': [
                    'Hypothesis: A synthetic event.',
                    'Step 1. Inspect the event.',
                    'Other possible cause: A maintenance task.',
                    'Review a match: Check the owner.',
                    'Limits: A missing log is inconclusive.',
                    'Requires: A synthetic event log.',
                ],
                'queries': [{'title': 'Example', 'language': 'spl', 'text': 'index=synthetic'}],
            },
        ]
    }
    expected = {(kind, f'{kind}-subject') for kind in KINDS}
    rows = []
    for dataset in DATASETS:
        for kind, ref in sorted(expected):
            missing = dataset == 'empty' and kind in SAVED_KINDS
            rows.append(
                {
                    'dataset': dataset,
                    'kind': kind,
                    'ref': ref,
                    'status': 'subject_missing' if missing else 'built',
                    'tlp': 'CLEAR',
                    'metrics': None
                    if missing
                    else {
                        'gqs': score_guide(guide),
                        'playbooks': 1,
                        'query_examples': 1,
                        'runnable_hunts_by_tier': {
                            'status': 'unverified_pending_r21',
                            'silver': None,
                            'gold': None,
                            'unrated_examples': 1,
                            'queries_executed': False,
                        },
                    },
                }
            )
    result = {
        'format': CENSUS_FORMAT,
        'fixture': FIXTURE_VERSION,
        'now': FIXED_NOW.isoformat(),
        'max_tlp': 'CLEAR',
        'scope': {'network': False, 'database': 'disposable-in-memory-sqlite'},
        'catalog': {'sha256': 'a' * 64, 'archetypes': {'sha256': 'b' * 64}},
        'guides': rows,
    }
    goldens = {
        'Empty fixture': {},
        'Example fixture': {'synthetic': {'techniques': ['T1003'], 'languages': ['spl']}},
    }
    return result, expected, goldens


def sample() -> dict[str, Any]:
    return snapshot(*source())


def test_snapshot_recomputes_each_kind_and_preserves_missing_and_unavailable_states() -> None:
    census, expected, goldens = source()
    census['quality_summary'] = {'forged_aggregate': 100}
    result = snapshot(census, expected, goldens)
    assert len(result['documentation_means']) == 18
    assert result['documentation_means']['empty/cve'] is None
    assert result['documentation_means']['empty/actor'] == {'numerator': 55, 'denominator': 1}
    assert result['populations']['empty/cve']['subject_missing'] == 1
    assert result['golden_playbooks']['Empty fixture'] == {}
    assert result['unavailable'] == UNAVAILABLE
    assert compare(result, result, tolerance=Fraction(1, 2)) == []


@pytest.mark.parametrize(
    ('points', 'failed'), [(Fraction(109, 2), False), (Fraction(1_089_999, 20_000), True)]
)
def test_exact_half_point_boundary_is_inclusive(points: Fraction, failed: bool) -> None:
    """Regression: floating-point rounding must not hide a decline just beyond the 0.5-point allowance."""
    baseline, current = sample(), sample()
    current['documentation_means']['seeded/actor'] = {
        'numerator': points.numerator,
        'denominator': points.denominator,
    }
    failures = compare(current, baseline, tolerance=Fraction(1, 2))
    assert bool(failures) is failed
    assert not failed or failures == ['Documentation mean fell by more than 1/2: seeded/actor']


def test_improvement_elsewhere_cannot_hide_a_decline_or_a_lost_empty_golden_case() -> None:
    baseline, current = sample(), sample()
    baseline['documentation_means']['empty/software'] = {'numerator': 15, 'denominator': 1}
    current['documentation_means']['empty/actor'] = {'numerator': 54, 'denominator': 1}
    del current['golden_playbooks']['Empty fixture']
    failures = compare(current, baseline, tolerance=Fraction(1, 2))
    assert len(failures) == 2
    assert 'Golden case disappeared: Empty fixture' in failures


@pytest.mark.parametrize(
    'change', ['drop', 'duplicate', 'replace', 'new_dataset', 'new_kind', 'failed', 'missing']
)
def test_partial_missing_or_duplicated_populations_fail(change: str) -> None:
    """Regression: filtering a low-scoring or failed subject out must not improve a gate result."""
    census, expected, goldens = source()
    first = census['guides'][0]
    if change == 'drop':
        census['guides'].pop()
    elif change == 'duplicate':
        census['guides'].append(deepcopy(first))
    elif change == 'replace':
        first['ref'] = 'replacement'
    elif change == 'new_dataset':
        first['dataset'] = 'unknown'
    elif change == 'new_kind':
        first['kind'] = 'unknown'
    elif change == 'failed':
        first['status'] = 'failed'
    else:
        first['status'] = 'subject_missing'
        first['metrics'] = None
    with pytest.raises(ValueError, match=r'subject|dataset|status'):
        snapshot(census, expected, goldens)


@pytest.mark.parametrize(
    'change', ['format', 'clock', 'network', 'tlp', 'policy', 'weight', 'score', 'component', 'status']
)
def test_incompatible_or_tampered_census_fails(change: str) -> None:
    census, expected, goldens = source()
    first = census['guides'][0]
    if change == 'format':
        census['format'] = 'insight-guide-census-2'
    elif change == 'clock':
        census['now'] = '2026-12-09T00:00:00+00:00'
    elif change == 'network':
        census['scope']['network'] = True
    elif change == 'tlp':
        first['tlp'] = 'AMBER'
    elif change == 'policy':
        first['metrics']['gqs']['policy'] = 'claimed-complete'
    elif change == 'weight':
        first['metrics']['gqs']['components']['context']['weight'] = 100
    elif change == 'score':
        first['metrics']['gqs']['score_exact']['numerator'] = 54
    elif change == 'status':
        first['metrics']['gqs']['components']['context']['status'] = 'claimed_verified'
    else:
        del first['metrics']['gqs']['components']['verification']
    with pytest.raises(ValueError, match=r'format|TLP|policy|weights|arithmetic|component'):
        snapshot(census, expected, goldens)


@pytest.mark.parametrize('change', ['zero_tier', 'executed', 'zero_status', 'credit', 'nan', 'infinity'])
def test_unverified_data_cannot_be_promoted_or_made_finite_by_a_summary(change: str) -> None:
    census, expected, goldens = source()
    metrics = census['guides'][0]['metrics']
    if change == 'zero_tier':
        metrics['runnable_hunts_by_tier']['gold'] = 0
    elif change == 'executed':
        metrics['runnable_hunts_by_tier']['queries_executed'] = True
    elif change == 'zero_status':
        metrics['gqs']['components']['verification']['status'] = 'measured_documentation'
    elif change == 'credit':
        metrics['gqs']['components']['relevance']['score_exact']['numerator'] = 15
    else:
        census['quality_summary'] = float('nan' if change == 'nan' else 'inf')
    with pytest.raises(ValueError, match=r'tier|provenance|Non-finite'):
        snapshot(census, expected, goldens)


@pytest.mark.parametrize(
    'change', ['kind', 'unavailable', 'nan', 'boolean', 'zero_denominator', 'missing_mean']
)
def test_malformed_baseline_is_rejected(change: str) -> None:
    value = sample()
    if change == 'kind':
        del value['populations']['seeded/actor']
    elif change == 'unavailable':
        value['unavailable']['gold_share'] = 0
    elif change == 'nan':
        value['documentation_means']['seeded/actor']['numerator'] = float('nan')
    elif change == 'boolean':
        value['populations']['seeded/actor']['built'] = True
    elif change == 'zero_denominator':
        value['documentation_means']['seeded/actor']['denominator'] = 0
    else:
        value['documentation_means']['seeded/actor'] = None
    with pytest.raises(ValueError, match=r'datasets|Unavailable|Non-finite|counts|unavailable mean'):
        validate(value)


@pytest.mark.parametrize('change', ['identity', 'count', 'share', 'template', 'technique', 'language'])
def test_real_losses_fail_even_with_unchanged_means(change: str) -> None:
    baseline, current = sample(), sample()
    if change == 'identity':
        current['populations']['seeded/actor']['subjects_sha256'] = 'c' * 64
    elif change == 'count':
        current['populations']['seeded/actor']['attempted'] = 2
        current['populations']['seeded/actor']['built'] = 2
    elif change == 'share':
        current['unrated_actor_playbook_share']['empty'] = {'numerator': 0, 'denominator': 1}
    elif change == 'template':
        current['golden_playbooks']['Example fixture'] = {}
    elif change == 'technique':
        current['golden_playbooks']['Example fixture']['synthetic']['techniques'] = ['T1047']
    else:
        current['golden_playbooks']['Example fixture']['synthetic']['languages'] = ['kql']
    assert compare(current, baseline, tolerance=Fraction(1, 2))


def test_json_duplicate_fields_and_non_finite_constants_are_rejected() -> None:
    with pytest.raises(ValueError, match='Duplicate JSON'):
        load_baseline('{"snapshot": {}, "snapshot": {}, "change": null}')
    with pytest.raises(ValueError, match='Non-finite'):
        load_baseline('{"snapshot": NaN, "change": null}')


def test_cli_keeps_baseline_immutable_and_reports_partial_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / 'baseline.json'
    original = json.dumps({'snapshot': sample(), 'change': None})
    baseline.write_text(original)
    monkeypatch.setattr(gate, 'measure', sample)
    monkeypatch.delenv('GUIDE_GATE_BASE_SHA', raising=False)
    output, report = tmp_path / 'gate.json', tmp_path / 'gate.md'
    assert gate.main(['--baseline', str(baseline), '--output', str(output), '--report', str(report)]) == 0
    assert baseline.read_text() == original
    result = json.loads(output.read_text())
    assert result['status'] == 'available_checks_passed_acceptance_partial'
    assert result['unavailable'] == UNAVAILABLE
    assert 'does not complete R03' in report.read_text() == capsys.readouterr().out
    value = sample()
    value['documentation_means']['empty/actor'] = {'numerator': 54, 'denominator': 1}
    monkeypatch.setattr(gate, 'measure', lambda: value)
    assert gate.main(['--baseline', str(baseline), '--output', str(output)]) == 1
    assert json.loads(output.read_text())['failures']
    assert baseline.read_text() == original


def test_cli_produces_failure_evidence_for_incomplete_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline, output = tmp_path / 'bad.json', tmp_path / 'gate.json'
    baseline.write_text('{}')
    monkeypatch.delenv('GUIDE_GATE_BASE_SHA', raising=False)
    assert gate.main(['--baseline', str(baseline), '--output', str(output)]) == 1
    result = json.loads(output.read_text())
    assert result['status'] == 'failed'
    assert result['snapshot'] is None
    assert result['failures']


def test_cli_produces_failure_evidence_when_census_exceeds_its_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline, output = tmp_path / 'baseline.json', tmp_path / 'gate.json'
    baseline.write_text(json.dumps({'snapshot': sample(), 'change': None}))
    monkeypatch.delenv('GUIDE_GATE_BASE_SHA', raising=False)

    def expired() -> dict[str, Any]:
        raise RuntimeError('Guide census exceeded its bounded runtime')

    monkeypatch.setattr(gate, 'measure', expired)
    assert gate.main(['--baseline', str(baseline), '--output', str(output)]) == 1
    result = json.loads(output.read_text())
    assert result['status'] == 'failed'
    assert result['snapshot'] is None
    assert any('bounded runtime' in failure for failure in result['failures'])
