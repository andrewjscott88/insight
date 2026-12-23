"""R03: the guide-quality gate compares exact measurements with the reviewed baseline (ADR 0090)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from scripts import guide_quality_gate as gate
from scripts.guide_tiers import hunt_tiers, pooled
from tests.quality.fixture_db import FIXED_NOW, fixture_db, isolated_catalog

from insight.services.hunt_guides import _guide_parts

ROOT = Path(__file__).resolve().parents[2]
BASELINE = json.loads(gate.BASELINE.read_text())


def _current(**metrics: str) -> dict[str, Any]:
    """Measurements equal to the committed baseline, with selected metrics replaced."""
    return {
        'format': gate.MEASUREMENT_FORMAT,
        **{key: BASELINE[key] for key in ('census_format', 'census_now', 'policy', 'goldens_format')},
        'metrics': {**BASELINE['metrics'], **metrics},
        'golden_templates': deepcopy(BASELINE['golden_templates']),
    }


def _messages(findings: list[gate.Finding]) -> list[str]:
    return [finding.render() for finding in findings]


# --------------------------------------------------------------------------- the committed baseline


def test_committed_baseline_is_complete_one_line_per_metric_and_canonical() -> None:
    text = gate.BASELINE.read_text()
    assert BASELINE['format'] == gate.FORMAT
    assert BASELINE['gqs_tolerance'] == '1/2'
    assert BASELINE['reductions'] == []
    assert len(BASELINE['metrics']) == 2 * (2 + len(gate.KINDS))
    assert len(BASELINE['golden_templates']) == 13
    for key, value in BASELINE['metrics'].items():
        line = next(line for line in text.splitlines() if line.strip().startswith(json.dumps(key)))
        assert line.strip().rstrip(',') == f'{json.dumps(key)}: {json.dumps(value)}'
    rendered = gate.render_baseline({**_current(), 'golden_templates': BASELINE['golden_templates']})
    assert rendered == text


def test_baseline_records_current_effective_tiers_and_missing_subjects() -> None:
    metrics = BASELINE['metrics']
    assert metrics['empty.runnable_group_share'] == '129/178'
    assert metrics['seeded.runnable_group_share'] == '178/178'
    assert metrics['empty.gold_share'] == '0/212'  # all eight templates are silver; eligibility is not gold
    assert metrics['seeded.gold_share'] == '0/392'
    assert metrics['empty.gqs_mean.actor'] == '49215/712'
    assert {
        metrics[f'empty.gqs_mean.{kind}'] for kind in ('campaign', 'cve', 'document', 'exploit', 'indicator')
    } == {gate.NOT_BUILT}
    assert metrics['seeded.gqs_mean.document'] == '15/1'
    assert sum(len(templates) for templates in BASELINE['golden_templates'].values()) == 9


def test_current_golden_fixtures_match_the_baseline() -> None:
    assert gate.golden_templates() == BASELINE['golden_templates']
    assert gate.compare(BASELINE, _current()) == []


# --------------------------------------------------------------------------- pass and fail rules


def test_unchanged_and_improved_results_pass() -> None:
    assert gate.compare(BASELINE, _current()) == []
    improved = _current(
        **{
            'empty.runnable_group_share': '130/178',
            'empty.gold_share': '1/212',
            'empty.gqs_mean.actor': '70/1',
            'empty.gqs_mean.cve': '15/1',  # a kind that was not built before is now measured
        }
    )
    improved['golden_templates']['LAPSUS$ (actor G1004)'] = ['run-key']
    improved['golden_templates']['FIN7 (actor G0046)'].append('password-filter')
    assert gate.compare(BASELINE, improved) == []


def test_runnable_group_coverage_loss_fails_with_an_actionable_message() -> None:
    findings = gate.compare(BASELINE, _current(**{'empty.runnable_group_share': '128/178'}))
    assert _messages(findings) == [
        'FAIL empty.runnable_group_share [empty]: share of groups with a silver or gold hunt decreased '
        '(0.7247 -> 0.7191). previous=129/178 current=128/178 difference=-1/178'
    ]
    # A larger catalog with the same count is a lower share, so it also fails.
    assert gate.compare(BASELINE, _current(**{'seeded.runnable_group_share': '178/179'}))


def _gold_census(tiers: dict[str, str]) -> dict[str, Any]:
    """A census-shaped result whose tier counts come from the real counter on real seeded guides."""
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=True, now=FIXED_NOW) as db:
        blocks = [hunt_tiers(_guide_parts(db, 'actor', ref, max_tlp='CLEAR', now=FIXED_NOW)[0], tiers)
                  for ref in ('G0046', 'G1045', 'G0016')]  # fmt: skip
    quality = {kind: {'mean_exact': {'numerator': 15, 'denominator': 1}} for kind in gate.KINDS}
    return {
        'format': gate.CENSUS_FORMAT,
        'quality_summary': {
            'policy': gate.POLICY,
            'by_dataset': {dataset: {'by_kind': quality} for dataset in gate.DATASETS},
        },
        'tier_summary': {
            dataset: {'all': pooled(blocks), 'by_kind': {'actor': pooled(blocks)}}
            for dataset in gate.DATASETS
        },
    }


def test_gold_share_loss_fails_with_synthetic_gold_evidence() -> None:
    silver = dict.fromkeys(('encoded-powershell', 'run-key', 'password-filter'), 'silver')
    reviewed = gate.metrics_from_census(_gold_census({**silver, 'run-key': 'gold'}))
    assert reviewed['seeded.gold_share'] == '3/6'
    baseline = {**BASELINE, 'metrics': reviewed}
    unchanged = {**_current(), 'metrics': reviewed}
    assert gate.compare(baseline, unchanged) == []
    demoted = {**_current(), 'metrics': gate.metrics_from_census(_gold_census(silver))}
    findings = gate.compare(baseline, demoted)
    assert [finding.metric for finding in findings] == ['empty.gold_share', 'seeded.gold_share']
    assert (
        'share of gold hunts decreased (0.5000 -> 0.0000). previous=3/6 current=0/6' in findings[1].render()
    )


def test_gqs_drop_of_exactly_one_half_passes_and_any_larger_drop_fails() -> None:
    exactly = _current(**{'empty.gqs_mean.actor': '48859/712', 'seeded.gqs_mean.actor': '179/2'})
    assert Fraction(49215, 712) - Fraction(48859, 712) == Fraction(1, 2)
    assert gate.compare(BASELINE, exactly) == []
    beyond = gate.compare(BASELINE, _current(**{'empty.gqs_mean.actor': '48858/712'}))
    assert _messages(beyond) == [
        'FAIL empty.gqs_mean.actor [empty / actor]: mean Guide Quality Score dropped by more than 0.5. '
        'previous=49215/712 (=69.1222) current=48858/712 (=68.6208) difference=-357/712 (=0.5014)'
    ]
    tiny = gate.compare(BASELINE, _current(**{'seeded.gqs_mean.theme': '144999/10000'}))
    assert [finding.scope for finding in tiny] == ['seeded / theme']  # 0.5001 below 15: fails before rounding


def test_losing_a_golden_hunt_fails_even_when_replaced_one_for_one() -> None:
    current = _current()
    current['golden_templates']['FIN7 (actor G0046)'] = ['encoded-powershell', 'password-filter']
    current['golden_templates']['Salt Typhoon (actor G1045)'] = []
    assert _messages(gate.compare(BASELINE, current)) == [
        'FAIL golden [FIN7 (actor G0046)]: golden fixture lost a previously available hunt. '
        'previous=encoded-powershell,run-key current=encoded-powershell,password-filter '
        'difference=lost run-key',
        'FAIL golden [Salt Typhoon (actor G1045)]: golden fixture lost a previously available hunt. '
        'previous=password-filter current=none difference=lost password-filter',
    ]
    del current['golden_templates']['Akira (actor G1024)']
    assert any('no longer measured' in message for message in _messages(gate.compare(BASELINE, current)))


def test_missing_subjects_and_zero_scores_stay_distinct() -> None:
    lost = gate.compare(BASELINE, _current(**{'seeded.gqs_mean.cve': gate.NOT_BUILT}))
    assert _messages(lost) == [
        'FAIL seeded.gqs_mean.cve [seeded / cve]: kind has no built guide any more. previous=15/1 '
        'current=not_built difference=not measurable'
    ]
    assert gate.compare(BASELINE, _current(**{'seeded.gqs_mean.cve': '0/1'}))  # a zero score is a drop
    assert (
        gate.compare(BASELINE, _current(**{'empty.gqs_mean.cve': '0/1'})) == []
    )  # was missing, now measured
    no_hunts = _current(**{'empty.gold_share': '0/0'})
    assert gate.compare(BASELINE, no_hunts) == []  # 0/0 is "nothing to measure", equal to a zero share


# --------------------------------------------------------------------------- bad data fails clearly


@pytest.mark.parametrize(
    ('change', 'message'),
    [
        (lambda b, c: b.update(format='other'), 'baseline format'),
        (lambda b, c: c.update(format='other'), 'measurement format'),
        (lambda b, c: b.update(census_now='2026-12-04T12:00:00+00:00'), 'incompatible baseline: census_now'),
        (lambda b, c: c.update(policy='guide-quality-documentation-1'), 'incompatible baseline: policy'),
        (lambda b, c: b.update(gqs_tolerance='1/1'), 'must stay 1/2'),
        (lambda b, c: b['metrics'].pop('empty.gold_share'), 'baseline metrics are incomplete'),
        (lambda b, c: c['metrics'].update(extra='1/1'), 'measurements metrics are incomplete'),
        (lambda b, c: b['metrics'].update({'empty.gold_share': '0.0'}), 'exact "numerator/denominator"'),
        (lambda b, c: b['metrics'].update({'empty.gold_share': '1/0'}), 'invalid exact fraction'),
        (lambda b, c: b['golden_templates'].pop('Akira (actor G1024)'), 'all 13 golden fixtures'),
    ],
)
def test_corrupt_or_incompatible_data_fails(change: Any, message: str) -> None:
    baseline, current = deepcopy(BASELINE), _current()
    change(baseline, current)
    with pytest.raises(gate.GateError, match=message):
        gate.compare(baseline, current)


def test_command_line_reports_data_errors_and_regressions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    measurements = tmp_path / 'm.json'
    measurements.write_text(json.dumps(_current()))
    assert gate.main(['check', '--measurements', str(measurements)]) == 0
    assert 'gate passed' in capsys.readouterr().out
    assert (
        gate.main(['check', '--baseline', str(tmp_path / 'none.json'), '--measurements', str(measurements)])
        == 2
    )
    assert 'FAIL gate data: baseline not found' in capsys.readouterr().err
    (tmp_path / 'bad.json').write_text('{not json')
    assert (
        gate.main(['check', '--baseline', str(tmp_path / 'bad.json'), '--measurements', str(measurements)])
        == 2
    )
    assert 'not valid JSON' in capsys.readouterr().err
    (tmp_path / 'list.json').write_text('[]')
    assert (
        gate.main(['check', '--baseline', str(tmp_path / 'list.json'), '--measurements', str(measurements)])
        == 2
    )
    measurements.write_text(json.dumps(_current(**{'empty.runnable_group_share': '1/178'})))
    assert gate.main(['check', '--measurements', str(measurements)]) == 1
    error = capsys.readouterr().err
    assert 'FAIL empty.runnable_group_share' in error
    assert '1 guide-quality regression(s)' in error
    with pytest.raises(SystemExit):  # a subcommand is required
        gate.main([])
    assert gate.main(['propose', '--output', str(gate.BASELINE)]) == 2  # never overwrite the reviewed file
    assert 'review each line' in capsys.readouterr().err


def test_census_format_or_policy_mismatch_is_refused() -> None:
    with pytest.raises(gate.GateError, match='census format'):
        gate.metrics_from_census({'format': 'insight-guide-census-4'})
    census = {'format': gate.CENSUS_FORMAT, 'quality_summary': {'policy': 'other'}}
    with pytest.raises(gate.GateError, match='census policy'):
        gate.metrics_from_census(census)


# --------------------------------------------------------------------------- baseline management


def _adr(tmp_path: Path, text: str) -> str:
    path = tmp_path / 'docs/adr/0999-lower.md'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return 'docs/adr/0999-lower.md'


def test_raising_a_baseline_needs_no_justification() -> None:
    head = deepcopy(BASELINE)
    head['metrics']['empty.runnable_group_share'] = '130/178'
    head['golden_templates']['LAPSUS$ (actor G1004)'] = ['run-key']
    assert gate.baseline_change(BASELINE, head) == []
    one_line = gate.render_baseline({**_current(), **head}).splitlines()
    assert (
        sum(a != b for a, b in zip(one_line, gate.render_baseline(_current()).splitlines(), strict=True)) == 2
    )


def test_unauthorized_baseline_reductions_are_rejected(tmp_path: Path) -> None:
    head = deepcopy(BASELINE)
    head['metrics']['empty.gqs_mean.actor'] = '60/1'
    head['metrics'].pop('seeded.gold_share')
    head['metrics']['seeded.gqs_mean.cve'] = gate.NOT_BUILT
    head['golden_templates']['FIN7 (actor G0046)'] = ['encoded-powershell']
    head['gqs_tolerance'] = '1/1'
    problems = gate.baseline_change(BASELINE, head, tmp_path)
    assert sorted(problem.split(':')[0] for problem in problems) == [
        'empty.gqs_mean.actor', 'golden', 'gqs_tolerance', 'seeded.gold_share', 'seeded.gqs_mean.cve',
    ]  # fmt: skip
    head['reductions'] = [{'metric': 'empty.gqs_mean.actor', 'adr': 'docs/adr/0999-missing.md'}]
    assert 'empty.gqs_mean.actor: lowered without' in '\n'.join(
        gate.baseline_change(BASELINE, head, tmp_path)
    )
    head['reductions'] = [{'metric': 'empty.gqs_mean.actor', 'adr': _adr(tmp_path, 'An unrelated decision.')}]
    assert 'does not name this metric' in '\n'.join(gate.baseline_change(BASELINE, head, tmp_path))
    head['reductions'] = [{'metric': 'empty.gqs_mean.actor', 'adr': '../outside.md'}]
    (tmp_path.parent / 'outside.md').write_text('empty.gqs_mean.actor')
    assert 'lowered without' in '\n'.join(gate.baseline_change(BASELINE, head, tmp_path))


def test_a_reduction_with_an_adr_note_naming_each_metric_is_accepted(tmp_path: Path) -> None:
    head = deepcopy(BASELINE)
    head['metrics']['empty.gqs_mean.actor'] = '60/1'
    head['golden_templates']['FIN7 (actor G0046)'] = ['encoded-powershell']
    adr = _adr(
        tmp_path, 'Lowers empty.gqs_mean.actor and golden:FIN7 (actor G0046) because a template retired.'
    )
    head['reductions'] = [
        {'metric': 'empty.gqs_mean.actor', 'adr': adr},
        {'metric': 'golden:FIN7 (actor G0046)', 'adr': adr},
    ]
    assert gate.baseline_change(BASELINE, head, tmp_path) == []


def test_baseline_change_command_against_the_base_branch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base, head = tmp_path / 'base.json', tmp_path / 'head.json'
    base.write_text('')  # the base branch has no baseline yet (this PR introduces it)
    assert gate.main(['baseline-change', '--base', str(base)]) == 0
    base.write_text(gate.BASELINE.read_text())
    lowered = deepcopy(BASELINE)
    lowered['metrics']['seeded.runnable_group_share'] = '177/178'
    head.write_text(json.dumps(lowered))
    assert gate.main(['baseline-change', '--base', str(base), '--head', str(head)]) == 1
    assert 'FAIL baseline-change: seeded.runnable_group_share: lowered without' in capsys.readouterr().err


# --------------------------------------------------------------------------- determinism and CI wiring


def test_golden_measurement_is_identical_in_an_independent_process() -> None:
    code = 'import json; from scripts import guide_quality_gate as g; print(json.dumps(g.golden_templates()))'
    process = subprocess.run(
        [sys.executable, '-c', code],
        cwd=ROOT,
        env={**os.environ, 'PYTHONPATH': os.pathsep.join((str(ROOT / 'src'), str(ROOT)))},
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert (
        json.loads(process.stdout.splitlines()[-1]) == gate.golden_templates() == BASELINE['golden_templates']
    )


def test_ci_runs_the_gate_once_with_base_branch_and_repeat_checks() -> None:
    import yaml

    jobs = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']
    job = jobs['guide-quality']
    runs = '\n'.join(step.get('run', '') for step in job['steps'])
    assert job['timeout-minutes'] <= 15
    assert 'python scripts/guide_quality_gate.py measure --output /tmp/gate-1.json' in runs
    assert 'python scripts/guide_quality_gate.py measure --output /tmp/gate-2.json' in runs
    assert 'cmp /tmp/gate-1.json /tmp/gate-2.json' in runs
    assert 'python scripts/guide_quality_gate.py check --measurements /tmp/gate-1.json' in runs
    assert 'git show FETCH_HEAD:tests/quality/baseline.json' in runs
    assert 'python scripts/guide_quality_gate.py baseline-change --base /tmp/base-baseline.json' in runs
    assert 'strategy' not in job  # one Python, not the test matrix
