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
from scripts.measure_hunt_guides import CENSUS_NOW
from tests.quality.archetype_fixtures import load_goldens
from tests.quality.fixture_db import FIXED_NOW, fixture_db, isolated_catalog

from insight.services.hunt_guides import _guide_parts

ROOT = Path(__file__).resolve().parents[2]


def _example_baseline() -> dict[str, Any]:
    """Stable test inputs for thresholds and messages, independent of the reviewed baseline file."""
    metrics = {f'{d}.gqs_mean.{k}': '15/1' for d in gate.DATASETS for k in gate.KINDS}
    for kind in ('campaign', 'cve', 'document', 'exploit', 'indicator'):
        metrics[f'empty.gqs_mean.{kind}'] = gate.NOT_BUILT
    metrics.update(
        {
            'empty.gqs_mean.actor': '49215/712',
            'seeded.gqs_mean.actor': '90/1',
            'empty.runnable_group_share': '129/178',
            'seeded.runnable_group_share': '178/178',
            'empty.gold_share': '0/212',
            'seeded.gold_share': '0/392',
        }
    )
    goldens: dict[str, list[str]] = {
        f'{case["name"]} ({case["kind"]} {case["ref"]})': [] for case in load_goldens()
    }
    goldens['FIN7 (actor G0046)'] = ['encoded-powershell', 'run-key']
    goldens['Salt Typhoon (actor G1045)'] = ['password-filter']
    return {
        'format': gate.FORMAT,
        'census_format': gate.CENSUS_FORMAT,
        'census_now': CENSUS_NOW.isoformat(),
        'policy': gate.POLICY,
        'goldens_format': gate.GOLDENS_FORMAT,
        'gqs_tolerance': '1/2',
        'metrics': metrics,
        'golden_templates': goldens,
        'reductions': [],
    }


BASELINE = _example_baseline()


def _current(**metrics: str) -> dict[str, Any]:
    """Synthetic measurements equal to the example baseline, with selected metrics replaced."""
    return {
        'format': gate.MEASUREMENT_FORMAT,
        **{key: BASELINE[key] for key in ('census_format', 'census_now', 'policy', 'goldens_format')},
        'metrics': {**BASELINE['metrics'], **metrics},
        'golden_templates': deepcopy(BASELINE['golden_templates']),
    }


def _messages(findings: list[gate.Finding]) -> list[str]:
    return [finding.render() for finding in findings]


# --------------------------------------------------------------------------- the committed baseline


def _assert_canonical(path: Path) -> None:
    text = path.read_text(encoding='utf-8')
    committed = json.loads(text)
    assert committed['format'] == gate.FORMAT
    assert committed['gqs_tolerance'] == '1/2'
    assert len(committed['metrics']) == len(gate.DATASETS) * (2 + len(gate.KINDS))
    assert len(committed['golden_templates']) == gate.GOLDEN_COUNT
    for key, value in committed['metrics'].items():
        line = next(line for line in text.splitlines() if line.strip().startswith(json.dumps(key)))
        assert line.strip().rstrip(',') == f'{json.dumps(key)}: {json.dumps(value)}'
    assert gate.render_baseline(committed, committed['reductions']) == text


def test_committed_baseline_is_complete_one_line_per_metric_and_canonical() -> None:
    _assert_canonical(gate.BASELINE)


def test_current_golden_fixtures_retain_all_committed_templates() -> None:
    committed = gate.load(gate.BASELINE, 'baseline')
    measured = gate.golden_templates()
    for fixture, required in committed['golden_templates'].items():
        assert set(required) <= set(measured[fixture]), fixture
    current = {**_current(), 'metrics': committed['metrics'], 'golden_templates': measured}
    assert gate.compare(committed, current) == []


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
    assert gate.compare(BASELINE, improved) == []


def test_raising_one_metric_changes_only_its_own_line() -> None:
    """Regression: raising a reviewed threshold previously required rewriting fixed-value tests."""
    improved = _current(**{'empty.runnable_group_share': '130/178'})
    before = gate.render_baseline(_current()).splitlines()
    after = gate.render_baseline(improved).splitlines()
    assert [new.strip() for old, new in zip(before, after, strict=True) if old != new] == [
        '"empty.runnable_group_share": "130/178",'
    ]
    raised = json.loads(gate.render_baseline(improved))
    assert gate.baseline_change(BASELINE, raised) == []
    assert gate.compare(raised, improved) == []
    assert [finding.metric for finding in gate.compare(raised, _current())] == ['empty.runnable_group_share']


def test_golden_additions_pass_and_become_required_only_when_adopted() -> None:
    """Regression: exact snapshot equality blocked extra hunts even when every required hunt remained."""
    improved = _current()
    improved['golden_templates']['LAPSUS$ (actor G1004)'] = ['run-key']
    improved['golden_templates']['FIN7 (actor G0046)'].insert(1, 'password-filter')
    assert gate.compare(BASELINE, improved) == []
    raised = json.loads(gate.render_baseline(improved))
    assert gate.baseline_change(BASELINE, raised) == []
    assert gate.compare(raised, improved) == []
    assert {finding.scope for finding in gate.compare(raised, _current())} == {
        'FIN7 (actor G0046)',
        'LAPSUS$ (actor G1004)',
    }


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
        (
            lambda b, c: b['golden_templates'].pop('Akira (actor G1024)'),
            f'all {gate.GOLDEN_COUNT} golden fixtures',
        ),
    ],
)
def test_corrupt_or_incompatible_data_fails(change: Any, message: str) -> None:
    baseline, current = deepcopy(BASELINE), _current()
    change(baseline, current)
    with pytest.raises(gate.GateError, match=message):
        gate.compare(baseline, current)


def test_command_line_reports_data_errors_and_regressions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline = tmp_path / 'baseline.json'
    baseline.write_text(gate.render_baseline(_current()))
    monkeypatch.setattr(gate, 'BASELINE', baseline)
    measurements = tmp_path / 'm.json'
    check = ['check', '--baseline', str(baseline), '--measurements', str(measurements)]
    measurements.write_text(json.dumps(_current()))
    assert gate.main(check) == 0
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
    assert gate.main(check) == 1
    error = capsys.readouterr().err
    assert 'FAIL empty.runnable_group_share' in error
    assert '1 guide-quality regression(s)' in error
    with pytest.raises(SystemExit):  # a subcommand is required
        gate.main([])
    assert gate.main(['propose', '--output', str(baseline)]) == 2  # never overwrite the reviewed file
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


def test_unauthorized_baseline_reductions_are_rejected(tmp_path: Path) -> None:
    head = deepcopy(BASELINE)
    head['metrics']['empty.gqs_mean.actor'] = '60/1'
    head['metrics']['seeded.gqs_mean.cve'] = gate.NOT_BUILT
    head['golden_templates']['FIN7 (actor G0046)'] = ['encoded-powershell']
    problems = gate.baseline_change(BASELINE, head, tmp_path)
    assert sorted(problem.split(':')[0] for problem in problems) == [
        'empty.gqs_mean.actor', 'golden', 'seeded.gqs_mean.cve',
    ]  # fmt: skip
    head['metrics'].pop('seeded.gold_share')
    with pytest.raises(gate.GateError, match='incomplete'):
        gate.baseline_change(BASELINE, head, tmp_path)
    with pytest.raises(gate.GateError, match='must stay 1/2'):
        gate.baseline_change(BASELINE, {**BASELINE, 'gqs_tolerance': '1/1'}, tmp_path)


def _lower_coverage(base: dict[str, Any], target: str, adr: str) -> dict[str, Any]:
    key = 'empty.runnable_group_share'
    result = deepcopy(base)
    result['metrics'][key] = target
    result['reductions'].append({'metric': key, 'from': base['metrics'][key], 'to': target, 'adr': adr})
    return result


def test_decisions_apply_to_one_change_only(tmp_path: Path) -> None:
    """Regression: a previous decision for the same metric silently authorized every later reduction."""
    adr = _adr(tmp_path, 'Lower empty.runnable_group_share after a retirement.')
    first = _lower_coverage(BASELINE, '128/178', adr)
    assert gate.baseline_change(BASELINE, first, tmp_path) == []
    assert json.loads(gate.render_baseline(first, first['reductions'])) == first
    assert gate.baseline_change(first, first, tmp_path) == []
    assert gate.compare(first, _current(**{'empty.runnable_group_share': '128/178'})) == []
    second = _lower_coverage(first, '127/178', adr)
    history: list[dict[str, Any]]
    for history in (first['reductions'], first['reductions'] * 2, second['reductions'][1:], []):
        assert gate.baseline_change(first, {**second, 'reductions': history}, tmp_path)
    assert gate.baseline_change(first, second, tmp_path) == []
    increased = deepcopy(first)
    increased['metrics']['empty.runnable_group_share'] = '130/178'
    assert gate.baseline_change(first, increased, tmp_path) == []


def test_proposal_preserves_decisions_in_a_reviewed_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: canonical rendering and proposals used to discard approved reductions."""
    adr = _adr(tmp_path, 'Adjust empty.runnable_group_share after a template retirement.')
    reviewed = _lower_coverage(BASELINE, '128/178', adr)
    path = tmp_path / 'baseline.json'
    path.write_text(gate.render_baseline(reviewed, reviewed['reductions']), encoding='utf-8')
    monkeypatch.setattr(gate, 'BASELINE', path)
    monkeypatch.setattr(gate, 'measure', _current)
    _assert_canonical(path)
    output = tmp_path / 'draft.json'
    assert gate.main(['propose', '--output', str(output)]) == 0
    assert gate.load(output, 'draft') == {**BASELINE, 'reductions': reviewed['reductions']}
    assert gate.load(path, 'baseline') == reviewed


def test_lost_templates_need_the_full_before_and_after_sets(tmp_path: Path) -> None:
    fixture = 'FIN7 (actor G0046)'
    name = f'golden:{fixture}'
    head = deepcopy(BASELINE)
    head['golden_templates'][fixture] = ['encoded-powershell', 'password-filter']
    adr = _adr(tmp_path, f'Replace run-key in {name} after a review.')
    entry = {'metric': name, 'from': ['run-key'], 'to': head['golden_templates'][fixture], 'adr': adr}
    head['reductions'] = [entry]
    assert gate.baseline_change(BASELINE, head, tmp_path)
    entry['from'] = BASELINE['golden_templates'][fixture]
    assert gate.baseline_change(BASELINE, head, tmp_path) == []
    head['golden_templates'][fixture] = ['encoded-powershell']
    assert gate.baseline_change(BASELINE, head, tmp_path)


def test_only_numbered_decisions_with_the_exact_metric_count(tmp_path: Path) -> None:
    """Regression: a path prefix check allowed files outside docs/adr and substring matches."""
    note = 'Lower empty.runnable_group_share'
    adr = _adr(tmp_path, note + '_other')
    (tmp_path / 'docs/0999-other.md').write_text(note)
    (tmp_path / 'docs/adr/README.md').write_text(note)
    for path in (adr, 'docs/adr/0000-missing.md', 'docs/adr/../0999-other.md', 'docs/adr/README.md'):
        assert gate.baseline_change(BASELINE, _lower_coverage(BASELINE, '128/178', path), tmp_path)
    _adr(tmp_path, note)
    assert gate.baseline_change(BASELINE, _lower_coverage(BASELINE, '128/178', adr), tmp_path) == []


def test_baseline_change_command_against_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base, head = tmp_path / 'base.json', tmp_path / 'head.json'
    lowered = deepcopy(BASELINE)
    lowered['metrics']['seeded.runnable_group_share'] = '177/178'
    head.write_text(json.dumps(lowered))
    args = ['baseline-change', '--base', str(base), '--head', str(head)]
    assert gate.main(args) == 2  # absent file
    for invalid in ('', '{}', '{"format":"old"}', '{"format":"insight-guide-quality-baseline-1"}'):
        base.write_text(invalid)
        assert gate.main(args) == 2
    base.write_text(json.dumps(BASELINE))
    assert gate.main(args) == 1
    assert 'FAIL baseline-change: seeded.runnable_group_share: lowered without' in capsys.readouterr().err


def test_base_commit_distinguishes_new_decisions_and_absent_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: an unreadable base was treated like a PR introducing the first baseline."""
    monkeypatch.setattr(gate, 'ROOT', tmp_path)
    for key in list(os.environ):
        if key.startswith('GIT_'):
            monkeypatch.delenv(key)

    def git(*args: str) -> str:
        result = subprocess.run(['git', *args], cwd=tmp_path, text=True, capture_output=True, check=True)
        return result.stdout.strip()

    def commit() -> str:
        git('add', 'docs/adr', 'tests/quality')
        return git(
            '-c',
            'user.name=Test',
            '-c',
            'user.email=test@example.test',
            'commit-tree',
            git('write-tree'),
            '-m',
            'Synthetic baseline',
        )

    git('init', '--quiet')
    path = tmp_path / gate.BASELINE_PATH
    path.parent.mkdir(parents=True)
    note = 'Lower empty.runnable_group_share because a template retired.'
    adr = _adr(tmp_path, note)
    initial = commit()
    args = ['baseline-change', '--head', str(path), '--base-commit']
    path.write_text(json.dumps(BASELINE))
    assert gate.main([*args, initial]) == 0
    assert gate.main([*args, '0' * 40]) == 2
    assert gate.main([*args, 'invalid']) == 2
    base = commit()
    path.write_text(json.dumps(_lower_coverage(BASELINE, '128/178', adr)))
    assert gate.main([*args, base]) == 1  # the old line is insufficient
    _adr(tmp_path, note + '\nUpdated the title.')
    assert gate.main([*args, base]) == 1
    _adr(tmp_path, note + '\nLower empty.runnable_group_share to 128/178 for the second retirement.')
    assert gate.main([*args, base]) == 0


@pytest.mark.parametrize('value', ['bad', '0/0', '-1/1', '101/1'])
def test_a_previously_unbuilt_kind_still_requires_a_valid_new_score(value: str) -> None:
    with pytest.raises(gate.GateError):
        gate.compare(BASELINE, _current(**{'empty.gqs_mean.cve': value}))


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
    assert json.loads(process.stdout.splitlines()[-1]) == gate.golden_templates()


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
    base_ref = job['steps'][-1]['env']['BASE_REF']
    assert 'github.event.pull_request.base.sha' in base_ref
    assert 'github.event.merge_group.base_sha' in base_ref
    assert 'github.event.before' in base_ref
    assert "git rev-parse --verify 'FETCH_HEAD^{commit}'" in runs
    assert 'python scripts/guide_quality_gate.py baseline-change --base-commit "$base_commit"' in runs
    assert 'strategy' not in job  # one Python, not the test matrix
