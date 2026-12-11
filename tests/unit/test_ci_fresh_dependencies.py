"""The upgrade job uses its freshly installed runtime and the complete SQLite execution contract."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from tests.unit.test_ci_test_batches import ROOT, project, run_cli
from tests.unit.test_ci_test_sqlite_batches import SOURCE


def test_fresh_profile_keeps_slow_tests_fail_fast_plugin_policy_and_coverage(tmp_path: Path) -> None:
    """Regression: dependency-upgrade batching must not narrow the original default SQLite inventory."""
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': (
                'import pytest\nfrom insight import direction\n'
                'def test_a(request):\n'
                '    assert request.config.option.maxfail == 1\n'
                '    assert request.config.pluginmanager.is_blocked("randomly")\n'
                '    assert direction(-1) == -1\n'
                '@pytest.mark.slow\n'
                'def test_slow(): assert direction(1) == 1\n'
            ),
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite', extra=('--fresh-dependencies',))
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    manifest = json.loads((output / 'manifest.json').read_text())
    assert result['accepted'] is True
    assert result['pytest_profile'] == manifest['pytest_profile'] == 'fresh-dependencies'
    assert result['selected'] == 2
    assert result['deselected'] == 0
    assert result['runtime_outcomes'] == {'passed': 2}
    assert result['coverage']['passed'] is True
    assert result['coverage']['fail_under'] == 90
    assert manifest['marker'] == ''
    assert manifest['inventory']['selected'] == ['tests/test_a.py::test_a', 'tests/test_a.py::test_slow']
    for label in ('collection', 'batch-001'):
        receipt = json.loads((output / label / 'receipt.json').read_text())
        command = receipt['command']
        assert '-x' in command
        assert command[command.index('no:randomly') - 1] == '-p'
        assert '-m' not in command[command.index('pytest') + 1 :]
        assert receipt['complete'] is True


def test_fresh_profile_stops_at_first_failure_and_never_accepts_partial_inventory(tmp_path: Path) -> None:
    """Regression: the original -x behavior must survive batching without turning early exit into success."""
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': (
                'from insight import direction\n'
                'def test_first(): assert direction(-1) == 0\n'
                'def test_second(): raise AssertionError("must not run after the first failure")\n'
            ),
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite', extra=('--fresh-dependencies',))
    assert completed.returncode != 0
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted'] is False
    assert result['status'] == 'failed'
    manifest = json.loads((output / 'manifest.json').read_text())
    assert len(manifest['inventory']['selected']) == 2
    events = [
        json.loads(line) for line in (output / 'batch-001/record.events.jsonl').read_text().splitlines()
    ]
    assert {event['nodeid'] for event in events} == {'tests/test_a.py::test_first'}
    assert any(event['outcome'] == 'failed' for event in events)
    assert not (output / 'coverage.xml').exists()


def test_fresh_profile_is_refused_for_postgresql(tmp_path: Path) -> None:
    """Regression: the weekly SQLite profile cannot silently alter the ordinary PostgreSQL policy."""
    repo = project(tmp_path, {'tests/test_a.py': 'def test_a(): pass\n'})
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, extra=('--fresh-dependencies',))
    assert completed.returncode != 0
    assert 'Fresh dependency profile requires SQLite' in completed.stderr
    assert not output.exists()


def test_ordinary_sqlite_profile_keeps_its_existing_pytest_options(tmp_path: Path) -> None:
    """Regression: the upgrade job's fail-fast option must not change the normal SQLite gate."""
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': (
                'from insight import direction\n'
                'def test_a(request):\n'
                '    assert not request.config.option.maxfail\n'
                '    assert direction(-1) == -1\n'
                '    assert direction(1) == 1\n'
            ),
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite')
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted'] is True
    assert result['pytest_profile'] == 'default'
    command = json.loads((output / 'batch-001/receipt.json').read_text())['command']
    assert '-x' not in command
    assert 'no:randomly' not in command


def test_nightly_keeps_upgrade_resolution_and_uploads_full_evidence() -> None:
    """Regression: replacing monolithic pytest must retain fresh packages and incomplete-run evidence."""
    nightly = yaml.safe_load((ROOT / '.github/workflows/nightly.yml').read_text())['jobs']
    ordinary = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['test']
    job = nightly['fresh-dependencies']
    assert job['if'] == "github.event.schedule != '17 3 * * *'"
    assert job['timeout-minutes'] == ordinary['timeout-minutes'] == 45
    steps = job['steps']
    [resolve] = [step['run'] for step in steps if 'uv pip compile' in step.get('run', '')]
    assert 'uv pip compile pyproject.toml --extra dev --upgrade -o "$fresh_dir/requirements.txt"' in resolve
    assert 'pip install -r "$fresh_dir/requirements.txt" && pip install --no-deps -e .' in resolve
    assert 'pip check' in resolve
    assert 'pip list --format=json > "$fresh_dir/installed.json"' in resolve
    assert not any('pip install --require-hashes' in step.get('run', '') for step in steps)
    [run] = [step['run'] for step in steps if 'scripts.ci_test_batches' in step.get('run', '')]
    assert run == (
        'python -m scripts.ci_test_batches --backend sqlite --fresh-dependencies '
        '--output "${RUNNER_TEMP}/fresh-dependencies/batches"'
    )
    assert all(step.get('continue-on-error') is not True for step in steps)
    artifact = steps[-1]
    assert artifact['if'] == 'always()'
    assert artifact['with']['name'] == 'test-results-fresh-dependencies'
    assert artifact['with']['path'].splitlines() == [
        '${{ runner.temp }}/fresh-dependencies/requirements.txt',
        '${{ runner.temp }}/fresh-dependencies/changes.txt',
        '${{ runner.temp }}/fresh-dependencies/installed.json',
        '${{ runner.temp }}/fresh-dependencies/batches/',
    ]
    assert artifact['with']['retention-days'] == 90
    assert '--fresh-dependencies' not in json.dumps(ordinary)
