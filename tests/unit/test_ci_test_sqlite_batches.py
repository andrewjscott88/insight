"""The SQLite runner preserves the full selection and gates its fresh combined branch coverage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.unit.test_ci_test_batches import PG_URL, project, run_cli

SOURCE = '''def direction(value):
    if value < 0:
        return -1
    return 1
'''

NEGATIVE = '''import pytest
from insight import direction

@pytest.fixture(scope='module')
def file_lifecycle():
    seen = []
    yield seen
    assert seen == list(range(301))

@pytest.mark.parametrize('value', range(301))
def test_negative(value, file_lifecycle):
    file_lifecycle.append(value)
    assert direction(-value - 1) == -1
'''

POSITIVE = '''import os
import subprocess
import sys
import pytest
from insight import direction

pytestmark = pytest.mark.slow

def test_positive():
    assert not os.environ.get('INSIGHT_TEST_DATABASE_URL')
    assert direction(1) == 1
    child = subprocess.run([sys.executable, '-m', 'pytest', '-q', 'child_case.py'], capture_output=True)
    assert child.returncode == 0, child.stdout

def test_runtime_skip():
    pytest.skip('explicit SQLite fixture opt in')
'''


def test_sqlite_keeps_slow_tests_whole_files_and_combined_branch_coverage(tmp_path: Path) -> None:
    """Regression: splitting work must retain slow nodes, module teardown and both covered branches."""
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': NEGATIVE,
            'tests/test_b.py': POSITIVE,
            'child_case.py': 'def test_child_only(): pass\n',
            'tests/test_z_skip.py': (
                "import pytest\npytest.skip('explicit module opt in', allow_module_level=True)\n"
            ),
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite')
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted']
    assert result['status'] == 'complete_pass'
    assert result['source']['database_backend'] == 'sqlite'
    assert result['prior_results_used'] is False
    assert result['batches'] == 2
    assert result['selected'] == 303
    assert result['deselected'] == 0
    assert result['runtime_outcomes'] == {'passed': 302, 'skipped': 1}
    assert result['junit_outcomes'] == {'passed': 302, 'skipped': 2}
    assert result['coverage']['passed'] is True
    assert result['coverage']['fail_under'] == 90
    assert result['coverage']['total'] == 100.0
    assert len(result['coverage']['inputs']) == 2
    manifest = json.loads((output / 'manifest.json').read_text())
    assert manifest['marker'] == ''
    assert manifest['batches'][0]['modules'] == ['tests/test_a.py']
    assert len(manifest['batches'][0]['selected']) == 301
    assert manifest['batches'][1]['modules'] == ['tests/test_b.py', 'tests/test_z_skip.py']
    assert (output / 'junit.xml').is_file()
    assert (output / 'coverage.xml').is_file()
    assert not (output / 'collection/coverage-data').exists()
    for label in ('batch-001', 'batch-002'):
        receipt = json.loads((output / label / 'receipt.json').read_text())
        assert receipt['complete']
        assert 'coverage-data' in receipt['evidence_sha256']
        assert (output / label / 'coverage-data').is_file()
        assert '--cov-fail-under=0' in receipt['command']
        assert '--cov-report=' in receipt['command']
        assert '-m' not in receipt['command'][receipt['command'].index('pytest') + 1 :]
    original = (output / 'result.json').read_bytes()
    assert run_cli(repo, output, url=None, backend='sqlite').returncode != 0
    assert (output / 'result.json').read_bytes() == original


@pytest.mark.parametrize('url', [PG_URL, 'sqlite://', ' '])
def test_sqlite_refuses_every_nonempty_test_database_url(tmp_path: Path, url: str) -> None:
    """Regression: even a sqlite:// value selects the PostgreSQL fixture branch when it is nonempty."""
    repo = project(tmp_path, {'tests/test_a.py': 'def test_a(): pass\n'})
    output = tmp_path / 'evidence'
    result = run_cli(repo, output, url=url, backend='sqlite')
    assert result.returncode != 0
    assert 'SQLite requires no test database URL' in result.stderr
    assert not output.exists()


def test_sqlite_plan_only_does_not_collect_coverage_or_accept_tests(tmp_path: Path) -> None:
    repo = project(
        tmp_path,
        {
            'tests/test_a.py': 'import pytest\n@pytest.mark.slow\ndef test_a(): pass\n',
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite', extra=('--plan-only',))
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    assert result['status'] == 'planned'
    assert result['accepted'] is False
    manifest = json.loads((output / 'manifest.json').read_text())
    assert manifest['inventory']['selected'] == ['tests/test_a.py::test_a']
    assert manifest['inventory']['deselected'] == []
    assert not (output / 'coverage.xml').exists()
    assert not (output / 'collection/record.events.jsonl').read_text()


@pytest.mark.parametrize('problem', ['marker', 'keyword', 'deselection'])
def test_sqlite_refuses_any_narrowed_selection(tmp_path: Path, problem: str) -> None:
    """Regression: a fresh census must not legitimize a filter that removes SQLite's slow tests."""
    if problem == 'deselection':
        hook = (
            'def pytest_collection_modifyitems(config, items):\n'
            '    removed = items.pop()\n'
            '    config.hook.pytest_deselected(items=[removed])\n'
        )
    else:
        option, value = ('markexpr', 'not slow') if problem == 'marker' else ('keyword', 'test_a')
        hook = f'def pytest_configure(config):\n    config.option.{option} = {value!r}\n'
    repo = project(
        tmp_path,
        {
            'tests/test_a.py': (
                'import pytest\ndef test_a(): pass\n@pytest.mark.slow\ndef test_b(): pass\n'
            ),
            'conftest.py': hook,
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite')
    assert completed.returncode != 0
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted'] is False
    assert result['status'] == 'failed'
    assert not (output / 'coverage.xml').exists()


def test_sqlite_never_accepts_passing_tests_with_insufficient_combined_coverage(tmp_path: Path) -> None:
    """Regression: batch thresholds and unrelated nested pytest coverage cannot bypass the 90% gate."""
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': (
                'import subprocess\nimport sys\nfrom insight import direction\n'
                'def test_a():\n'
                '    assert direction(-1) == -1\n'
                '    child = subprocess.run([sys.executable, "-m", "pytest", "-q", "child_case.py"], '
                'capture_output=True)\n'
                '    assert child.returncode == 0, child.stdout\n'
            ),
            'child_case.py': (
                'from insight import direction\ndef test_child_only(): assert direction(1) == 1\n'
            ),
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None, backend='sqlite')
    assert completed.returncode != 0
    result = json.loads((output / 'result.json').read_text())
    assert result['status'] == 'failed'
    assert result['accepted'] is False
    receipt = json.loads((output / 'batch-001/receipt.json').read_text())
    assert receipt['outcomes'] == {'passed': 1}
    assert receipt['complete']
    assert (output / 'batch-001/coverage-data').is_file()


@pytest.mark.parametrize('backend', ['postgresql', 'sqlite'])
def test_nested_runner_cannot_overwrite_parent_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    """Regression: synthetic runner subprocesses must never reuse their enclosing suite's coverage."""
    parent = tmp_path / 'parent-coverage'
    parent.write_bytes(b'unrelated outer coverage sentinel')
    repo = project(
        tmp_path,
        {
            'src/insight/__init__.py': SOURCE,
            'tests/test_a.py': (
                'import os\nfrom pathlib import Path\nfrom insight import direction\n'
                'def test_a():\n'
                '    assert direction(-1) == -1\n'
                '    assert direction(1) == 1\n'
                '    assert "COVERAGE_PROCESS_START" not in os.environ\n'
                '    assert "COV_CORE_DATAFILE" not in os.environ\n'
                '    assert "PYTEST_COV_SENTINEL" not in os.environ\n'
                '    if path := os.environ.get("COVERAGE_FILE"):\n'
                '        assert Path(path).name == "coverage-data"\n'
            ),
        },
    )
    monkeypatch.setenv('COVERAGE_FILE', str(parent))
    monkeypatch.setenv('COVERAGE_PROCESS_START', str(repo / 'pyproject.toml'))
    monkeypatch.setenv('COV_CORE_DATAFILE', str(parent))
    monkeypatch.setenv('PYTEST_COV_SENTINEL', 'outer')
    result = run_cli(
        repo, tmp_path / 'evidence', url=PG_URL if backend == 'postgresql' else None, backend=backend
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert parent.read_bytes() == b'unrelated outer coverage sentinel'
