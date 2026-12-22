"""Exercise the real batch CLI on isolated, database-free pytest projects and check workflow policy."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from scripts.ci_test_batches import HELPERS

ROOT = Path(__file__).resolve().parents[2]
PG_URL = 'postgresql+psycopg://example:synthetic@127.0.0.1:5432/postgres'


def project(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / 'repo'
    (repo / 'scripts').mkdir(parents=True)
    (repo / 'src/insight').mkdir(parents=True)
    (repo / 'src/insight/__init__.py').write_text('')
    (repo / '.gitignore').write_text('__pycache__/\n.pytest_cache/\n')
    (repo / 'requirements-dev.lock').write_text(
        '# Synthetic fixture; uses the installed locked test runtime.\n'
    )
    (repo / 'pyproject.toml').write_text(
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
        'addopts = ["-ra", "--strict-markers", "--strict-config", "--import-mode=importlib"]\n'
        'xfail_strict = true\nmarkers = ["slow: intentionally excluded by the existing PG policy"]\n'
        '\n[tool.coverage.run]\nsource = ["src/insight"]\nbranch = true\n'
        '\n[tool.coverage.report]\nshow_missing = true\nskip_covered = false\n'
        'exclude_also = ["if TYPE_CHECKING:", "if __name__ == .__main__.:"]\n'
    )
    for name in HELPERS:
        shutil.copyfile(ROOT / 'scripts' / name, repo / 'scripts' / name)
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    for args in (
        ['init', '-q'],
        ['add', '.'],
        [
            '-c',
            'user.name=CI fixture',
            '-c',
            'user.email=fixture@example.invalid',
            '-c',
            'commit.gpgsign=false',
            'commit',
            '-qm',
            'fixture',
        ],
    ):
        subprocess.run(['git', *args], cwd=repo, check=True, capture_output=True)
    return repo


def run_cli(
    repo: Path,
    output: Path,
    *,
    url: str | None = PG_URL,
    extra: tuple[str, ...] = (),
    backend: str = 'postgresql',
) -> subprocess.CompletedProcess[str]:
    # These isolated projects must not collect into the outer suite's batch coverage file.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('COVERAGE_', 'COV_CORE_', 'PYTEST_COV_'))
    }
    env['PYTHONPATH'] = os.pathsep.join((str(repo / 'src'), str(repo)))
    if url is None:
        env.pop('INSIGHT_TEST_DATABASE_URL', None)
    else:
        env['INSIGHT_TEST_DATABASE_URL'] = url
    return subprocess.run(
        [
            sys.executable,
            '-m',
            'scripts.ci_test_batches',
            '--output',
            str(output),
            *(['--backend', backend] if backend != 'postgresql' else []),
            *extra,
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


MAIN = """import os
import subprocess
import sys
import pytest

@pytest.mark.parametrize('value', [1, 2], ids=['a::b.[c]&<>', 'plain'])
def test_parameter(value):
    assert value in [1, 2]

def test_backend_is_preserved():
    assert os.environ['INSIGHT_TEST_DATABASE_URL'].startswith('postgresql+psycopg://')

def test_nested_pytest_cannot_overwrite_parent_record():
    child = subprocess.run([sys.executable, '-m', 'pytest', '-q', 'child_case.py'], capture_output=True)
    assert child.returncode == 0, child.stdout

def test_runtime_skip():
    pytest.skip('explicit runtime opt in & <reason>')

@pytest.fixture
def unavailable():
    pytest.skip('explicit setup opt in')

def test_setup_skip(unavailable):
    assert False
"""


def test_real_cli_preserves_complete_identity_across_multiple_sessions(tmp_path: Path) -> None:
    """Regression: file batching must retain skip-only/all-slow files and exact unusual parameter IDs."""
    files = {
        'tests/test_main.py': MAIN,
        'child_case.py': 'def test_child():\n    assert True\n',
        'tests/test_skipped.py': (
            "import pytest\npytest.skip('explicit module opt in', allow_module_level=True)\n"
        ),
        'tests/test_slow.py': (
            'import pytest\npytestmark = pytest.mark.slow\ndef test_a(): pass\ndef test_b(): pass\n'
        ),
        **{f'tests/test_tiny_{number:02}.py': 'def test_value():\n    assert True\n' for number in range(13)},
    }
    repo = project(tmp_path, files)
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted']
    assert result['status'] == 'complete_pass'
    assert result['source']['database_backend'] == 'postgresql'
    assert result['batches'] == 2
    assert result['files'] == 16
    assert result['selected'] == 19
    assert result['deselected'] == 2
    assert result['runtime_outcomes'] == {'passed': 17, 'skipped': 2}
    assert result['junit_outcomes'] == {'passed': 17, 'skipped': 3}
    outcomes = json.loads((output / 'node-outcomes.json').read_text())
    assert 'tests/test_main.py::test_parameter[a::b.[c]&<>]' in outcomes
    assert not any('test_child' in node for node in outcomes)
    assert 'example:synthetic' not in (output / 'result.json').read_text()
    original = (output / 'result.json').read_bytes()
    assert run_cli(repo, output).returncode != 0
    assert (output / 'result.json').read_bytes() == original


@pytest.mark.parametrize('backend', ['postgresql', 'sqlite'])
def test_generated_pytest_cache_cannot_change_the_documentation_census(tmp_path: Path, backend: str) -> None:
    """Regression: a cache README created after collection became an extra test in a later batch."""
    documentation = """from pathlib import Path
import pytest
from insight.example import answer

ROOT = Path(__file__).resolve().parents[1]
# Give the synthetic manifest the same node IDs and order on Windows and Linux.
MARKDOWN = sorted(ROOT.rglob('*.md'), key=lambda path: path.as_posix())

@pytest.mark.parametrize('document', MARKDOWN, ids=lambda path: path.relative_to(ROOT).as_posix())
def test_relative_links_resolve(document, cache):
    assert document.read_text()
    assert answer() == 42
    cache.set('regression/dynamic_markdown', True)
"""
    repo = project(
        tmp_path,
        {
            'README.md': '# Synthetic project\n',
            'docs/guide.md': '# Authored guide\n',
            'src/insight/example.py': 'def answer():\n    return 42\n',
            **{
                f'tests/test_a{number:02}.py': (
                    'from insight.example import answer\ndef test_answer():\n    assert answer() == 42\n'
                )
                for number in range(12)
            },
            'tests/test_z_docs.py': documentation,
        },
    )
    output = tmp_path / 'evidence'
    completed = run_cli(repo, output, url=None if backend == 'sqlite' else PG_URL, backend=backend)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads((output / 'result.json').read_text())
    assert result['accepted'] is True
    assert result['batches'] == 2
    assert result['selected'] == 14
    assert result['runtime_outcomes'] == {'passed': 14}
    manifest = json.loads((output / 'manifest.json').read_text())
    assert manifest['batches'][1]['selected'] == [
        'tests/test_z_docs.py::test_relative_links_resolve[README.md]',
        'tests/test_z_docs.py::test_relative_links_resolve[docs/guide.md]',
    ]
    assert not (repo / '.pytest_cache').exists()


@pytest.mark.parametrize('url', [None, 'sqlite://'])
def test_pg_runner_refuses_a_missing_or_sqlite_database_url(tmp_path: Path, url: str | None) -> None:
    repo = project(tmp_path, {'tests/test_a.py': 'def test_a(): pass\n'})
    output = tmp_path / 'evidence'
    result = run_cli(repo, output, url=url)
    assert result.returncode != 0
    assert 'must select PostgreSQL' in result.stderr
    assert not output.exists()


def test_plan_only_is_explicitly_not_an_accepted_test_run(tmp_path: Path) -> None:
    repo = project(tmp_path, {'tests/test_a.py': 'def test_a(): pass\n'})
    output = tmp_path / 'evidence'
    result = run_cli(repo, output, extra=('--plan-only',))
    assert result.returncode == 0, result.stdout + result.stderr
    receipt = json.loads((output / 'result.json').read_text())
    assert receipt['status'] == 'planned'
    assert receipt['accepted'] is False
    assert not (output / 'junit-postgres.xml').exists()
    assert not (output / 'collection/record.events.jsonl').read_text()


@pytest.mark.parametrize(
    'problem', ['process-exit', 'collection-error', 'changed-selection', 'source-drift', 'manifest-tamper']
)
def test_cli_never_accepts_a_partial_process_or_changed_source(tmp_path: Path, problem: str) -> None:
    """Regression: green-looking records cannot hide a failed process, missing test or changed checkout."""
    files = {'tests/test_a.py': 'def test_a(): pass\ndef test_b(): pass\n'}
    if problem == 'process-exit':
        files['conftest.py'] = (
            'import pytest\n@pytest.hookimpl(trylast=True)\n'
            'def pytest_sessionfinish(session):\n'
            '    if not session.config.option.collectonly: session.exitstatus = 7\n'
        )
    elif problem == 'collection-error':
        files['tests/test_broken.py'] = "raise RuntimeError('synthetic collection error')\n"
    elif problem == 'changed-selection':
        files['conftest.py'] = (
            'def pytest_collection_modifyitems(config, items):\n'
            '    if not config.option.collectonly:\n'
            '        removed = items.pop()\n'
            '        config.hook.pytest_deselected(items=[removed])\n'
        )
    elif problem == 'source-drift':
        files['tests/test_a.py'] = (
            'from pathlib import Path\ndef test_a():\n'
            '    path = Path("pyproject.toml")\n'
            '    path.write_text(path.read_text() + "\\n")\n'
        )
    else:
        files['tests/test_a.py'] = (
            'from pathlib import Path\ndef test_a(request):\n'
            '    record = Path(request.config.getoption("ci_batch_record"))\n'
            '    (record.parents[1] / "manifest.json").write_text("{}")\n'
        )
    repo = project(tmp_path, files)
    output = tmp_path / 'evidence'
    result = run_cli(repo, output)
    assert result.returncode != 0
    receipt = json.loads((output / 'result.json').read_text())
    assert receipt['status'] == 'failed'
    assert receipt['accepted'] is False
    assert not (output / 'junit-postgres.xml').exists()


def test_evidence_cannot_be_written_inside_the_checkout(tmp_path: Path) -> None:
    repo = project(tmp_path, {'tests/test_a.py': 'def test_a(): pass\n'})
    result = run_cli(repo, repo / 'evidence')
    assert result.returncode != 0
    assert 'outside the checkout' in result.stderr
    assert not (repo / 'evidence').exists()


def test_workflow_keeps_sqlite_coverage_races_and_timeouts() -> None:
    """Regression: process boundaries must not remove tests, weaken coverage or alter ADR 0085 budgets."""
    jobs = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']
    sqlite, postgres = jobs['test'], jobs['test-postgres']
    assert sqlite['timeout-minutes'] == 75
    assert postgres['timeout-minutes'] == 60
    assert any(
        step.get('run')
        == 'python -m scripts.ci_test_batches --backend sqlite --output "${RUNNER_TEMP}/sqlite-batches"'
        for step in sqlite['steps']
    )
    sqlite_artifact = sqlite['steps'][-1]
    assert sqlite_artifact['if'] == 'always()'
    assert sqlite_artifact['with']['name'] == 'test-results-${{ matrix.python-version }}'
    assert sqlite_artifact['with']['retention-days'] == 90
    assert '${{ runner.temp }}/sqlite-batches/' in sqlite_artifact['with']['path']
    race = next(step['run'] for step in postgres['steps'] if 'race pass' in step.get('run', ''))
    assert 'set -euo pipefail' in race
    assert 'for iteration in $(seq 1 20); do' in race
    assert "test_file='tests/unit/test_digest_publication_atomicity.py'" in race
    assert "test_name='test_parallel_same_slot_publishers_share_one_snapshot_and_audit'" in race
    assert 'pytest "${test_file}::${test_name}" -q --junitxml="junit-postgres-race-${iteration}.xml"' in race
    command = next(
        step['run'] for step in postgres['steps'] if 'scripts.ci_test_batches' in step.get('run', '')
    )
    assert command == 'python -m scripts.ci_test_batches --output "${RUNNER_TEMP}/postgres-batches"'
    assert postgres['env']['INSIGHT_TEST_DATABASE_URL'].startswith('postgresql+psycopg://')
    artifact = postgres['steps'][-1]
    assert artifact['if'] == 'always()'
    assert artifact['with']['retention-days'] == 90
    assert '${{ runner.temp }}/postgres-batches/' in artifact['with']['path']
    assert 'junit-postgres-race-*.xml' in artifact['with']['path']
