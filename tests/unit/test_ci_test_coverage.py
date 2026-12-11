"""Real coverage files must retain branches, untouched source, and run provenance."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from coverage import CoverageData
from coverage.exceptions import DataError
from defusedxml import ElementTree as SafeET
from scripts.ci_test_coverage import combine_coverage, validate_coverage
from scripts.ci_test_evidence import digest

CONFIG = """\
[tool.coverage.run]
source = ["src/insight"]
branch = true
[tool.coverage.report]
show_missing = true
skip_covered = false
exclude_also = ["if TYPE_CHECKING:", "if __name__ == .__main__.:"]
"""
SOURCE = """\
def choose(value):
    result = 0
    if value:
        result = 1
    return result
"""


def project(tmp_path: Path) -> tuple[Path, Path]:
    root, output = tmp_path / 'checkout', tmp_path / 'evidence'
    source = root / 'src' / 'insight'
    source.mkdir(parents=True)
    (source / '__init__.py').write_text('')
    (source / 'choice.py').write_text(SOURCE)
    (root / 'pyproject.toml').write_text(CONFIG)
    output.mkdir()
    return root, output


def measure(root: Path, output: Path, name: str, values: tuple[bool, ...]) -> Path:
    batch = output / name
    batch.mkdir()
    data_file = batch / 'coverage-data'
    driver = batch / 'measure.py'
    source = root / 'src' / 'insight' / 'choice.py'
    driver.write_text(
        f'import runpy\nchoose = runpy.run_path({str(source)!r})["choose"]\n'
        f'for value in {values!r}:\n    choose(value)\n'
    )
    # A nested collector must not inherit or replace the outer pytest-cov data.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(('COVERAGE_', 'COV_CORE_', 'PYTEST_COV_'))
    }
    env['COVERAGE_FILE'] = str(data_file)
    completed = subprocess.run(
        [sys.executable, '-m', 'coverage', 'run', '--rcfile', str(root / 'pyproject.toml'), str(driver)],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return data_file


def raw(output: Path, name: str = 'batch') -> Path:
    directory = output / name
    directory.mkdir()
    return directory / 'coverage-data'


def test_combines_only_explicit_branch_inputs_and_preserves_raw_files(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    negative = measure(root, output, 'negative', (False,))
    positive = measure(root, output, 'positive', (True,))
    before = [digest(path) for path in (negative, positive)]
    # A stale, invalid file beside the requested inputs is never discovered.
    raw(output, 'stale').write_text('not current-run coverage')

    result = combine_coverage(root, output, [negative, positive])

    assert result['passed'] is True
    assert result['total'] == 100
    assert result['fail_under'] == 90
    assert [item['sha256'] for item in result['inputs']] == before
    assert [digest(path) for path in (negative, positive)] == before
    assert 'TOTAL' in (output / 'coverage.txt').read_text()
    assert SafeET.parse(output / 'coverage.xml').getroot().get('branch-rate') == '1'
    assert json.loads((output / 'coverage.json').read_text()) == result
    assert validate_coverage(output / 'coverage-combined', root)['branch'] is True
    for name, expected in result['artifacts'].items():
        assert digest(output / name) == expected


def test_unexecuted_branch_fails_even_with_every_statement_covered(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    data_file = measure(root, output, 'positive', (True,))
    before = digest(data_file)

    with pytest.raises(ValueError, match='below required 90%'):
        combine_coverage(root, output, [data_file])

    xml = SafeET.parse(output / 'coverage.xml').getroot()
    assert xml.get('line-rate') == '1'
    assert xml.get('branch-rate') == '0.5'
    receipt = json.loads((output / 'coverage.json').read_text())
    assert receipt['passed'] is False
    assert receipt['total'] < 90
    assert (output / 'coverage-combined').is_file()
    assert digest(data_file) == before


def test_untouched_module_stays_in_aggregate_denominator(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    data_file = measure(root, output, 'complete', (False, True))
    # Add it after measurement: reporting must discover configured source itself,
    # rather than relying on a raw input already mentioning every untouched file.
    unused = root / 'src' / 'insight' / 'untouched.py'
    unused.write_text(''.join(f'VALUE_{number} = {number}\n' for number in range(20)))

    with pytest.raises(ValueError, match='below required 90%'):
        combine_coverage(root, output, [data_file])

    xml = SafeET.parse(output / 'coverage.xml').getroot()
    modules = xml.findall('.//class')
    untouched = [node for node in modules if node.get('filename', '').endswith('untouched.py')]
    assert len(untouched) == 1
    assert untouched[0].get('line-rate') == '0'
    assert 'src/insight/untouched.py' in json.loads((output / 'coverage.json').read_text())['source_files']


def test_valid_empty_branch_input_contributes_no_false_execution(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    empty = raw(output, 'empty')
    data = CoverageData(basename=str(empty))
    data.add_arcs({})
    data.write()
    metadata = validate_coverage(empty, root)
    assert metadata['branch'] is True
    assert metadata['measured_files'] == []
    assert metadata['arcs'] == 0
    complete = measure(root, output, 'complete', (False, True))
    result = combine_coverage(root, output, [empty, complete])
    assert result['total'] == 100
    assert len(result['inputs']) == 2


def test_only_empty_branch_data_cannot_pass(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    empty = raw(output)
    data = CoverageData(basename=str(empty))
    data.add_arcs({})
    data.write()
    with pytest.raises(ValueError, match='below required 90%'):
        combine_coverage(root, output, [empty])
    assert json.loads((output / 'coverage.json').read_text())['total'] == 0


@pytest.mark.parametrize('kind', ['missing', 'empty', 'corrupt', 'sqlite', 'lines', 'empty-lines', 'symlink'])
def test_invalid_measurements_fail_without_repair(tmp_path: Path, kind: str) -> None:
    root, output = project(tmp_path)
    path = raw(output)
    if kind == 'empty':
        path.touch()
    elif kind == 'corrupt':
        path.write_bytes(b'not a coverage database')
    elif kind == 'sqlite':
        with closing(sqlite3.connect(path)) as connection:
            connection.execute('CREATE TABLE unrelated (value TEXT)')
            connection.commit()
    elif kind in ('lines', 'empty-lines'):
        data = CoverageData(basename=str(path))
        lines = {str(root / 'src' / 'insight' / 'choice.py'): [1]} if kind == 'lines' else {}
        data.add_lines(lines)
        data.write()
    elif kind == 'symlink':
        target = measure(root, output, 'valid', (False, True))
        path.symlink_to(target)
    before = path.read_bytes() if path.exists() else None

    with pytest.raises((ValueError, DataError)):
        validate_coverage(path, root)

    assert (path.read_bytes() if path.exists() else None) == before


def test_corrupt_coverage_connection_is_closed_on_validation_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: rejecting corrupt coverage must close the connection opened by the failed read."""
    root, output = project(tmp_path)
    path = raw(output)
    path.write_bytes(b'not a coverage database')
    connections: list[sqlite3.Connection] = []
    original_connect = sqlite3.connect

    def connect(database: str, *, check_same_thread: bool, uri: bool) -> sqlite3.Connection:
        connection = original_connect(database, check_same_thread=check_same_thread, uri=uri)
        connections.append(connection)
        return connection

    monkeypatch.setattr('coverage.sqlitedb.sqlite3.connect', connect)
    try:
        with pytest.raises(DataError):
            validate_coverage(path, root)
        assert connections
        for connection in connections:
            with pytest.raises(sqlite3.ProgrammingError, match='closed'):
                connection.execute('SELECT 1')
    finally:
        for connection in connections:
            connection.close()


def test_foreign_source_is_rejected(tmp_path: Path) -> None:
    root, output = project(tmp_path)
    foreign = tmp_path / 'foreign.py'
    foreign.write_text('VALUE = 1\n')
    path = raw(output)
    data = CoverageData(basename=str(path))
    data.add_arcs({str(foreign): [(-1, 1), (1, -1)]})
    data.write()
    with pytest.raises(ValueError, match='foreign or missing source'):
        validate_coverage(path, root)


@pytest.mark.parametrize('case', ['empty', 'duplicate', 'outside', 'existing'])
def test_combination_requires_fresh_explicit_current_run_inputs(tmp_path: Path, case: str) -> None:
    root, output = project(tmp_path)
    path = measure(root, output, 'complete', (False, True))
    paths = [path]
    if case == 'empty':
        paths = []
    elif case == 'duplicate':
        paths.append(path)
    elif case == 'outside':
        other = tmp_path / 'other'
        other.mkdir()
        paths = [measure(root, other, 'complete', (False, True))]
    else:
        (output / 'coverage-combined').write_text('previous result')
    with pytest.raises(ValueError, match=r'No current-run|Duplicate|outside run|already exists'):
        combine_coverage(root, output, paths)


@pytest.mark.parametrize(
    ('before', 'after'),
    [
        ('branch = true', 'branch = false'),
        ('source = ["src/insight"]', 'source = ["src/insight/choice.py"]'),
        ('show_missing = true', 'show_missing = true\nomit = ["*choice.py"]'),
        ('"if TYPE_CHECKING:"', '"if value:"'),
    ],
)
def test_changed_measurement_or_exclusion_policy_is_rejected(tmp_path: Path, before: str, after: str) -> None:
    root, output = project(tmp_path)
    path = measure(root, output, 'complete', (False, True))
    (root / 'pyproject.toml').write_text(CONFIG.replace(before, after))
    with pytest.raises(ValueError, match='policy changed'):
        combine_coverage(root, output, [path])
