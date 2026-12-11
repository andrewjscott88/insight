"""Validate and combine only this run's successful SQLite batch measurements."""

from __future__ import annotations

import io
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING

from scripts.ci_test_evidence import Record, digest, require, write

if TYPE_CHECKING:
    from coverage import Coverage, CoverageData

POLICY: Record = {
    'run': {'source': ['src/insight'], 'branch': True},
    'report': {
        'show_missing': True,
        'skip_covered': False,
        'exclude_also': ['if TYPE_CHECKING:', 'if __name__ == .__main__.:'],
    },
}
FAIL_UNDER = 90
OUTPUTS = ('coverage-combined', 'coverage.xml', 'coverage.txt', 'coverage.json')


def _policy(root: Path) -> Path:
    config = root / 'pyproject.toml'
    settings = tomllib.loads(config.read_text())
    require(
        settings.get('tool', {}).get('coverage') == POLICY, 'Coverage source/branch/report policy changed'
    )
    source = root / 'src' / 'insight'
    require(source.is_dir() and source.resolve().is_relative_to(root), 'Coverage source is outside checkout')
    return source


def _read_coverage(data_file: Path, root: Path) -> tuple[CoverageData, Record]:
    # Kept lazy: PostgreSQL execution and collection do not require coverage.
    from coverage import CoverageData

    source = _policy(root)
    require(data_file.is_file() and not data_file.is_symlink(), f'Missing or unsafe coverage: {data_file}')
    before = digest(data_file)
    # read_only is significant: normal read() can initialize an empty SQLite file.
    data = CoverageData(basename=str(data_file), read_only=True)
    try:
        data.read()
        require(data.has_arcs(), f'Coverage is not branch data: {data_file}')
        files = sorted(data.measured_files())
        arcs = 0
        for filename in files:
            path = Path(filename)
            require(
                path.is_absolute() and path.is_file() and path.resolve().is_relative_to(source),
                f'Coverage measured a foreign or missing source: {filename}',
            )
            require(data.file_tracer(filename) == '', f'Unexpected coverage file tracer: {filename}')
            measured = data.arcs(filename)
            require(measured is not None, f'Unreadable branch measurement: {filename}')
            if measured is not None:
                arcs += len(measured)
        # Read the context table too, including for a legitimate empty branch dataset.
        data.measured_contexts()
        require(digest(data_file) == before, f'Coverage changed while reading: {data_file}')
        return data, {
            'path': str(data_file),
            'sha256': before,
            'branch': True,
            'measured_files': [str(Path(filename).relative_to(root)) for filename in files],
            'arcs': arcs,
        }
    finally:
        # A corrupt file can fail while entering coverage's SQLite context.
        # Closing preserves the data object, which reopens when update() reads it.
        data.close(force=True)


def validate_coverage(data_file: Path, root: Path) -> Record:
    """Reject missing, unreadable, statement-only, or foreign-source measurements."""
    _, metadata = _read_coverage(data_file.absolute(), root.resolve())
    return metadata


def _reporter(root: Path, target: Path, source: Path) -> Coverage:
    from coverage import Coverage

    reporter = Coverage(config_file=str(root / 'pyproject.toml'), data_file=str(target))
    require(reporter.get_option('run:branch') is True, 'Coverage branch configuration changed')
    # Resolve the same configured directory, so callers need not change the process cwd.
    reporter.set_option('run:source', [str(source)])
    return reporter


def combine_coverage(root: Path, output: Path, paths: list[Path]) -> Record:
    """Retain all raw inputs and write an explicit branch union before the 90% gate."""
    from coverage.files import find_python_files
    from coverage.results import should_fail_under

    root, output = root.resolve(), output.resolve()
    source = _policy(root)
    require(output.is_dir() and not output.is_relative_to(root), 'Coverage output must be outside checkout')
    require(bool(paths), 'No current-run coverage inputs')
    require(len({path.resolve() for path in paths}) == len(paths), 'Duplicate coverage inputs')
    require(all(path.resolve().is_relative_to(output) for path in paths), 'Coverage input is outside run')
    require(
        all(not (output / name).exists() and not (output / name).is_symlink() for name in OUTPUTS),
        'Coverage aggregate already exists',
    )
    inputs = [_read_coverage(path.absolute(), root) for path in paths]

    reporter = _reporter(root, output / 'coverage-combined', source)
    combined = reporter.get_data()
    combined.add_arcs({})
    # update() raises on each bad input; combine() can warn and skip unreadable files.
    for data, _ in inputs:
        combined.update(data)
    # report() alone sees measured_files only. Use coverage's own configured-source
    # discovery to retain untouched modules, with the unchanged namespace default.
    source_files = sorted(find_python_files(str(source), include_namespace_packages=False))
    require(bool(source_files), 'Coverage source has no Python files')
    require(
        all(Path(filename).resolve().is_relative_to(source) for filename in source_files),
        'Coverage source contains a path outside checkout',
    )
    combined.touch_files(source_files)
    reporter.save()
    buffer = io.StringIO()
    total = reporter.report(file=buffer)
    (output / 'coverage.txt').write_text(buffer.getvalue())
    reporter.xml_report(outfile=str(output / 'coverage.xml'))
    precision = reporter.get_option('report:precision')
    if not isinstance(precision, int):
        raise ValueError('Coverage report precision is not an integer')
    # Match pytest-cov's existing --cov-fail-under=90 rounding policy exactly.
    passed = not should_fail_under(total, FAIL_UNDER, precision)
    result: Record = {
        'format': 1,
        'policy': POLICY,
        'config_sha256': digest(root / 'pyproject.toml'),
        'inputs': [metadata for _, metadata in inputs],
        'source_files': [str(Path(filename).relative_to(root)) for filename in source_files],
        'total': total,
        'fail_under': FAIL_UNDER,
        'precision': precision,
        'passed': passed,
        'artifacts': {name: digest(output / name) for name in OUTPUTS if name != 'coverage.json'},
    }
    for path, (_, metadata) in zip(paths, inputs, strict=True):
        require(digest(path) == metadata['sha256'], f'Coverage changed while combining: {path}')
    write(output / 'coverage.json', result)
    print(buffer.getvalue(), end='')
    require(passed, f'Combined coverage {total:.2f}% is below required {FAIL_UNDER}%')
    return result
