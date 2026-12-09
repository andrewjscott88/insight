"""Temporary local CodeQL baseline comparison; never upload a baseline or print SARIF evidence.

The required PR analysis runs first. Reuse its exact CLI and installed query packs, then compare only
bounded metadata from a separate pinned-main database. These are local fingerprint matches, not
GitHub's server-side baseline states. Remove this helper and its workflow steps after diagnosis.

Official configuration and output contracts:
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-create
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-analyze
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from urllib.parse import unquote, urlsplit

BASE_COMMIT = '6d38bf087c798a33f97c363c364c246c4ef3aefd'
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_RESULTS = 1_000
CONFIG = 'queries:\n  - uses: security-extended\n'
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9./ _-]*')
RULE = re.compile(r'[A-Za-z0-9][A-Za-z0-9/_.-]*')
FINGERPRINT = re.compile(r'[0-9a-fA-F]{1,64}(?::[1-9][0-9]{0,8})?')


class DiagnosticError(ValueError):
    """An unavailable comparison must fail without copying untrusted report or CLI text."""


@dataclass(frozen=True, order=True)
class Component:
    name: str
    version: str


@dataclass(frozen=True)
class Finding:
    component: str
    rule: str
    path: str
    line: int
    fingerprint: str

    def identity(self) -> tuple[str, str, str, str]:
        return self.component, self.rule, self.path, self.fingerprint


@dataclass(frozen=True)
class Report:
    driver: Component
    components: tuple[Component, ...]
    findings: tuple[Finding, ...]


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DiagnosticError('invalid report')
    return cast(dict[str, object], value)


def _array(value: object, maximum: int) -> list[object]:
    if not isinstance(value, list) or len(value) > maximum:
        raise DiagnosticError('invalid report')
    return cast(list[object], value)


def _text(value: object, pattern: re.Pattern[str], maximum: int = 128) -> str:
    if not isinstance(value, str) or len(value) > maximum or pattern.fullmatch(value) is None:
        raise DiagnosticError('invalid metadata')
    return value


def _component(value: object) -> Component:
    component = _object(value)
    semantic = component.get('semanticVersion')
    version = _text(component.get('version', semantic), VERSION, 64)
    if semantic is not None and _text(semantic, VERSION, 64) != version:
        raise DiagnosticError('ambiguous component version')
    return Component(_text(component.get('name'), NAME), version)


def _path(value: object, repository: Path) -> str:
    if not isinstance(value, str) or len(value) > 4096:
        raise DiagnosticError('invalid location')
    try:
        parts = urlsplit(value)
        if parts.scheme not in {'', 'file'} or parts.netloc or parts.query or parts.fragment:
            raise DiagnosticError('invalid location')
        decoded = unquote(parts.path, errors='strict')
        if any(ord(character) < 32 for character in decoded):
            raise DiagnosticError('invalid location')
        relative = (repository / decoded).resolve().relative_to(repository).as_posix()
        if not relative or len(relative) > 512:
            raise DiagnosticError('invalid location')
        return relative
    except (OSError, UnicodeError, ValueError) as exc:
        raise DiagnosticError('invalid location') from exc


def _read_json(path: Path) -> object:
    if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise DiagnosticError('missing or oversized report')
    with gzip.open(path, 'rb') if path.suffix == '.gz' else path.open('rb') as stream:
        content = stream.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise DiagnosticError('oversized decompressed report')
    value: object = json.loads(content.decode('utf-8'))
    return value


def uploaded_report(directory: Path) -> Path:
    """The pinned upload action writes a combined upload.sarif, possibly gzip-compressed."""
    candidates = [directory / name for name in ('upload.sarif', 'upload.sarif.gz')]
    present = [path for path in candidates if path.is_file()]
    if len(present) != 1:
        raise DiagnosticError('one postprocessed upload required')
    return present[0]


def read_report(path: Path, repository: Path) -> Report:
    """Select one Python run from combined SARIF; discard all evidence and other languages."""
    runs = _array(_object(_read_json(path)).get('runs'), 8)
    python_runs: list[dict[str, object]] = []
    for item in runs:
        candidate = _object(item)
        extensions = _array(_object(candidate.get('tool')).get('extensions', []), 32)
        if any(_object(extension).get('name') == 'codeql/python-queries' for extension in extensions):
            python_runs.append(candidate)
    if len(python_runs) != 1:
        raise DiagnosticError('one Python run required')
    run = python_runs[0]
    tool = _object(run.get('tool'))
    driver = _component(tool.get('driver'))
    if not driver.name.startswith('CodeQL'):
        raise DiagnosticError('CodeQL required')
    extensions = _array(tool.get('extensions'), 32)
    components = tuple(sorted(_component(item) for item in extensions))
    if len({item.name for item in components}) != len(components):
        raise DiagnosticError('duplicate query components')
    if 'codeql/python-queries' not in {item.name for item in components}:
        raise DiagnosticError('Python query component required')
    rules: dict[str, str] = {}
    for item in [tool['driver'], *extensions]:
        component = _component(item)
        for entry in _array(_object(item).get('rules', []), 10_000):
            rule = _text(_object(entry).get('id'), RULE, 256)
            if rule in rules and rules[rule] != component.name:
                raise DiagnosticError('ambiguous rule component')
            rules[rule] = component.name
    root = repository.resolve()
    findings: list[Finding] = []
    for entry in _array(run.get('results'), MAX_RESULTS):
        result = _object(entry)
        reference = _object(result.get('rule', {}))
        rule = _text(result.get('ruleId', reference.get('id')), RULE, 256)
        if rule not in rules:
            raise DiagnosticError('unknown query rule')
        locations = _array(result.get('locations'), 1)
        if len(locations) != 1:
            raise DiagnosticError('one primary location required')
        physical = _object(_object(locations[0]).get('physicalLocation'))
        line = _object(physical.get('region')).get('startLine')
        if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= 10_000_000:
            raise DiagnosticError('invalid line')
        fingerprint = _text(
            _object(result.get('partialFingerprints')).get('primaryLocationLineHash'), FINGERPRINT
        )
        findings.append(
            Finding(
                rules[rule],
                rule,
                _path(_object(physical.get('artifactLocation')).get('uri'), root),
                line,
                fingerprint,
            )
        )
    return Report(driver, components, tuple(findings))


def compare(current: Report, baseline: Report, expected_version: str) -> list[dict[str, object]]:
    """Compare fingerprints, never line offsets or GitHub's unavailable baseline state."""
    expected = _text(expected_version, VERSION, 64)
    if current.driver != baseline.driver or current.driver.version != expected:
        raise DiagnosticError('CLI version mismatch')
    if current.components != baseline.components:
        raise DiagnosticError('query component version mismatch')
    rows: list[dict[str, object]] = [
        {
            'diagnostic': 'local-fingerprint-comparison-not-github-baseline-state',
            'baseline_commit': BASE_COMMIT,
            'driver': asdict(current.driver),
            'components': [asdict(item) for item in current.components],
        }
    ]
    known: dict[tuple[str, str, str, str], set[int]] = {}
    for finding in baseline.findings:
        known.setdefault(finding.identity(), set()).add(finding.line)
    for finding in current.findings:
        matches = sorted(known.get(finding.identity(), set()))
        if len(matches) > 16:
            raise DiagnosticError('ambiguous baseline locations')
        rows.append(
            {
                'component': finding.component,
                'rule': finding.rule,
                'path': finding.path,
                'line': finding.line,
                'primaryLocationLineHash': finding.fingerprint,
                'local_comparison': 'matched-baseline' if matches else 'unmatched-local-baseline',
                'baseline_lines': matches,
            }
        )
    return rows


def _capture(command: list[str], cwd: Path) -> str:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, check=True, timeout=30)
    if len(result.stdout) > 65_536:
        raise DiagnosticError('oversized command metadata')
    return result.stdout


def diagnose(
    codeql: Path,
    expected_version: str,
    current_sarif_directory: Path,
    baseline_root: Path,
    repository: Path,
    temporary_directory: Path,
) -> list[dict[str, object]]:
    """Create and analyze an isolated local database with the already installed CLI and packs."""
    current = read_report(uploaded_report(current_sarif_directory), repository)
    if current.driver.version != _text(expected_version, VERSION, 64):
        raise DiagnosticError('init CLI version mismatch')
    if _capture(['git', 'rev-parse', 'HEAD'], baseline_root).strip() != BASE_COMMIT:
        raise DiagnosticError('baseline commit mismatch')
    version = _object(json.loads(_capture([str(codeql), 'version', '--format=json'], repository)))
    if version.get('version') != expected_version:
        raise DiagnosticError('installed CLI version mismatch')
    # The explicit language and local installed packs need no API credentials or new dependency download.
    environment = {key: value for key, value in os.environ.items() if key not in {'GITHUB_TOKEN', 'GH_TOKEN'}}
    with TemporaryDirectory(prefix='insight-codeql-baseline-', dir=temporary_directory) as name:
        work = Path(name)
        config = work / 'config.yml'
        config.write_text(CONFIG, encoding='utf-8')
        database = work / 'database'
        report = work / 'baseline.sarif'
        commands = [
            [
                str(codeql),
                'database',
                'create',
                str(database),
                '--language=python',
                '--build-mode=none',
                f'--source-root={baseline_root.resolve()}',
                f'--codescanning-config={config}',
                '--threads=2',
                '--ram=4096',
            ],
            [
                str(codeql),
                'database',
                'analyze',
                str(database),
                '--format=sarif-latest',
                f'--output={report}',
                '--sarif-group-rules-by-pack',
                '--no-sarif-add-snippets',
                '--no-sarif-add-file-contents',
                '--no-download',
                '--threads=2',
                '--ram=4096',
            ],
        ]
        with (work / 'local-cli.log').open('wb') as log:
            for command in commands:
                subprocess.run(
                    command,
                    cwd=baseline_root,
                    env=environment,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    check=True,
                    timeout=600,
                )
        baseline = read_report(report, baseline_root)
        return compare(current, baseline, expected_version)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--codeql', type=Path, required=True)
    parser.add_argument('--expected-version', required=True)
    parser.add_argument('--pull-request-sarif-directory', type=Path, required=True)
    parser.add_argument('--baseline-root', type=Path, required=True)
    parser.add_argument('--repository-root', type=Path, default=Path.cwd())
    parser.add_argument('--temporary-directory', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        rows = diagnose(
            args.codeql,
            args.expected_version,
            args.pull_request_sarif_directory,
            args.baseline_root,
            args.repository_root,
            args.temporary_directory,
        )
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        # Neither parser errors nor CLI output may copy source, messages or credential values into CI.
        print('{"diagnostic": "local-baseline-comparison-unavailable"}')
        return 1
    for row in rows:
        print(json.dumps(row, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
