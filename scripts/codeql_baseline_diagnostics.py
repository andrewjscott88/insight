"""Temporary local CodeQL baseline comparison; never upload a baseline or print SARIF evidence.

The required PR analysis runs first. Reuse its exact CLI and installed query packs, then compare only
bounded metadata from a separate pinned-main database. These are local fingerprint matches, not
GitHub's server-side baseline states. Remove this helper and its workflow steps after diagnosis.

Official configuration and output contracts:
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-create
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-analyze
https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output
https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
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
from enum import StrEnum
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal, cast
from urllib.parse import unquote, urlsplit

BASE_COMMIT = '6d38bf087c798a33f97c363c364c246c4ef3aefd'
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_RESULTS = 1_000
CONFIG = 'queries:\n  - uses: security-extended\n'
PYTHON_QUERIES = 'codeql/python-queries'
ACTIONS_QUERIES = 'codeql/actions-queries'
# These are the zero-rule data-extension libraries in the CLI 2.27.6 bundle, verified against
# https://github.com/github/codeql/tree/ddc0325ff08acb437bfaf503904ab96360fb169a
# The pinned action creates only the additional 0.0.0 PR-diff library in src/analyze.ts:
# https://github.com/github/codeql-action/blob/915412ff23e8b7659517e607487dbeae018f2934/src/analyze.ts
BUNDLE_REVISION = 'ddc0325ff08acb437bfaf503904ab96360fb169a'
PYTHON_LIBRARIES = frozenset({'codeql/python-all', 'codeql/threat-models'})
ACTIONS_LIBRARIES = frozenset({'codeql/actions-all', 'codeql/javascript-all'})
LIBRARY_VERSIONS = {
    'codeql/python-all': f'7.2.11+{BUNDLE_REVISION}',
    'codeql/threat-models': f'1.1.3+{BUNDLE_REVISION}',
    'codeql/actions-all': f'0.7.3+{BUNDLE_REVISION}',
    'codeql/javascript-all': f'3.0.2+{BUNDLE_REVISION}',
    'codeql-action/pr-diff-range': '0.0.0',
}
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9./ _-]*')
INVENTORY_NAME = re.compile(r'(?:CodeQL(?: command-line toolchain)?|[A-Za-z0-9][A-Za-z0-9/_.-]*)')
RULE = re.compile(r'[A-Za-z0-9][A-Za-z0-9/_.-]*')
FINGERPRINT = re.compile(r'[0-9a-fA-F]{1,64}(?::[1-9][0-9]{0,8})?')
GUID = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')


class DiagnosticCode(StrEnum):
    REPORT = 'invalid report'
    METADATA = 'invalid metadata'
    COMPONENT_VERSION = 'invalid component version'
    COMPONENT_CONFLICT = 'ambiguous component version'
    LOCATION = 'invalid location'
    REPORT_FILE = 'missing or oversized report'
    REPORT_SIZE = 'oversized decompressed report'
    UPLOAD_FILE = 'one postprocessed upload required'
    PYTHON_RUN = 'one Python run required'
    DRIVER = 'CodeQL required'
    COMPONENT_DUPLICATE = 'duplicate query components'
    COMPONENT_SCOPE = 'unexpected query component'
    COMPONENT_DEPENDENCY = 'missing or unrelated library component'
    PYTHON_COMPONENT = 'Python query component required'
    RULE_COMPONENT = 'ambiguous rule component'
    RULE_REFERENCE = 'invalid rule reference'
    RULE_SET = 'Python query rule set mismatch'
    RULE_ID = 'invalid query rule identifier'
    RULE_UNKNOWN = 'unknown query rule'
    PRIMARY_LOCATION = 'one primary location required'
    PRIMARY_LINE = 'invalid line'
    FINGERPRINT = 'invalid primary fingerprint'
    CLI_VERSION = 'CLI version mismatch'
    PACK_VERSION = 'query component version mismatch'
    BASELINE_LOCATION = 'ambiguous baseline locations'
    COMMAND_METADATA = 'oversized command metadata'
    INIT_VERSION = 'init CLI version mismatch'
    BASE_COMMIT = 'baseline commit mismatch'
    INSTALLED_VERSION = 'installed CLI version mismatch'
    IO_FAILURE = 'local input unavailable'
    INVALID_DATA = 'invalid local structured data'
    COMMAND_FAILURE = 'local command failed'
    COMMAND_TIMEOUT = 'local command timed out'
    UNAVAILABLE = 'diagnostic unavailable'


class DiagnosticPhase(StrEnum):
    READ_CURRENT = 'read-current-report'
    VERIFY_BASE = 'verify-pinned-main'
    VERIFY_CLI = 'verify-installed-cli'
    PREPARE = 'prepare-local-baseline'
    CREATE = 'create-local-baseline'
    ANALYZE = 'analyze-local-baseline'
    READ_BASELINE = 'read-local-baseline-report'
    COMPARE = 'compare-local-metadata'


@dataclass
class DiagnosticState:
    phase: DiagnosticPhase = DiagnosticPhase.READ_CURRENT
    component_inventory: tuple[ComponentInventory, ...] = ()


class DiagnosticError(ValueError):
    """An unavailable comparison must fail without copying untrusted report or CLI text."""

    def __init__(self, code: DiagnosticCode) -> None:
        self.code = code
        super().__init__(self.code.value)


@dataclass(frozen=True, order=True)
class Component:
    name: str
    version: str


@dataclass(frozen=True)
class ComponentInventory:
    kind: Literal['driver', 'extension']
    index: int | None
    name: str | None
    version: str | None
    rule_count: int | None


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
    rules: tuple[tuple[str, str, bool], ...]
    findings: tuple[Finding, ...]


def _object(value: object, *, code: DiagnosticCode = DiagnosticCode.REPORT) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DiagnosticError(code)
    return cast(dict[str, object], value)


def _array(value: object, maximum: int) -> list[object]:
    if not isinstance(value, list) or len(value) > maximum:
        raise DiagnosticError(DiagnosticCode.REPORT)
    return cast(list[object], value)


def _text(
    value: object,
    pattern: re.Pattern[str],
    maximum: int = 128,
    *,
    code: DiagnosticCode = DiagnosticCode.METADATA,
) -> str:
    if not isinstance(value, str) or len(value) > maximum or pattern.fullmatch(value) is None:
        raise DiagnosticError(code)
    return value


def _component(value: object) -> Component:
    component = _object(value)
    semantic = component.get('semanticVersion')
    version = _text(component.get('version', semantic), VERSION, 64, code=DiagnosticCode.COMPONENT_VERSION)
    if (
        semantic is not None
        and _text(semantic, VERSION, 64, code=DiagnosticCode.COMPONENT_VERSION) != version
    ):
        raise DiagnosticError(DiagnosticCode.COMPONENT_CONFLICT)
    return Component(_text(component.get('name'), NAME), version)


def _path(value: object, repository: Path) -> str:
    if not isinstance(value, str) or len(value) > 4096:
        raise DiagnosticError(DiagnosticCode.LOCATION)
    try:
        parts = urlsplit(value)
        if parts.scheme not in {'', 'file'} or parts.netloc or parts.query or parts.fragment:
            raise DiagnosticError(DiagnosticCode.LOCATION)
        decoded = unquote(parts.path, errors='strict')
        if any(ord(character) < 32 for character in decoded):
            raise DiagnosticError(DiagnosticCode.LOCATION)
        relative = (repository / decoded).resolve().relative_to(repository).as_posix()
        if not relative or len(relative) > 512:
            raise DiagnosticError(DiagnosticCode.LOCATION)
        return relative
    except (OSError, UnicodeError, ValueError) as exc:
        raise DiagnosticError(DiagnosticCode.LOCATION) from exc


def _read_json(path: Path) -> object:
    if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise DiagnosticError(DiagnosticCode.REPORT_FILE)
    with gzip.open(path, 'rb') if path.suffix == '.gz' else path.open('rb') as stream:
        content = stream.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise DiagnosticError(DiagnosticCode.REPORT_SIZE)
    value: object = json.loads(content.decode('utf-8'))
    return value


def uploaded_report(directory: Path) -> Path:
    """The pinned upload action writes a combined upload.sarif, possibly gzip-compressed."""
    candidates = [directory / name for name in ('upload.sarif', 'upload.sarif.gz')]
    present = [path for path in candidates if path.is_file()]
    if len(present) != 1:
        raise DiagnosticError(DiagnosticCode.UPLOAD_FILE)
    return present[0]


def _indexed(values: list[object], index: object) -> dict[str, object]:
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(values):
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    return _object(values[index])


def _by_guid(values: list[object], value: object) -> dict[str, object]:
    guid = _text(value, GUID, 36, code=DiagnosticCode.RULE_REFERENCE).lower()
    matches = [item for item in values if str(_object(item).get('guid', '')).lower() == guid]
    if len(matches) != 1:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    return _object(matches[0])


def _referenced_rule(result: dict[str, object], tool: dict[str, object]) -> tuple[Component, str]:
    """Use SARIF component/rule indices or GUIDs; names and IDs never choose a component."""
    reference = _object(result.get('rule', {}))
    component_reference = _object(reference.get('toolComponent', {}))
    extensions = _array(tool.get('extensions'), 32)
    if 'index' in component_reference:
        record = _indexed(extensions, component_reference['index'])
    elif 'guid' in component_reference:
        record = _by_guid([tool['driver'], *extensions], component_reference['guid'])
    else:
        record = _object(tool['driver'])
    component = _component(record)
    if (
        'guid' in component_reference
        and _by_guid([tool['driver'], *extensions], component_reference['guid']) is not record
    ):
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    if 'name' in component_reference and component_reference['name'] != component.name:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)

    entries = _array(record.get('rules', []), 10_000)
    index = reference.get('index', result.get('ruleIndex'))
    if 'index' in reference and 'ruleIndex' in result and reference['index'] != result['ruleIndex']:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    if 'index' in reference or 'ruleIndex' in result:
        descriptor = _indexed(entries, index)
    elif 'guid' in reference:
        descriptor = _by_guid(entries, reference['guid'])
    else:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    if 'ruleIndex' in result and _indexed(entries, result['ruleIndex']) is not descriptor:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    if 'guid' in reference and _by_guid(entries, reference['guid']) is not descriptor:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    rule = _text(result.get('ruleId', reference.get('id')), RULE, 256, code=DiagnosticCode.RULE_ID)
    if 'id' in reference and reference['id'] != rule:
        raise DiagnosticError(DiagnosticCode.RULE_REFERENCE)
    if descriptor.get('id') != rule:
        raise DiagnosticError(DiagnosticCode.RULE_UNKNOWN)
    return component, rule


def _python_catalog(
    tool: dict[str, object],
) -> tuple[tuple[Component, ...], tuple[tuple[str, str, bool], ...]]:
    # The pinned action merges equal-category Python and Actions runs before populating categories.
    # Validate every component before projecting results. Only the evidenced zero-rule libraries
    # may accompany query packs, and Python's library versions remain part of the comparison.
    by_name: dict[str, Component] = {}
    rules: set[tuple[str, str, bool]] = set()
    for item in _array(tool.get('extensions'), 32):
        component = _component(item)
        if component.name not in {PYTHON_QUERIES, ACTIONS_QUERIES} and component.name not in LIBRARY_VERSIONS:
            raise DiagnosticError(DiagnosticCode.COMPONENT_SCOPE)
        # Distinct SARIF component records can share a name/version and describe different rules.
        # Coalesce only version identities, retaining every Python rule from every original record.
        if component.name in by_name and by_name[component.name] != component:
            raise DiagnosticError(DiagnosticCode.COMPONENT_DUPLICATE)
        by_name[component.name] = component
        entries = _array(_object(item).get('rules', []), 10_000)
        if component.name in LIBRARY_VERSIONS:
            if entries:
                raise DiagnosticError(DiagnosticCode.COMPONENT_SCOPE)
            if component.version != LIBRARY_VERSIONS[component.name]:
                raise DiagnosticError(DiagnosticCode.PACK_VERSION)
        elif component.name == PYTHON_QUERIES:
            for entry in entries:
                metadata = _object(entry)
                rule = _text(metadata.get('id'), RULE, 256, code=DiagnosticCode.RULE_ID)
                enabled = _object(metadata.get('defaultConfiguration', {})).get('enabled', True)
                if not isinstance(enabled, bool):
                    raise DiagnosticError(DiagnosticCode.RULE_SET)
                rules.add((component.name, rule, enabled))
    if PYTHON_QUERIES not in by_name:
        raise DiagnosticError(DiagnosticCode.PYTHON_COMPONENT)
    if not PYTHON_LIBRARIES.issubset(by_name):
        raise DiagnosticError(DiagnosticCode.COMPONENT_DEPENDENCY)
    if ACTIONS_QUERIES in by_name:
        if not ACTIONS_LIBRARIES.issubset(by_name):
            raise DiagnosticError(DiagnosticCode.COMPONENT_DEPENDENCY)
    elif ACTIONS_LIBRARIES.intersection(by_name):
        raise DiagnosticError(DiagnosticCode.COMPONENT_DEPENDENCY)
    if not rules:
        raise DiagnosticError(DiagnosticCode.RULE_SET)
    compared = {PYTHON_QUERIES, *PYTHON_LIBRARIES}
    return tuple(sorted(by_name[name] for name in compared)), tuple(sorted(rules))


def _component_inventory(tool: dict[str, object]) -> tuple[ComponentInventory, ...]:
    """Bounded component metadata only; malformed fields become closed null markers."""
    records: list[ComponentInventory] = []
    values = [tool.get('driver'), *_array(tool.get('extensions', []), 32)]
    for position, value in enumerate(values):
        kind: Literal['driver', 'extension'] = 'driver' if position == 0 else 'extension'
        index = None if position == 0 else position - 1
        try:
            component = _component(value)
            name = _text(component.name, INVENTORY_NAME)
            count = len(_array(_object(value).get('rules', []), 10_000))
        except DiagnosticError:
            records.append(ComponentInventory(kind, index, None, None, None))
        else:
            records.append(ComponentInventory(kind, index, name, component.version, count))
    return tuple(records)


def read_report(path: Path, repository: Path, *, state: DiagnosticState | None = None) -> Report:
    """Select Python query records, including when other languages share the uploaded run."""
    runs = _array(_object(_read_json(path)).get('runs'), 8)
    python_runs: list[dict[str, object]] = []
    for item in runs:
        candidate = _object(item)
        extensions = _array(_object(candidate.get('tool')).get('extensions', []), 32)
        if any(_object(extension).get('name') == PYTHON_QUERIES for extension in extensions):
            python_runs.append(candidate)
    if len(python_runs) != 1:
        raise DiagnosticError(DiagnosticCode.PYTHON_RUN)
    run = python_runs[0]
    tool = _object(run.get('tool'))
    if state is not None:
        state.component_inventory = _component_inventory(tool)
    driver = _component(tool.get('driver'))
    if not driver.name.startswith('CodeQL'):
        raise DiagnosticError(DiagnosticCode.DRIVER)
    components, rules = _python_catalog(tool)
    root = repository.resolve()
    findings: list[Finding] = []
    for entry in _array(run.get('results'), MAX_RESULTS):
        result = _object(entry)
        component, rule = _referenced_rule(result, tool)
        if component.name == ACTIONS_QUERIES:
            continue  # The required upload retains these; this local database is explicitly Python-only.
        if component.name != PYTHON_QUERIES:
            raise DiagnosticError(DiagnosticCode.RULE_COMPONENT)
        locations = _array(result.get('locations'), 1)
        if len(locations) != 1:
            raise DiagnosticError(DiagnosticCode.PRIMARY_LOCATION)
        physical = _object(_object(locations[0]).get('physicalLocation'))
        line = _object(physical.get('region')).get('startLine')
        if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= 10_000_000:
            raise DiagnosticError(DiagnosticCode.PRIMARY_LINE)
        fingerprint = _text(
            _object(result.get('partialFingerprints'), code=DiagnosticCode.FINGERPRINT).get(
                'primaryLocationLineHash'
            ),
            FINGERPRINT,
            code=DiagnosticCode.FINGERPRINT,
        )
        findings.append(
            Finding(
                component.name,
                rule,
                _path(_object(physical.get('artifactLocation')).get('uri'), root),
                line,
                fingerprint,
            )
        )
    return Report(driver, components, rules, tuple(findings))


def compare(current: Report, baseline: Report, expected_version: str) -> list[dict[str, object]]:
    """Compare fingerprints, never line offsets or GitHub's unavailable baseline state."""
    expected = _text(expected_version, VERSION, 64)
    if current.driver != baseline.driver or current.driver.version != expected:
        raise DiagnosticError(DiagnosticCode.CLI_VERSION)
    if current.components != baseline.components:
        raise DiagnosticError(DiagnosticCode.PACK_VERSION)
    if current.rules != baseline.rules:
        raise DiagnosticError(DiagnosticCode.RULE_SET)
    rows: list[dict[str, object]] = [
        {
            'diagnostic': 'local-fingerprint-comparison-not-github-baseline-state',
            'comparison_scope': 'python-query-rules-and-library-versions',
            'baseline_commit': BASE_COMMIT,
            'driver': asdict(current.driver),
            'components': [asdict(item) for item in current.components],
            'python_query_rule_count': len(current.rules),
        }
    ]
    known: dict[tuple[str, str, str, str], set[int]] = {}
    for finding in baseline.findings:
        known.setdefault(finding.identity(), set()).add(finding.line)
    for finding in current.findings:
        matches = sorted(known.get(finding.identity(), set()))
        if len(matches) > 16:
            raise DiagnosticError(DiagnosticCode.BASELINE_LOCATION)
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
        raise DiagnosticError(DiagnosticCode.COMMAND_METADATA)
    return result.stdout


def diagnose(
    codeql: Path,
    expected_version: str,
    current_sarif_directory: Path,
    baseline_root: Path,
    repository: Path,
    temporary_directory: Path,
    state: DiagnosticState | None = None,
) -> list[dict[str, object]]:
    """Create and analyze an isolated local database with the already installed CLI and packs."""
    state = state or DiagnosticState()
    state.phase = DiagnosticPhase.READ_CURRENT
    current = read_report(uploaded_report(current_sarif_directory), repository, state=state)
    if current.driver.version != _text(expected_version, VERSION, 64):
        raise DiagnosticError(DiagnosticCode.INIT_VERSION)
    state.phase = DiagnosticPhase.VERIFY_BASE
    if _capture(['git', 'rev-parse', 'HEAD'], baseline_root).strip() != BASE_COMMIT:
        raise DiagnosticError(DiagnosticCode.BASE_COMMIT)
    state.phase = DiagnosticPhase.VERIFY_CLI
    version = _object(json.loads(_capture([str(codeql), 'version', '--format=json'], repository)))
    if version.get('version') != expected_version:
        raise DiagnosticError(DiagnosticCode.INSTALLED_VERSION)
    # The explicit language and local installed packs need no API credentials or new dependency download.
    environment = {key: value for key, value in os.environ.items() if key not in {'GITHUB_TOKEN', 'GH_TOKEN'}}
    state.phase = DiagnosticPhase.PREPARE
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
            for phase, command in zip(
                [DiagnosticPhase.CREATE, DiagnosticPhase.ANALYZE], commands, strict=True
            ):
                state.phase = phase
                subprocess.run(
                    command,
                    cwd=baseline_root,
                    env=environment,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    check=True,
                    timeout=600,
                )
        state.phase = DiagnosticPhase.READ_BASELINE
        baseline = read_report(report, baseline_root, state=state)
        state.phase = DiagnosticPhase.COMPARE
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
    state = DiagnosticState()
    try:
        rows = diagnose(
            args.codeql,
            args.expected_version,
            args.pull_request_sarif_directory,
            args.baseline_root,
            args.repository_root,
            args.temporary_directory,
            state,
        )
    except DiagnosticError as exc:
        failure = exc.code
    except subprocess.TimeoutExpired:
        failure = DiagnosticCode.COMMAND_TIMEOUT
    except subprocess.SubprocessError:
        failure = DiagnosticCode.COMMAND_FAILURE
    except OSError:
        failure = DiagnosticCode.IO_FAILURE
    except (ValueError, RecursionError):
        failure = DiagnosticCode.INVALID_DATA
    else:
        for row in rows:
            print(json.dumps(row, ensure_ascii=True, sort_keys=True))
        return 0
    if failure is DiagnosticCode.COMPONENT_SCOPE and state.component_inventory:
        print(
            json.dumps(
                {
                    'diagnostic': 'local-codeql-component-inventory',
                    'phase': state.phase.value,
                    'components': [asdict(item) for item in state.component_inventory],
                },
                ensure_ascii=True,
                sort_keys=True,
            )
        )
    # Failure reasons use only finite enums: never exception text or captured CLI output.
    print(
        json.dumps(
            {
                'diagnostic': 'local-baseline-comparison-unavailable',
                'phase': state.phase.value,
                'error_code': failure.name.lower(),
            },
            sort_keys=True,
        )
    )
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
