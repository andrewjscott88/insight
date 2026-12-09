"""The temporary local baseline never uploads, prints evidence, or guesses from line numbers."""

from __future__ import annotations

import gzip
import json
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
import yaml
from scripts import codeql_baseline_diagnostics as diagnostic

BUNDLE_REVISION = 'ddc0325ff08acb437bfaf503904ab96360fb169a'
PYTHON_ALL_VERSION = f'7.2.11+{BUNDLE_REVISION}'
THREAT_MODELS_VERSION = f'1.1.3+{BUNDLE_REVISION}'
EXPECTED_PYTHON_COMPONENTS = (
    diagnostic.Component('codeql/python-all', PYTHON_ALL_VERSION),
    diagnostic.Component('codeql/python-queries', '1.9.2'),
    diagnostic.Component('codeql/threat-models', THREAT_MODELS_VERSION),
)


def _python_libraries() -> list[dict[str, object]]:
    return [
        {'name': 'codeql/python-all', 'version': PYTHON_ALL_VERSION, 'rules': []},
        {'name': 'codeql/threat-models', 'version': THREAT_MODELS_VERSION, 'rules': []},
    ]


def _actions_libraries() -> list[dict[str, object]]:
    return [
        {'name': 'codeql/actions-all', 'version': f'0.7.3+{BUNDLE_REVISION}', 'rules': []},
        {'name': 'codeql/javascript-all', 'version': f'3.0.2+{BUNDLE_REVISION}', 'rules': []},
    ]


def _report(
    *,
    line: object = 10,
    fingerprint: object = '1234abcd:1',
    uri: str = 'src/insight/example.py',
    version: str = '2.27.6',
    pack_version: str = '1.9.2',
) -> dict[str, object]:
    return {
        'runs': [
            {
                'tool': {
                    'driver': {'name': 'CodeQL', 'version': version, 'rules': []},
                    'extensions': [
                        {
                            'name': 'codeql/python-queries',
                            'version': pack_version,
                            'rules': [{'id': 'py/example', 'help': {'text': 'private query help'}}],
                        },
                        *_python_libraries(),
                    ],
                },
                'results': [
                    {
                        'ruleId': 'py/example',
                        'rule': {'id': 'py/example', 'index': 0, 'toolComponent': {'index': 0}},
                        'message': {'text': 'private credential value\n::error::private evidence'},
                        'partialFingerprints': {'primaryLocationLineHash': fingerprint},
                        'locations': [
                            {
                                'physicalLocation': {
                                    'artifactLocation': {'uri': uri},
                                    'region': {'startLine': line, 'snippet': {'text': 'private source'}},
                                }
                            }
                        ],
                        'codeFlows': [{'message': {'text': 'private source and sink values'}}],
                    }
                ],
            }
        ]
    }


def _saved(
    root: Path,
    name: str,
    *,
    line: object = 10,
    fingerprint: object = '1234abcd:1',
    uri: str = 'src/insight/example.py',
    version: str = '2.27.6',
    pack_version: str = '1.9.2',
) -> Path:
    report = _report(line=line, fingerprint=fingerprint, uri=uri, version=version, pack_version=pack_version)
    path = root / name
    path.write_text(json.dumps(report))
    return path


def test_moved_line_matches_only_same_rule_path_and_fingerprint(tmp_path: Path) -> None:
    """Regression: shifted lines do not prove a new alert, and nearby sinks do not prove a match."""
    current = diagnostic.read_report(_saved(tmp_path, 'current.sarif', line=196), tmp_path)
    baseline = diagnostic.read_report(_saved(tmp_path, 'baseline.sarif', line=180), tmp_path)
    rows = diagnostic.compare(current, baseline, '2.27.6')
    assert rows[0]['diagnostic'] == 'local-fingerprint-comparison-not-github-baseline-state'
    assert rows[1]['local_comparison'] == 'matched-baseline'
    assert rows[1]['baseline_lines'] == [180]
    assert rows[1]['line'] == 196
    output = json.dumps(rows)
    assert 'private' not in output
    assert '::error::' not in output
    assert set(rows[1]) == {
        'component',
        'rule',
        'path',
        'line',
        'primaryLocationLineHash',
        'local_comparison',
        'baseline_lines',
    }
    changed = diagnostic.read_report(_saved(tmp_path, 'changed.sarif', fingerprint='fedcba98:1'), tmp_path)
    assert (
        diagnostic.compare(changed, baseline, '2.27.6')[1]['local_comparison'] == 'unmatched-local-baseline'
    )
    other = diagnostic.read_report(_saved(tmp_path, 'other.sarif', uri='tests/example.py'), tmp_path)
    assert diagnostic.compare(other, baseline, '2.27.6')[1]['local_comparison'] == 'unmatched-local-baseline'


@pytest.mark.parametrize('field', ['version', 'pack_version'])
def test_different_cli_or_query_pack_versions_refuse_comparison(tmp_path: Path, field: str) -> None:
    current = diagnostic.read_report(_saved(tmp_path, 'current.sarif'), tmp_path)
    baseline = diagnostic.read_report(_saved(tmp_path, 'baseline.sarif', **{field: '9.9.9'}), tmp_path)
    with pytest.raises(diagnostic.DiagnosticError, match='version mismatch'):
        diagnostic.compare(current, baseline, '2.27.6')
    with pytest.raises(diagnostic.DiagnosticError, match='CLI version mismatch'):
        diagnostic.compare(current, current, '9.9.9')


@pytest.mark.parametrize('fingerprint', [None, '', 'private value', '1234\n::error::injection', 'a' * 129])
def test_missing_or_malformed_fingerprint_never_falls_back_to_lines(
    tmp_path: Path, fingerprint: object
) -> None:
    with pytest.raises(diagnostic.DiagnosticError):
        diagnostic.read_report(_saved(tmp_path, 'bad.sarif', fingerprint=fingerprint), tmp_path)


@pytest.mark.parametrize(
    'uri',
    [
        '../private.py',
        'file:///private.py',
        'https://example.test/private.py',
        'src/example.py?private-value',
        'src/%0Aprivate.py',
    ],
)
def test_paths_outside_the_pinned_repository_are_refused(tmp_path: Path, uri: str) -> None:
    with pytest.raises(diagnostic.DiagnosticError):
        diagnostic.read_report(_saved(tmp_path, 'bad.sarif', uri=uri), tmp_path)


@pytest.mark.parametrize('line', [True, 0, -1, '10', 10_000_001])
def test_invalid_line_metadata_is_refused(tmp_path: Path, line: object) -> None:
    with pytest.raises(diagnostic.DiagnosticError):
        diagnostic.read_report(_saved(tmp_path, 'bad.sarif', line=line), tmp_path)


def _arguments(tmp_path: Path) -> list[str]:
    baseline = tmp_path / 'baseline'
    baseline.mkdir()
    uploaded = tmp_path / 'uploaded'
    uploaded.mkdir()
    _saved(uploaded, 'upload.sarif')
    return [
        '--codeql',
        str(tmp_path / 'installed-codeql'),
        '--expected-version',
        '2.27.6',
        '--pull-request-sarif-directory',
        str(uploaded),
        '--baseline-root',
        str(baseline),
        '--repository-root',
        str(tmp_path),
        '--temporary-directory',
        str(tmp_path),
    ]


def test_local_commands_keep_required_analysis_separate_and_never_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: a diagnostic database must not replace or upload over the required PR analysis."""
    commands: list[list[str]] = []
    configs: list[str] = []
    monkeypatch.setenv('GITHUB_TOKEN', 'private-token')
    monkeypatch.setenv('GH_TOKEN', 'private-token')

    def run(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        if command[0] == 'git':
            return subprocess.CompletedProcess(command, 0, diagnostic.BASE_COMMIT + '\n', '')
        if command[1] == 'version':
            return subprocess.CompletedProcess(command, 0, '{"version":"2.27.6"}', '')
        environment = cast(dict[str, str], options['env'])
        assert 'GITHUB_TOKEN' not in environment
        assert 'GH_TOKEN' not in environment
        assert options['cwd'] == tmp_path / 'baseline'
        assert options['stderr'] == subprocess.STDOUT
        assert options['stdout'] is not None
        if command[2] == 'create':
            config = next(
                arg.partition('=')[2] for arg in command if arg.startswith('--codescanning-config=')
            )
            configs.append(Path(config).read_text())
        else:
            output = next(arg.partition('=')[2] for arg in command if arg.startswith('--output='))
            Path(output).write_text(json.dumps(_report(line=5)))
        return subprocess.CompletedProcess(command, 0, '', '')

    monkeypatch.setattr(subprocess, 'run', run)
    assert diagnostic.main(_arguments(tmp_path)) == 0
    assert len(commands) == 4
    assert commands[1][0] == commands[2][0] == commands[3][0] == str(tmp_path / 'installed-codeql')
    assert commands[2][1:3] == ['database', 'create']
    assert '--language=python' in commands[2]
    assert '--build-mode=none' in commands[2]
    assert commands[3][1:3] == ['database', 'analyze']
    assert '--no-download' in commands[3]
    assert '--sarif-group-rules-by-pack' in commands[3]
    assert '--no-sarif-add-snippets' in commands[3]
    assert '--no-sarif-add-file-contents' in commands[3]
    assert yaml.safe_load(configs[0]) == {'queries': [{'uses': 'security-extended'}]}
    assert not any('upload' in argument for command in commands for argument in command)
    assert not list(tmp_path.glob('insight-codeql-baseline-*'))
    captured = capsys.readouterr()
    assert captured.err == ''
    assert 'private' not in captured.out
    assert len(captured.out.splitlines()) == 2
    assert json.loads(captured.out.splitlines()[1])['local_comparison'] == 'matched-baseline'


@pytest.mark.parametrize('incorrect', ['commit', 'cli-version'])
def test_wrong_commit_or_installed_cli_stops_before_database_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], incorrect: str
) -> None:
    calls: list[list[str]] = []

    def capture(command: list[str], cwd: Path) -> str:
        calls.append(command)
        if command[0] == 'git':
            return 'private-wrong-commit' if incorrect == 'commit' else diagnostic.BASE_COMMIT
        return '{"version":"9.9.9"}'

    monkeypatch.setattr(diagnostic, '_capture', capture)
    assert diagnostic.main(_arguments(tmp_path)) == 1
    assert not any('database' in command for command in calls)
    output = json.loads(capsys.readouterr().out)
    assert output == {
        'diagnostic': 'local-baseline-comparison-unavailable',
        'phase': 'verify-pinned-main' if incorrect == 'commit' else 'verify-installed-cli',
        'error_code': 'base_commit' if incorrect == 'commit' else 'installed_version',
    }


def test_cli_failure_never_prints_source_or_error_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def capture(command: list[str], cwd: Path) -> str:
        raise subprocess.CalledProcessError(1, command, output='private source', stderr='private credential')

    monkeypatch.setattr(diagnostic, '_capture', capture)
    assert diagnostic.main(_arguments(tmp_path)) == 1
    captured = capsys.readouterr()
    assert captured.err == ''
    assert json.loads(captured.out) == {
        'diagnostic': 'local-baseline-comparison-unavailable',
        'phase': 'verify-pinned-main',
        'error_code': 'command_failure',
    }
    assert 'private' not in captured.out


@pytest.mark.parametrize(
    ('field', 'value', 'code'),
    [
        ('version', 'private value', 'component_version'),
        ('version', '9.9.9', 'init_version'),
        ('fingerprint', 'private value', 'fingerprint'),
        ('uri', '../private.py', 'location'),
    ],
)
def test_failed_input_exposes_only_finite_phase_and_error_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: str,
    code: str,
) -> None:
    """Regression: the generic unavailable marker hid which safe metadata contract failed in CI."""
    arguments = _arguments(tmp_path)
    _saved(tmp_path / 'uploaded', 'upload.sarif', **{field: value})
    assert diagnostic.main(arguments) == 1
    captured = capsys.readouterr()
    assert captured.err == ''
    assert 'private' not in captured.out
    assert json.loads(captured.out) == {
        'diagnostic': 'local-baseline-comparison-unavailable',
        'phase': 'read-current-report',
        'error_code': code,
    }


@pytest.mark.parametrize('failed_stage', ['create', 'analyze'])
def test_baseline_command_failure_identifies_stage_without_cli_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failed_stage: str,
) -> None:
    def capture(command: list[str], cwd: Path) -> str:
        return diagnostic.BASE_COMMIT if command[0] == 'git' else '{"version":"2.27.6"}'

    def run(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        if command[2] == failed_stage:
            raise subprocess.CalledProcessError(1, command, output='private source', stderr='private token')
        return subprocess.CompletedProcess(command, 0, '', '')

    monkeypatch.setattr(diagnostic, '_capture', capture)
    monkeypatch.setattr(subprocess, 'run', run)
    assert diagnostic.main(_arguments(tmp_path)) == 1
    captured = capsys.readouterr()
    assert captured.err == ''
    assert 'private' not in captured.out
    assert json.loads(captured.out) == {
        'diagnostic': 'local-baseline-comparison-unavailable',
        'phase': f'{failed_stage}-local-baseline',
        'error_code': 'command_failure',
    }


def test_unexpected_error_text_is_never_a_diagnostic_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def capture(command: list[str], cwd: Path) -> str:
        raise ValueError('private value\n::error::injected command')

    monkeypatch.setattr(diagnostic, '_capture', capture)
    assert diagnostic.main(_arguments(tmp_path)) == 1
    captured = capsys.readouterr()
    assert captured.err == ''
    assert 'private' not in captured.out
    assert '::error::' not in captured.out
    assert json.loads(captured.out) == {
        'diagnostic': 'local-baseline-comparison-unavailable',
        'phase': 'verify-pinned-main',
        'error_code': 'invalid_data',
    }


def test_oversized_report_is_refused_without_parsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _saved(tmp_path, 'oversized.sarif')
    monkeypatch.setattr(diagnostic, 'MAX_REPORT_BYTES', 10)
    with pytest.raises(diagnostic.DiagnosticError, match='oversized'):
        diagnostic.read_report(report, tmp_path)


def test_combined_upload_selects_only_python_and_refuses_ambiguity(tmp_path: Path) -> None:
    """Regression: the action uploads combined upload.sarif, not the raw python.sarif file."""
    python_run = diagnostic._array(_report()['runs'], 1)[0]
    actions_run = {
        'tool': {
            'extensions': [{'name': 'codeql/actions-queries', 'semanticVersion': '1.0.0'}],
        },
        'results': [{'message': 'private Actions evidence'}],
    }
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps({'runs': [actions_run, python_run]}))
    assert diagnostic.uploaded_report(tmp_path) == path
    report = diagnostic.read_report(path, tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule == 'py/example'
    path.write_text(json.dumps({'runs': [python_run, python_run]}))
    with pytest.raises(diagnostic.DiagnosticError, match='one Python run'):
        diagnostic.read_report(path, tmp_path)
    path.write_text(json.dumps({'runs': [actions_run]}))
    with pytest.raises(diagnostic.DiagnosticError, match='one Python run'):
        diagnostic.read_report(path, tmp_path)


def test_compressed_uploaded_report_has_a_decompressed_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / 'upload.sarif.gz'
    path.write_bytes(gzip.compress(json.dumps(_report()).encode()))
    assert diagnostic.uploaded_report(tmp_path) == path
    assert len(diagnostic.read_report(path, tmp_path).findings) == 1
    _saved(tmp_path, 'upload.sarif')
    with pytest.raises(diagnostic.DiagnosticError, match='one postprocessed upload'):
        diagnostic.uploaded_report(tmp_path)
    path.write_bytes(gzip.compress(b' ' * 10_000))
    monkeypatch.setattr(diagnostic, 'MAX_REPORT_BYTES', 1_000)
    with pytest.raises(diagnostic.DiagnosticError, match='oversized decompressed'):
        diagnostic.read_report(path, tmp_path)


def test_semantic_version_only_components_are_supported_but_conflicts_are_refused(tmp_path: Path) -> None:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    pack = diagnostic._object(diagnostic._array(tool['extensions'], 32)[0])
    pack['semanticVersion'] = pack.pop('version')
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    parsed = diagnostic.read_report(path, tmp_path)
    assert parsed.components == EXPECTED_PYTHON_COMPONENTS
    pack['version'] = '9.9.9'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError, match='ambiguous component version'):
        diagnostic.read_report(path, tmp_path)


def test_repeated_component_identity_keeps_every_distinct_rule_set(tmp_path: Path) -> None:
    """Regression: the uploaded report repeated a pack name across distinct SARIF component records."""
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    extensions = diagnostic._array(tool['extensions'], 32)
    additional_rule = {'id': 'py/additional-rule'}
    extensions.append({'name': 'codeql/python-queries', 'version': '1.9.2', 'rules': [additional_rule]})
    results = diagnostic._array(run['results'], diagnostic.MAX_RESULTS)
    additional_result = diagnostic._object(json.loads(json.dumps(results[0])))
    additional_result['ruleId'] = 'py/additional-rule'
    additional_result['rule'] = {
        'id': 'py/additional-rule',
        'index': 0,
        'toolComponent': {'index': len(extensions) - 1},
    }
    results.append(additional_result)
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    current = diagnostic.read_report(path, tmp_path)
    assert current.components == EXPECTED_PYTHON_COMPONENTS
    assert {finding.rule for finding in current.findings} == {'py/example', 'py/additional-rule'}
    # The baseline may group those same rules in one record: redundant record boundaries are not drift.
    first_component = diagnostic._object(extensions[0])
    diagnostic._array(first_component['rules'], 10_000).append(additional_rule)
    tool['extensions'] = [first_component, *_python_libraries()]
    additional_result['rule'] = {
        'id': 'py/additional-rule',
        'index': 1,
        'toolComponent': {'index': 0},
    }
    baseline_path = tmp_path / 'baseline.sarif'
    baseline_path.write_text(json.dumps(report))
    baseline = diagnostic.read_report(baseline_path, tmp_path)
    compared = diagnostic.compare(current, baseline, '2.27.6')
    assert len(compared) == 3
    assert all(row['local_comparison'] == 'matched-baseline' for row in compared[1:])


def test_repeated_component_name_with_a_different_version_still_fails_closed(tmp_path: Path) -> None:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    diagnostic._array(tool['extensions'], 32).append(
        {'name': 'codeql/python-queries', 'version': '9.9.9', 'rules': [{'id': 'py/other-rule'}]}
    )
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_DUPLICATE


def _mixed_report() -> dict[str, object]:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    python = diagnostic._object(diagnostic._array(tool['extensions'], 32)[0])
    python['guid'] = '11111111-1111-1111-1111-111111111111'
    diagnostic._array(python['rules'], 10_000).append(
        {'id': 'py/without-findings', 'defaultConfiguration': {'enabled': False}}
    )
    tool['extensions'] = [
        {
            'name': 'codeql/actions-queries',
            'version': '0.6.41',
            'guid': '22222222-2222-2222-2222-222222222222',
            # Deliberately reuse the ID: only the authoritative component reference selects Python.
            'rules': [{'id': 'py/example'}],
        },
        python,
        *_python_libraries(),
        *_actions_libraries(),
    ]
    results = diagnostic._array(run['results'], diagnostic.MAX_RESULTS)
    reference = diagnostic._object(diagnostic._object(results[0])['rule'])
    reference['toolComponent'] = {'index': 1}
    results.append(
        {
            'ruleId': 'py/example',
            'rule': {'index': 0, 'toolComponent': {'index': 0}},
            'message': {'text': 'private Actions evidence'},
        }
    )
    return report


def _observed_report() -> dict[str, object]:
    """Synthetic evidence-free rules with the exact CLI 2.27.6/action component shape."""
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    by_name = {
        str(diagnostic._object(item)['name']): diagnostic._object(item)
        for item in diagnostic._array(tool['extensions'], 32)
    }
    python = by_name['codeql/python-queries']
    python['version'] = f'1.9.2+{BUNDLE_REVISION}'
    diagnostic._array(python['rules'], 10_000).extend({'id': f'py/example-{index}'} for index in range(48))
    actions = by_name['codeql/actions-queries']
    actions['version'] = f'0.6.41+{BUNDLE_REVISION}'
    diagnostic._array(actions['rules'], 10_000).extend(
        {'id': f'actions/example-{index}'} for index in range(22)
    )
    tool['extensions'] = [
        {'name': 'codeql-action/pr-diff-range', 'version': '0.0.0', 'rules': []},
        actions,
        by_name['codeql/actions-all'],
        by_name['codeql/javascript-all'],
        by_name['codeql/threat-models'],
        python,
        by_name['codeql/python-all'],
        dict(by_name['codeql/threat-models']),
    ]
    results = diagnostic._array(run['results'], 2)
    diagnostic._object(diagnostic._object(results[0])['rule'])['toolComponent'] = {'index': 5}
    diagnostic._object(diagnostic._object(results[1])['rule'])['toolComponent'] = {'index': 1}
    return report


def test_observed_zero_rule_libraries_preserve_python_comparison(tmp_path: Path) -> None:
    """Regression: valid bundle libraries and PR-diff metadata prevented baseline creation."""
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    extensions = diagnostic._array(tool['extensions'], 32)
    assert [
        (diagnostic._object(item)['name'], len(diagnostic._array(diagnostic._object(item)['rules'], 10_000)))
        for item in extensions
    ] == [
        ('codeql-action/pr-diff-range', 0),
        ('codeql/actions-queries', 23),
        ('codeql/actions-all', 0),
        ('codeql/javascript-all', 0),
        ('codeql/threat-models', 0),
        ('codeql/python-queries', 50),
        ('codeql/python-all', 0),
        ('codeql/threat-models', 0),
    ]
    current_path = tmp_path / 'current.sarif'
    current_path.write_text(json.dumps(report))
    current = diagnostic.read_report(current_path, tmp_path)
    assert current.components == (
        diagnostic.Component('codeql/python-all', PYTHON_ALL_VERSION),
        diagnostic.Component('codeql/python-queries', f'1.9.2+{BUNDLE_REVISION}'),
        diagnostic.Component('codeql/threat-models', THREAT_MODELS_VERSION),
    )
    assert len(current.rules) == 50
    assert ('codeql/python-queries', 'py/without-findings', False) in current.rules
    assert len(current.findings) == 1
    # The independent local Python database has no Actions or PR-diff extension pack.
    tool['extensions'] = [extensions[5], *_python_libraries()]
    result = diagnostic._object(diagnostic._array(run['results'], 2)[0])
    diagnostic._object(result['rule'])['toolComponent'] = {'index': 0}
    run['results'] = [result]
    baseline_path = tmp_path / 'baseline.sarif'
    baseline_path.write_text(json.dumps(report))
    baseline = diagnostic.read_report(baseline_path, tmp_path)
    rows = diagnostic.compare(current, baseline, '2.27.6')
    assert rows[0]['comparison_scope'] == 'python-query-rules-and-library-versions'
    assert rows[0]['python_query_rule_count'] == 50
    assert rows[1]['local_comparison'] == 'matched-baseline'
    output = json.dumps(rows)
    assert 'actions' not in output
    assert 'pr-diff' not in output
    assert 'private' not in output


@pytest.mark.parametrize(
    'name',
    [
        'codeql/python-all',
        'codeql/threat-models',
        'codeql/actions-all',
        'codeql/javascript-all',
        'codeql-action/pr-diff-range',
    ],
)
def test_known_library_cannot_hide_query_rules_even_without_results(tmp_path: Path, name: str) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    library = next(
        diagnostic._object(item)
        for item in diagnostic._array(tool['extensions'], 32)
        if diagnostic._object(item)['name'] == name
    )
    library['rules'] = [{'id': 'py/hidden-query'}]
    run['results'] = []
    path = tmp_path / 'library-rules.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_SCOPE


@pytest.mark.parametrize(
    'name',
    [
        'codeql/python-all',
        'codeql/threat-models',
        'codeql/actions-all',
        'codeql/javascript-all',
        'codeql-action/pr-diff-range',
    ],
)
@pytest.mark.parametrize('difference', ['release', 'bundle-revision'])
def test_zero_rule_libraries_require_the_evidenced_full_version(
    tmp_path: Path, name: str, difference: str
) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    library = next(
        diagnostic._object(item)
        for item in diagnostic._array(tool['extensions'], 32)
        if diagnostic._object(item)['name'] == name
    )
    version = str(library['version'])
    library['version'] = '9.9.9' if difference == 'release' else version.split('+')[0] + '+' + '0' * 40
    path = tmp_path / 'library-version.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.PACK_VERSION


@pytest.mark.parametrize(
    'name',
    ['codeql/python-all', 'codeql/threat-models', 'codeql/actions-all', 'codeql/javascript-all'],
)
def test_missing_library_dependencies_refuse_comparison(tmp_path: Path, name: str) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    tool['extensions'] = [
        item for item in diagnostic._array(tool['extensions'], 32) if diagnostic._object(item)['name'] != name
    ]
    run['results'] = []
    path = tmp_path / 'missing-library.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_DEPENDENCY


@pytest.mark.parametrize('name', ['codeql/python-all', 'codeql/threat-models'])
def test_python_only_baseline_requires_library_dependencies(tmp_path: Path, name: str) -> None:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    tool['extensions'] = [
        item for item in diagnostic._array(tool['extensions'], 32) if diagnostic._object(item)['name'] != name
    ]
    path = tmp_path / 'baseline.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_DEPENDENCY


@pytest.mark.parametrize('index', [0, 1])
def test_actions_libraries_cannot_appear_without_actions_queries(tmp_path: Path, index: int) -> None:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    diagnostic._array(tool['extensions'], 32).append(_actions_libraries()[index])
    path = tmp_path / 'unrelated-library.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_DEPENDENCY


@pytest.mark.parametrize(
    'name',
    [
        'codeql/python-all',
        'codeql/threat-models',
        'codeql/actions-all',
        'codeql/javascript-all',
        'codeql-action/pr-diff-range',
    ],
)
def test_repeated_library_records_refuse_conflicting_versions(tmp_path: Path, name: str) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    diagnostic._array(tool['extensions'], 32).append({'name': name, 'version': '9.9.9', 'rules': []})
    path = tmp_path / 'conflicting-library.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_DUPLICATE


def test_duplicate_library_semantic_version_must_agree(tmp_path: Path) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    duplicate = diagnostic._object(diagnostic._array(tool['extensions'], 32)[7])
    duplicate['semanticVersion'] = '9.9.9'
    path = tmp_path / 'conflicting-semantic-version.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_CONFLICT


@pytest.mark.parametrize('component_index', [0, 2, 3, 4, 6, 7])
def test_library_and_pr_diff_result_references_are_never_discarded(
    tmp_path: Path, component_index: int
) -> None:
    report = _observed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    result = diagnostic._object(diagnostic._array(run['results'], 2)[0])
    diagnostic._object(result['rule'])['toolComponent'] = {'index': component_index}
    path = tmp_path / 'library-result.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE


@pytest.mark.parametrize('name', ['codeql/python-all', 'codeql/threat-models'])
def test_comparison_keeps_python_library_versions(tmp_path: Path, name: str) -> None:
    current = diagnostic.read_report(_saved(tmp_path, 'current.sarif'), tmp_path)
    baseline = replace(
        current,
        components=tuple(
            replace(component, version=component.version.split('+')[0] + '+' + '0' * 40)
            if component.name == name
            else component
            for component in current.components
        ),
    )
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.compare(current, baseline, '2.27.6')
    assert caught.value.code is diagnostic.DiagnosticCode.PACK_VERSION


def test_mixed_language_run_selects_authoritative_python_components_and_all_rules(tmp_path: Path) -> None:
    """Regression: equal-category merging puts Actions beside Python in the uploaded run."""
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    extensions = diagnostic._array(tool['extensions'], 32)
    extensions.append(
        {
            'name': 'codeql/python-queries',
            'version': '1.9.2',
            'rules': [{'id': 'opaque/additional-rule'}],
        }
    )
    results = diagnostic._array(run['results'], diagnostic.MAX_RESULTS)
    additional = diagnostic._object(json.loads(json.dumps(results[0])))
    additional['ruleId'] = 'opaque/additional-rule'
    additional['rule'] = {'index': 0, 'toolComponent': {'index': len(extensions) - 1}}
    results.append(additional)
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    current = diagnostic.read_report(path, tmp_path)
    assert current.components == EXPECTED_PYTHON_COMPONENTS
    assert {finding.rule for finding in current.findings} == {'py/example', 'opaque/additional-rule'}
    assert current.rules == (
        ('codeql/python-queries', 'opaque/additional-rule', True),
        ('codeql/python-queries', 'py/example', True),
        ('codeql/python-queries', 'py/without-findings', False),
    )
    # The local database is Python-only and may group the same Python rules into one component.
    python = diagnostic._object(extensions[1])
    diagnostic._array(python['rules'], 10_000).append({'id': 'opaque/additional-rule'})
    tool['extensions'] = [python, *_python_libraries()]
    primary = diagnostic._object(results[0])
    primary['rule'] = {'index': 0, 'toolComponent': {'index': 0}}
    additional['rule'] = {'index': 2, 'toolComponent': {'index': 0}}
    run['results'] = [primary, additional]
    baseline_path = tmp_path / 'baseline.sarif'
    baseline_path.write_text(json.dumps(report))
    rows = diagnostic.compare(current, diagnostic.read_report(baseline_path, tmp_path), '2.27.6')
    assert rows[0]['comparison_scope'] == 'python-query-rules-and-library-versions'
    assert rows[0]['python_query_rule_count'] == 3
    assert all(row['local_comparison'] == 'matched-baseline' for row in rows[1:])
    assert 'private' not in json.dumps(rows)
    assert 'actions' not in json.dumps(rows)


@pytest.mark.parametrize('component_index', [None, True, -1, 2, '1'])
def test_invalid_component_index_never_falls_back_to_rule_names(
    tmp_path: Path, component_index: object
) -> None:
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    result = diagnostic._object(diagnostic._array(run['results'], 2)[0])
    diagnostic._object(result['rule'])['toolComponent'] = {'index': component_index}
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE


@pytest.mark.parametrize(
    'reference',
    [
        {'index': 1, 'toolComponent': {'index': 1}},
        {'index': False, 'toolComponent': {'index': 1}},
        {'index': 0, 'id': 'py/wrong', 'toolComponent': {'index': 1}},
        {'index': 0, 'toolComponent': {'index': 0, 'name': 'codeql/python-queries'}},
        {'index': 0, 'toolComponent': {'name': 'codeql/python-queries'}},
        {'index': 0},
        {'toolComponent': {'index': 1}},
        {
            'index': 0,
            'toolComponent': {'index': 1, 'guid': '22222222-2222-2222-2222-222222222222'},
        },
    ],
)
def test_missing_or_inconsistent_rule_references_fail_closed(
    tmp_path: Path, reference: dict[str, object]
) -> None:
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    result = diagnostic._object(diagnostic._array(run['results'], 2)[0])
    result['rule'] = reference
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError):
        diagnostic.read_report(path, tmp_path)


@pytest.mark.parametrize('rule_index', [False, True, -1, 1, '0'])
def test_redundant_rule_index_must_be_valid_and_match(tmp_path: Path, rule_index: object) -> None:
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    result = diagnostic._object(diagnostic._array(run['results'], 1)[0])
    result['ruleIndex'] = rule_index
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE


def test_guid_lookup_selects_exact_records_and_refuses_ambiguous_guids(tmp_path: Path) -> None:
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    extensions = diagnostic._array(tool['extensions'], 32)
    python = diagnostic._object(extensions[1])
    rules = diagnostic._array(python['rules'], 2)
    diagnostic._object(rules[0])['guid'] = '33333333-3333-3333-3333-333333333333'
    result = diagnostic._object(diagnostic._array(run['results'], 2)[0])
    result['rule'] = {
        'guid': '33333333-3333-3333-3333-333333333333',
        'toolComponent': {'guid': python['guid']},
    }
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    assert len(diagnostic.read_report(path, tmp_path).findings) == 1
    # A present null index must not become a GUID-only reference by accident.
    diagnostic._object(result['rule'])['index'] = None
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE
    diagnostic._object(result['rule']).pop('index')
    diagnostic._object(rules[1])['guid'] = '33333333-3333-3333-3333-333333333333'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE
    diagnostic._object(rules[1]).pop('guid')
    diagnostic._object(extensions[0])['guid'] = python['guid']
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_REFERENCE


@pytest.mark.parametrize('difference', ['missing-rule', 'enabled-state', 'invalid-enabled-state'])
def test_python_rule_catalog_must_match_including_rules_without_findings(
    tmp_path: Path, difference: str
) -> None:
    current = diagnostic.read_report(_saved(tmp_path, 'current.sarif'), tmp_path)
    report = _report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    python = diagnostic._object(diagnostic._array(tool['extensions'], 32)[0])
    rules = diagnostic._array(python['rules'], 10_000)
    if difference == 'missing-rule':
        rules.append({'id': 'py/without-findings'})
    else:
        diagnostic._object(rules[0])['defaultConfiguration'] = {
            'enabled': False if difference == 'enabled-state' else 'false'
        }
    path = tmp_path / 'baseline.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.compare(current, diagnostic.read_report(path, tmp_path), '2.27.6')
    assert caught.value.code is diagnostic.DiagnosticCode.RULE_SET


def test_unexpected_query_components_are_not_silently_projected_away(tmp_path: Path) -> None:
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    diagnostic._array(tool['extensions'], 32).append(
        {'name': 'codeql/unexpected-queries', 'version': '1.0.0', 'rules': []}
    )
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError) as caught:
        diagnostic.read_report(path, tmp_path)
    assert caught.value.code is diagnostic.DiagnosticCode.COMPONENT_SCOPE


def test_component_scope_failure_reports_only_bounded_inventory_without_accepting_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a closed scope error hid the actual component shape needed to diagnose the parser."""
    arguments = _arguments(tmp_path)
    report = _mixed_report()
    run = diagnostic._object(diagnostic._array(report['runs'], 1)[0])
    tool = diagnostic._object(run['tool'])
    extensions = diagnostic._array(tool['extensions'], 32)
    extensions.append({'name': 'CodeQL', 'version': '2.27.6', 'rules': []})
    extensions.append({'name': 'private\n::error::injected', 'version': 'private', 'rules': []})
    path = tmp_path / 'uploaded/upload.sarif'
    path.write_text(json.dumps(report))

    def capture(command: list[str], cwd: Path) -> str:
        pytest.fail('Component rejection must still stop before any local command')

    monkeypatch.setattr(diagnostic, '_capture', capture)
    assert diagnostic.main(arguments) == 1
    captured = capsys.readouterr()
    assert captured.err == ''
    assert 'private' not in captured.out
    assert '::error::' not in captured.out
    assert 'guid' not in captured.out
    rows = [json.loads(line) for line in captured.out.splitlines()]
    assert rows == [
        {
            'diagnostic': 'local-codeql-component-inventory',
            'phase': 'read-current-report',
            'components': [
                {'kind': 'driver', 'index': None, 'name': 'CodeQL', 'version': '2.27.6', 'rule_count': 0},
                {
                    'kind': 'extension',
                    'index': 0,
                    'name': 'codeql/actions-queries',
                    'version': '0.6.41',
                    'rule_count': 1,
                },
                {
                    'kind': 'extension',
                    'index': 1,
                    'name': 'codeql/python-queries',
                    'version': '1.9.2',
                    'rule_count': 2,
                },
                {
                    'kind': 'extension',
                    'index': 2,
                    'name': 'codeql/python-all',
                    'version': PYTHON_ALL_VERSION,
                    'rule_count': 0,
                },
                {
                    'kind': 'extension',
                    'index': 3,
                    'name': 'codeql/threat-models',
                    'version': THREAT_MODELS_VERSION,
                    'rule_count': 0,
                },
                {
                    'kind': 'extension',
                    'index': 4,
                    'name': 'codeql/actions-all',
                    'version': f'0.7.3+{BUNDLE_REVISION}',
                    'rule_count': 0,
                },
                {
                    'kind': 'extension',
                    'index': 5,
                    'name': 'codeql/javascript-all',
                    'version': f'3.0.2+{BUNDLE_REVISION}',
                    'rule_count': 0,
                },
                {'kind': 'extension', 'index': 6, 'name': 'CodeQL', 'version': '2.27.6', 'rule_count': 0},
                {'kind': 'extension', 'index': 7, 'name': None, 'version': None, 'rule_count': None},
            ],
        },
        {
            'diagnostic': 'local-baseline-comparison-unavailable',
            'phase': 'read-current-report',
            'error_code': 'component_scope',
        },
    ]


@pytest.mark.parametrize(
    'record',
    [
        {'name': 'a' * 129, 'version': '2.27.6', 'rules': []},
        {'name': 'codeql/python-queries', 'version': '2.27.6+' + 'a' * 64, 'rules': []},
        {'name': 'codeql/python-queries', 'version': '2.27.6', 'rules': [None] * 10_001},
        {'name': 'private sentence', 'version': '2.27.6', 'rules': []},
        {'name': 'codeql/python-queries', 'version': '2.27.6', 'semanticVersion': '9.9.9', 'rules': []},
    ],
)
def test_invalid_component_inventory_metadata_has_only_closed_markers(record: dict[str, object]) -> None:
    records = diagnostic._component_inventory({'driver': record, 'extensions': [record]})
    assert records == (
        diagnostic.ComponentInventory('driver', None, None, None, None),
        diagnostic.ComponentInventory('extension', 0, None, None, None),
    )


def test_component_inventory_has_a_fixed_record_cap() -> None:
    record = {'name': 'CodeQL', 'version': '2.27.6', 'rules': []}
    assert len(diagnostic._component_inventory({'driver': record, 'extensions': [record] * 32})) == 33
    with pytest.raises(diagnostic.DiagnosticError):
        diagnostic._component_inventory({'driver': record, 'extensions': [record] * 33})


def test_baseline_checkout_follows_required_upload_without_changing_gates() -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = diagnostic._object(yaml.safe_load((root / '.github/workflows/codeql.yml').read_text()))
    job = diagnostic._object(diagnostic._object(workflow['jobs'])['analyze'])
    assert job['permissions'] == {'contents': 'read', 'security-events': 'write'}
    steps = [diagnostic._object(item) for item in diagnostic._array(job['steps'], 20)]
    init = next(item for item in steps if item.get('id') == 'codeql')
    assert init['with'] == {'languages': 'python, actions', 'queries': 'security-extended'}
    analyze_index = next(index for index, item in enumerate(steps) if item.get('id') == 'analyze')
    assert steps[analyze_index]['with'] == {
        'post-processed-sarif-path': '${{ runner.temp }}/insight-codeql-uploaded'
    }
    baseline = steps[-2]
    assert analyze_index < len(steps) - 2
    assert baseline['uses'] == steps[0]['uses']
    assert baseline['with'] == {
        'ref': diagnostic.BASE_COMMIT,
        'path': '.codeql-baseline-source',
        'persist-credentials': False,
    }
    compare = steps[-1]
    assert baseline['if'] == compare['if'] == "${{ success() && github.event_name == 'pull_request' }}"
    environment = diagnostic._object(compare['env'])
    assert environment['CODEQL_BIN'] == '${{ steps.codeql.outputs.codeql-path }}'
    assert environment['CODEQL_VERSION'] == '${{ steps.codeql.outputs.codeql-version }}'
    assert 'upload' not in str(compare['run'])
