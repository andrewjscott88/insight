"""The temporary local baseline never uploads, prints evidence, or guesses from line numbers."""

from __future__ import annotations

import gzip
import json
import subprocess
from pathlib import Path
from typing import cast

import pytest
import yaml
from scripts import codeql_baseline_diagnostics as diagnostic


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
                        }
                    ],
                },
                'results': [
                    {
                        'ruleId': 'py/example',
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
    pack = diagnostic._object(diagnostic._array(tool['extensions'], 1)[0])
    pack['semanticVersion'] = pack.pop('version')
    path = tmp_path / 'upload.sarif'
    path.write_text(json.dumps(report))
    parsed = diagnostic.read_report(path, tmp_path)
    assert parsed.components == (diagnostic.Component('codeql/python-queries', '1.9.2'),)
    pack['version'] = '9.9.9'
    path.write_text(json.dumps(report))
    with pytest.raises(diagnostic.DiagnosticError, match='ambiguous component version'):
        diagnostic.read_report(path, tmp_path)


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
