"""The optional CodeQL log projection must never copy report evidence into CI logs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from scripts import codeql_diagnostics


def _report(uri: str, *, rule_id: str = 'py/example-check') -> dict[str, object]:
    return {
        'runs': [
            {
                'tool': {
                    'driver': {
                        'rules': [
                            {
                                'id': rule_id,
                                'properties': {'security-severity': '7.5'},
                                'help': {'text': 'private help text must not be logged'},
                            }
                        ]
                    }
                },
                'results': [
                    {
                        'ruleId': rule_id,
                        'message': {'text': 'private evidence value\n::error::untrusted message'},
                        'locations': [
                            {
                                'physicalLocation': {
                                    'artifactLocation': {'uri': uri},
                                    'region': {'startLine': 17, 'snippet': {'text': 'private source value'}},
                                    'contextRegion': {'snippet': {'text': 'private surrounding source'}},
                                }
                            }
                        ],
                        'codeFlows': [{'message': {'text': 'private data-flow value'}}],
                    }
                ],
            }
        ]
    }


def test_log_finding_metadata_without_evidence(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Regression: unavailable annotations need location diagnostics, never a dump of SARIF evidence."""
    reports = tmp_path / 'reports'
    reports.mkdir()
    repository = tmp_path / 'repo'
    repository.mkdir()
    (reports / 'python.sarif').write_text(json.dumps(_report('scripts/example.py')))

    assert codeql_diagnostics.main([str(reports), '--repository-root', str(repository)]) == 0

    captured = capsys.readouterr()
    assert captured.err == ''
    assert len(captured.out.splitlines()) == 1
    assert json.loads(captured.out) == {
        'rule': 'py/example-check',
        'severity': 'high',
        'path': 'scripts/example.py',
        'line': 17,
    }
    assert 'private' not in captured.out
    assert '::error::' not in captured.out


def test_metadata_is_json_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Regression: metadata line breaks must not become GitHub workflow commands."""
    rule_id = 'py/example\n::error::untrusted metadata'
    (tmp_path / 'python.sarif').write_text(json.dumps(_report('scripts/example.py', rule_id=rule_id)))

    assert codeql_diagnostics.main([str(tmp_path)]) == 0

    output = capsys.readouterr().out
    assert len(output.splitlines()) == 1
    assert '\\n::error::' in output
    assert json.loads(output)['rule'] == rule_id


@pytest.mark.parametrize(
    'uri',
    [
        '../outside.py',
        'file:///outside.py',
        'https://example.test/source.py',
        '//example.test/source.py',
        'scripts/example.py?private-value',
        'scripts/example.py#private-value',
        'scripts/%00example.py',
        'scripts/%0Aexample.py',
    ],
)
def test_locations_stay_within_repository(tmp_path: Path, uri: str) -> None:
    """Diagnostic output must not expose external paths, URL values or malformed locations."""
    finding = next(codeql_diagnostics.findings(_report(uri), tmp_path))
    assert finding['path'] is None
    assert set(finding) == {'rule', 'severity', 'path', 'line'}


def test_rule_index_and_severity_fallback(tmp_path: Path) -> None:
    report = {
        'runs': [
            {
                'tool': {
                    'driver': {
                        'rules': [{'id': 'actions/example', 'defaultConfiguration': {'level': 'warning'}}]
                    }
                },
                'results': [{'ruleIndex': 0}],
            }
        ]
    }
    assert list(codeql_diagnostics.findings(report, tmp_path)) == [
        {'rule': 'actions/example', 'severity': 'warning', 'path': None, 'line': None}
    ]


def test_invalid_sarif_does_not_echo_content(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / 'python.sarif').write_text('private malformed report content')
    assert codeql_diagnostics.main([str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == captured.err == ''
