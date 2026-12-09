"""The optional CodeQL log projection must never copy report evidence into CI logs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from scripts import codeql_diagnostics


def _report(
    uri: str, *, rule_id: str = 'py/example-check', flows: list[dict[str, object]] | None = None
) -> dict[str, object]:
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
                        'codeFlows': flows
                        if flows is not None
                        else [{'message': {'text': 'private data-flow value'}}],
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


def _flow(source: str, sink: str, *, line: int = 7) -> dict[str, object]:
    locations = [
        {
            'location': {
                'physicalLocation': {
                    'artifactLocation': {'uri': uri},
                    'region': {'startLine': number, 'snippet': {'text': 'private source evidence'}},
                },
                'message': {'text': 'private trace message'},
            },
            'state': {'credential': {'text': 'private token value'}},
            'module': 'private host name',
        }
        for uri, number in [(source, line), ('/private/middle.py', 8), (sink, 99)]
    ]
    return {
        'message': {'text': 'private flow evidence'},
        'threadFlows': [{'locations': locations, 'message': {'text': 'private thread evidence'}}],
    }


def test_flow_endpoints_exclude_evidence_and_intermediate_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: a primary sink alone cannot distinguish a real leak from a modeled call source."""
    report = _report('src/cli.py', flows=[_flow('src/keys.py', 'src/cli.py')])
    (tmp_path / 'python.sarif').write_text(json.dumps(report))

    assert codeql_diagnostics.main([str(tmp_path), '--repository-root', str(tmp_path)]) == 0

    captured = capsys.readouterr()
    assert captured.err == ''
    assert json.loads(captured.out)['flows'] == [
        {'source': {'path': 'src/keys.py', 'line': 7}, 'sink': {'path': 'src/cli.py', 'line': 99}}
    ]
    assert 'private' not in captured.out
    assert 'credential' not in captured.out
    assert 'snippet' not in captured.out
    assert 'state' not in captured.out


@pytest.mark.parametrize('uri', ['../private.py', 'https://example.test/private.py', 'src/%0Aprivate.py'])
def test_external_flow_endpoints_are_omitted(tmp_path: Path, uri: str) -> None:
    """Trace metadata has the same repository-only boundary as a finding's primary location."""
    flows = [_flow(uri, 'src/cli.py'), _flow('src/keys.py', uri)]
    finding = next(codeql_diagnostics.findings(_report('src/cli.py', flows=flows), tmp_path))
    assert 'flows' not in finding


def test_flow_output_is_bounded_and_deduplicated(tmp_path: Path) -> None:
    """Repeated or excessive traces must not flood public logs or expose extra SARIF fields."""
    flow = _flow('src/keys.py', 'src/cli.py')
    duplicated = next(codeql_diagnostics.findings(_report('src/cli.py', flows=[flow] * 100), tmp_path))
    assert len(duplicated['flows']) == 1
    flows = [_flow('src/keys.py', 'src/cli.py', line=number) for number in range(1, 101)]
    bounded = next(codeql_diagnostics.findings(_report('src/cli.py', flows=flows), tmp_path))
    assert len(bounded['flows']) == 3
    assert [pair['source']['line'] for pair in bounded['flows']] == [1, 2, 3]
