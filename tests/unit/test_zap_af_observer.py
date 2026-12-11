"""Baseline original-response diagnostics retain the AF engine and never persist raw response data."""

from __future__ import annotations

import copy
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import yaml
from scripts import check_zap_af_observer as fixture
from scripts import zap_baseline_provenance as baseline
from scripts import zap_pii_af_bridge as bridge
from scripts import zap_pii_provenance as provenance

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = 'private-response-session-marker'


def _encoded(*rows: dict[str, object]) -> io.BytesIO:
    return io.BytesIO(b''.join(json.dumps(row).encode() + b'\n' for row in rows))


def _response(**changes: object) -> dict[str, object]:
    return {
        'type': 'record',
        'ordinal': 1,
        'route': 'root_path',
        'body': fixture.PAGE.decode(),
        'evidence': fixture.TAIL,
        **changes,
    }


def _capture(*rows: dict[str, object], count: int = 1) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        bridge.capture(
            _encoded({'type': 'start', 'observed_alerts': count}, *rows, {'type': 'end'}),
            provenance.classify,
        ),
    )


def test_original_report_and_scan_jobs_are_retained_exactly() -> None:
    """Regression: enabling baseline provenance must not switch AF to the legacy --hook scan path."""
    plan = {
        'env': {'contexts': [{'name': 'Baseline', 'urls': ['https://example.test/']}]},
        'jobs': [
            {'type': 'passiveScan-config', 'parameters': {'scanOnlyInScope': False}},
            {'type': 'spider', 'parameters': {'maxDuration': 1}},
            {'type': 'passiveScan-wait', 'parameters': {'maxDuration': 0}},
            {'type': 'outputSummary', 'parameters': {'summaryFile': 'summary.json'}},
            {'type': 'report', 'parameters': {'template': 'traditional-html'}},
            {'type': 'report', 'parameters': {'template': 'traditional-json'}},
        ],
    }
    before = copy.deepcopy(plan)
    updated = baseline.append_observer(plan, Path('/zap/observer/zap_pii_af.js'))
    assert plan == before
    assert {**updated, 'jobs': updated['jobs'][:-2]} == before
    added, run = updated['jobs'][-2:]
    assert added['parameters']['type'] == 'standalone'
    assert added['parameters']['action'] == 'add'
    assert run['parameters']['action'] == 'run'
    # AF validates run separately; the earlier add action does not supply its required script type.
    assert run['parameters']['type'] == 'standalone'
    assert 'hook' not in json.dumps(updated)


def test_positive_fixture_satisfies_zap_pii_rule_number_and_checksum_contract() -> None:
    """Regression: the original synthetic tail failed Luhn and could never trigger the positive control."""
    # pscanrules-v78 PiiScanRule requires a Maestro-shaped number and commonlib PiiUtils.isValidLuhn.
    # https://github.com/zaproxy/zap-extensions/blob/pscanrules-v78/addOns/pscanrules/src/main/java/org/zaproxy/zap/extension/pscanrules/PiiScanRule.java
    # https://github.com/zaproxy/zap-extensions/blob/pscanrules-v78/addOns/commonlib/src/main/java/org/zaproxy/addon/commonlib/PiiUtils.java
    assert re.fullmatch(r'(?:5[0678]\d\d|6304|6390|67\d\d)\d{8,15}', fixture.TAIL)
    candidates = re.findall(r'(?:\d{3,}\s*)+', fixture.PAGE.decode())
    assert fixture.TAIL in candidates
    digits = [int(character) for character in fixture.TAIL]
    weighted = [digit * 2 if index % 2 == len(digits) % 2 else digit for index, digit in enumerate(digits)]
    assert sum(digit - 9 if digit > 9 else digit for digit in weighted) % 10 == 0
    assert provenance.classify(fixture.PAGE.decode(), fixture.TAIL)['context'] == (
        'candidate_nicegui_uuid4_tail_only'
    )


@pytest.mark.parametrize('extra', [['--hook=x'], ['--autooff'], ['--plan-only'], ['-n', 'context']])
def test_unsupported_engine_switches_are_refused(extra: list[str]) -> None:
    """Regression: the wrapper must never silently run an alternate scan engine."""
    with pytest.raises(ValueError, match='unsupported baseline invocation'):
        baseline._arguments(
            ['-t', 'https://example.test/', '-I', '-r', 'r.html', '-J', 'zap-report.json', *extra]
        )


@pytest.mark.parametrize('plan', [{}, {'jobs': []}, {'jobs': [{'type': 'spider'}]}])
def test_missing_original_reports_cannot_count_as_compatible(plan: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match='baseline plan has no'):
        baseline.append_observer(plan, Path('/zap/observer/zap_pii_af.js'))


@pytest.mark.parametrize(
    ('message', 'expected'),
    [
        ('Job: script Script type is required, but not specified', 'missing_script_type'),
        ('Insight baseline original-response observer unavailable at report.', 'report'),
        ('Insight baseline original-response observer unavailable at transport.', 'transport'),
        ('Insight baseline original-response observer unavailable at history.', 'history'),
        ('Insight baseline original-response observer unavailable at acknowledgement.', 'acknowledgement'),
        ('Unexpected output ' + PRIVATE, 'script_not_observed'),
    ],
)
@pytest.mark.parametrize('observed', [False, True])
def test_failed_fixture_diagnostics_do_not_replay_scanner_output(
    capsys: pytest.CaptureFixture[str], message: str, expected: str, observed: bool
) -> None:
    """Regression: an early AF failure needs a useful fixed stage without replaying scanner response data."""
    result = subprocess.CompletedProcess(
        args=['baseline'],
        returncode=3,
        stdout=('Using the Automation Framework\n' if observed else '') + PRIVATE,
        stderr=message + '\n' + fixture.PAGE.decode(),
    )
    fixture._diagnostics(result)
    output = capsys.readouterr()
    assert output.out == (
        f'Pinned baseline observer diagnostics: exit=3; automation_framework={observed}; stage={expected}.\n'
    )
    assert output.err == ''
    assert all(value not in output.out for value in (PRIVATE, fixture.TAIL, fixture.CLIENT, '<script'))


def test_original_response_is_classified_but_never_written_to_diagnostic() -> None:
    """Regression: exact scanner history provides context; later responses cannot replace that evidence."""
    result = _capture(_response(body=fixture.PAGE.decode().replace('</body>', PRIVATE + '</body>')))
    assert result['capture_status'] == 'captured'
    [row] = result['records']
    assert row['context'] == 'candidate_nicegui_uuid4_tail_only'
    encoded = json.dumps(result)
    assert all(value not in encoded for value in (PRIVATE, fixture.TAIL, fixture.CLIENT, '<script', 'body'))
    assert 'false_positive' not in encoded


@pytest.mark.parametrize('reason', ['missing_history', 'history_read_error'])
def test_unavailable_original_history_cannot_pass_the_diagnostic_gate(reason: str) -> None:
    result = _capture({'type': 'record', 'ordinal': 1, 'route': 'other', 'reason': reason})
    assert result['capture_status'] == 'history_unavailable'
    assert result['records'][0]['context'] == 'unknown'


@pytest.mark.parametrize('reason', ['response_limit', 'unsupported_evidence'])
def test_bounded_unknown_does_not_turn_into_a_clean_context(reason: str) -> None:
    result = _capture({'type': 'record', 'ordinal': 1, 'route': 'other', 'reason': reason})
    assert result['capture_status'] == 'captured'
    assert result['records'][0]['context'] == 'unknown'
    assert result['records'][0]['reason'] == reason


def test_more_than_ten_alerts_keep_explicit_truncation() -> None:
    result = _capture(*[_response(ordinal=i) for i in range(1, 11)], count=12)
    assert result['observed_alerts'] == 12
    assert result['truncated'] is True
    assert len(result['records']) == 10


@pytest.mark.parametrize(
    'rows',
    [
        [],
        [{'type': 'record', 'ordinal': 2, 'route': 'root_path'}],
        [_response(extra=PRIVATE)],
        [_response(body=['wrong', PRIVATE])],
        [_response(evidence=PRIVATE * 20)],
        [_response(body='x' * 1_000_001)],
        [{'type': 'record', 'ordinal': 1, 'route': PRIVATE, 'reason': PRIVATE}],
    ],
)
def test_malformed_or_missing_capture_is_unknown_without_leaking(rows: list[dict[str, object]]) -> None:
    """Regression: damaged diagnostics must fail availability instead of looking like no PII alerts."""
    result = _capture(*rows)
    assert result['capture_status'] == 'capture_error'
    assert PRIVATE not in json.dumps(result)


def test_bounded_reader_rejects_an_oversized_frame() -> None:
    result = bridge.capture(io.BytesIO(b'x' * (bridge.MAX_LINE_BYTES + 1)), provenance.classify)
    assert result['capture_status'] == 'capture_error'


def test_classifier_deadline_is_recorded_without_exception_text() -> None:
    def expired(_body: object, _evidence: object) -> dict[str, object]:
        raise TimeoutError(PRIVATE)

    result = bridge.capture(
        _encoded({'type': 'start', 'observed_alerts': 1}, _response(), {'type': 'end'}), expired
    )
    assert result['capture_status'] == 'deadline_exceeded'
    assert PRIVATE not in json.dumps(result)


def _write_receipts(directory: Path, capture: dict[str, object] | None = None) -> None:
    (directory / baseline.RECEIPT).write_text(
        json.dumps(
            {
                'schema': 'zap-baseline-observer-compatibility-v1',
                'automation_framework_observed': True,
                'original_plan_preserved': True,
                'baseline_sha256': 'a' * 64,
                'common_sha256': 'b' * 64,
                'scan_exit_code': 0,
            }
        )
    )
    (directory / baseline.PROVENANCE).write_text(json.dumps(capture or _capture(count=0)))


def test_separate_gate_requires_observed_af_and_capture(tmp_path: Path) -> None:
    assert not baseline.check(tmp_path)
    _write_receipts(tmp_path)
    assert baseline.check(tmp_path)
    assert not baseline.check(tmp_path, require_finding=True)
    _write_receipts(tmp_path, _capture(_response()))
    assert baseline.check(tmp_path, require_finding=True)
    receipt = json.loads((tmp_path / baseline.RECEIPT).read_text())
    receipt['automation_framework_observed'] = False
    (tmp_path / baseline.RECEIPT).write_text(json.dumps(receipt))
    assert not baseline.check(tmp_path)


@pytest.mark.parametrize('exit_code', [0, 1, 2, 3])
def test_wrapper_preserves_the_original_baseline_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    """Regression: observer availability is a separate gate, never an override of a failed scan."""
    original_path = tmp_path / 'zap-baseline.py'
    original_path.write_text('# pinned source fixture')
    common = tmp_path / 'zap_common.py'
    common.write_text('# pinned helper fixture')
    monkeypatch.setattr(baseline, 'COMMON', common)
    monkeypatch.setenv('INSIGHT_ZAP_OBSERVER_SOCKET', 'prior-value')
    generated: list[dict[str, Any]] = []
    argv = ['-t', 'https://example.test/', '-I', '-r', 'r.html', '-J', 'zap-report.json']

    def generate(path: str) -> None:
        plan = {
            'jobs': [{'type': 'spider'}, {'type': 'report', 'parameters': {'template': 'traditional-json'}}]
        }
        generated.append(copy.deepcopy(plan))
        Path(path).write_text(yaml.safe_dump(plan))

    def main(received: list[str]) -> None:
        assert received == argv
        module.generate_af_plan(str(tmp_path / 'actual.yaml'))
        executed = yaml.safe_load((tmp_path / 'actual.yaml').read_text())
        # Upstream RunScriptAction.verifyParameters rejects a missing type before any scan jobs run.
        assert executed['jobs'][-1]['parameters']['type'] == 'standalone'
        raise SystemExit(exit_code)

    module = SimpleNamespace(generate_af_plan=generate, main=main)
    monkeypatch.setattr(baseline, '_load_baseline', lambda _path: module)

    class Child:
        def __init__(self, command: list[str], **_kwargs: object) -> None:
            Path(command[-1]).touch()

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            return None

        def wait(self, timeout: int) -> int:
            assert timeout == 2
            return 0

    monkeypatch.setattr(subprocess, 'Popen', Child)
    assert baseline.run(argv, baseline=original_path, work=tmp_path) == exit_code
    receipt = json.loads((tmp_path / baseline.RECEIPT).read_text())
    assert receipt['scan_exit_code'] == exit_code
    assert receipt['original_plan_preserved'] is True
    assert receipt['automation_framework_observed'] is True
    assert os.environ['INSIGHT_ZAP_OBSERVER_SOCKET'] == 'prior-value'
    executed = yaml.safe_load((tmp_path / 'zap.yaml').read_text())
    assert executed['jobs'][:-2] == generated[0]['jobs']
    assert not baseline.check(tmp_path)


def test_private_socket_round_trip_persists_only_sanitized_output(tmp_path: Path) -> None:
    """Regression: raw response bytes travel in memory and cannot land in scan artifacts or logs."""
    path = tmp_path / 'p.sock'
    output = tmp_path / 'sanitized.json'
    code = (
        'from pathlib import Path\n'
        'import sys\n'
        'from scripts.zap_pii_af_bridge import serve\n'
        'raise SystemExit(serve(Path(sys.argv[1]), output=Path(sys.argv[2])))\n'
    )
    child = subprocess.Popen(
        [sys.executable, '-c', code, str(path), str(output)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
    )
    try:
        deadline = time.monotonic() + 5
        while not path.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert path.exists()
        assert path.stat().st_mode & 0o777 == 0o600
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.connect(str(path))
            connection.sendall(
                _encoded({'type': 'start', 'observed_alerts': 1}, _response(), {'type': 'end'}).getvalue()
            )
            connection.shutdown(socket.SHUT_WR)
            assert connection.recv(100) == b'captured\n'
        stdout, stderr = child.communicate(timeout=5)
        assert child.returncode == 0
        assert stdout == stderr == b''
        assert json.loads(output.read_text())['records'][0]['context'] == 'candidate_nicegui_uuid4_tail_only'
        assert fixture.TAIL not in output.read_text()
        assert {entry.name for entry in tmp_path.iterdir()} == {'p.sock', 'sanitized.json'}
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=5)


def test_signal_expiry_raises_only_a_fixed_message() -> None:
    with pytest.raises(TimeoutError, match='history deadline'):
        bridge._expired(signal.SIGALRM, None)


def test_baseline_workflow_preserves_authentication_reports_and_header_gate() -> None:
    """Regression: provenance collection must not replace baseline policy or its engine."""
    workflow = yaml.safe_load((ROOT / '.github/workflows/milestone-gate.yml').read_text())
    steps = workflow['jobs']['browser-and-dast']['steps']
    [scan] = [step['run'] for step in steps if 'zap_baseline_provenance.py "$@"' in step.get('run', '')]
    assert '-t "${INSIGHT_E2E_URL}/" -I -r zap-report.html -J zap-report.json' in scan
    assert 'replacer.full_list(0).replacement=${cookie}' in scan
    assert '${PWD}/scripts:/zap/observer:ro' in scan
    assert '--hook' not in scan
    assert '--autooff' not in scan
    assert '-silent' not in scan
    assert 'java.net.preferIPv4Stack=true' in scan
    assert any(
        step.get('run') == 'python scripts/check_browser_headers.py zap/zap-report.json' for step in steps
    )
    assert any(step.get('run') == 'python scripts/zap_baseline_provenance.py --check zap' for step in steps)
    [compatibility] = [step['run'] for step in steps if 'check_zap_af_observer.py' in step.get('run', '')]
    assert '--network none' in compatibility
    assert 'sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af' in compatibility
    assert all(step.get('continue-on-error') is not True for step in steps)
    [artifact] = [step for step in steps if step.get('with', {}).get('name') == 'e2e-and-dast']
    assert artifact['if'] == 'always()'
    assert {'zap/', 'zap-observer-self-test/'} <= set(artifact['with']['path'].splitlines())
