"""Run the observer against the pinned ZAP core's read-only interfaces without Java or sockets."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
from scripts import check_zap_af_observer as fixture
from scripts import zap_pii_af_bridge as bridge
from scripts import zap_pii_provenance as provenance

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = 'private-original-response-marker'
ORIGINAL = fixture.PAGE.decode().replace('</body>', PRIVATE + '</body>')


def _input(count: int = 1) -> dict[str, Any]:
    instances = [{'id': str(i), 'evidence': fixture.TAIL} for i in range(1, count + 1)]
    return {
        'script': (ROOT / 'scripts/zap_pii_af.js').read_text(),
        'report': {
            'site': [{'alerts': [{'pluginid': '10062', 'count': str(count), 'instances': instances}]}]
        },
        'alerts': {
            str(i): {
                'id': i,
                'pluginId': 10062,
                'evidence': fixture.TAIL,
                'historyId': 100 + i,
                'uri': 'https://example.test/',
            }
            for i in range(1, count + 1)
        },
        'history': {
            **{str(100 + i): ORIGINAL for i in range(1, count + 1)},
            '999': 'A later response must not replace the recorded response.',
        },
    }


def _observe(value: dict[str, Any]) -> dict[str, Any]:
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js is required by the browser milestone gate')
    result = subprocess.run(
        [node, str(ROOT / 'tests/fixtures/zap_af_observer_mock.js')],
        input=json.dumps(value),
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    return cast(dict[str, Any], json.loads(result.stdout))


def _capture(result: dict[str, Any]) -> dict[str, Any]:
    stream = io.BytesIO(b''.join(json.dumps(frame).encode() + b'\n' for frame in result['frames']))
    return cast(dict[str, Any], bridge.capture(stream, provenance.classify))


def test_pinned_zap_217_reads_exact_alert_and_its_original_history() -> None:
    """Regression: ExtensionAlert.getAlert was introduced after the pinned ZAP 2.17 image."""
    result = _observe(_input())
    capture = _capture(result)
    assert result['alertReads'] == [1]
    assert result['historyReads'] == [101]
    assert result['logs'] == []
    assert result['events'] == ['connected', 'output_closed', 'acknowledged', 'closed']
    assert result['frames'][1]['body'] == ORIGINAL
    assert capture['capture_status'] == 'captured'
    assert capture['records'][0]['context'] == 'candidate_nicegui_uuid4_tail_only'
    assert all(value not in json.dumps(capture) for value in (PRIVATE, fixture.TAIL, fixture.CLIENT, 'body'))


@pytest.mark.parametrize('problem', ['missing', 'id', 'plugin', 'evidence', 'invalid-report-id'])
def test_mismatched_record_never_reads_response_history(problem: str) -> None:
    """Regression: an exact report ID lookup must not borrow another alert's evidence or message."""
    value = _input()
    if problem == 'missing':
        value['alerts'].clear()
    elif problem == 'id':
        value['alerts']['1']['id'] = 2
    elif problem == 'plugin':
        value['alerts']['1']['pluginId'] = 10001
    elif problem == 'evidence':
        value['alerts']['1']['evidence'] = 'different-evidence'
    else:
        value['report']['site'][0]['alerts'][0]['instances'][0]['id'] = 'invalid'
    result = _observe(value)
    capture = _capture(result)
    assert result['alertReads'] == ([] if problem == 'invalid-report-id' else [1])
    assert result['historyReads'] == []
    assert capture['capture_status'] == 'history_unavailable'
    assert capture['records'][0]['reason'] == 'history_read_error'
    assert 'body' not in result['frames'][1]
    assert result['logs'] == []


def test_missing_original_history_remains_unavailable() -> None:
    """Regression: an alert with a missing history record cannot use a later response instead."""
    value = _input()
    value['history'].pop('101')
    result = _observe(value)
    capture = _capture(result)
    assert result['historyReads'] == [101]
    assert capture['capture_status'] == 'history_unavailable'
    assert capture['records'][0]['reason'] == 'missing_history'
    assert 'body' not in result['frames'][1]


def test_history_reads_remain_bounded_by_record_limit() -> None:
    """Regression: exact-ID lookup must retain the ten-record cap without enumerating the history table."""
    result = _observe(_input(13))
    capture = _capture(result)
    assert result['alertReads'] == list(range(1, 11))
    assert result['historyReads'] == list(range(101, 111))
    assert capture['capture_status'] == 'captured'
    assert capture['observed_alerts'] == 13
    assert capture['truncated'] is True
    assert len(capture['records']) == 10


def test_empty_report_performs_no_history_reads() -> None:
    """Regression: a zero-finding report must still complete framing without looking up unrelated history."""
    result = _observe(_input(0))
    capture = _capture(result)
    assert result['alertReads'] == result['historyReads'] == []
    assert capture['capture_status'] == 'captured'
    assert capture['observed_alerts'] == 0
    assert capture['records'] == []
