"""Receive bounded original responses over a private socket; persist only sanitized classifications.

This process runs beside the baseline scan inside its throwaway container. Its socket's directory is
mode 0700; neither message bodies nor evidence are written to files, command arguments or logs.
"""

from __future__ import annotations

import json
import signal
import socket
import sys
from collections.abc import Callable
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import FrameType
from typing import Any, BinaryIO, cast

MAX_ALERTS = 10
MAX_LINE_BYTES = 6_010_000
HISTORY_SECONDS = 10
OUTPUT = Path('/zap/wrk/zap-pii-provenance.json')
_REASONS = frozenset(('missing_history', 'history_read_error', 'response_limit', 'unsupported_evidence'))


def _classifier() -> Callable[[object, object], dict[str, object]]:
    path = Path(__file__).with_name('zap_pii_provenance.py')
    spec = spec_from_file_location('insight_zap_provenance', path)
    if spec is None or spec.loader is None:
        raise RuntimeError('classifier unavailable')
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    if module.MAX_ALERTS != MAX_ALERTS or module.HISTORY_SECONDS != HISTORY_SECONDS:
        raise RuntimeError('classifier limits changed')
    return cast(Callable[[object, object], dict[str, object]], module.classify)


def _expired(_signum: int, _frame: FrameType | None) -> None:
    raise TimeoutError('history deadline')


def _row(stream: BinaryIO) -> dict[str, Any]:
    data = stream.readline(MAX_LINE_BYTES + 1)
    if not data.endswith(b'\n') or len(data) > MAX_LINE_BYTES:
        raise ValueError('invalid observer frame')
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError('invalid observer frame')
    return cast(dict[str, Any], value)


def capture(stream: BinaryIO, classify: Callable[[object, object], dict[str, object]]) -> dict[str, object]:
    """Validate framing and project only the existing classifier's fixed labels and integer counts."""
    records: list[dict[str, object]] = []
    report: dict[str, object] = {
        'schema': 'zap-pii-af-provenance-v1',
        'scope': 'recorded_10062_alerts_only',
        'capture_status': 'unavailable',
        'observed_alerts': 0,
        'alert_limit': MAX_ALERTS,
        'truncated': False,
        'records': records,
    }
    try:
        start = _row(stream)
        count = start.get('observed_alerts')
        if set(start) != {'type', 'observed_alerts'} or start['type'] != 'start':
            raise ValueError('invalid start')
        if type(count) is not int or not 0 <= count <= 1_000_000:
            raise ValueError('invalid count')
        report.update(observed_alerts=count, truncated=count > MAX_ALERTS)
        complete = True
        for ordinal in range(1, min(count, MAX_ALERTS) + 1):
            row = _row(stream)
            if (
                row.get('type') != 'record'
                or type(row.get('ordinal')) is not int
                or row['ordinal'] != ordinal
            ):
                raise ValueError('invalid record order')
            if row.get('route') not in ('root_path', 'other'):
                raise ValueError('invalid route')
            record: dict[str, object] = {'ordinal': ordinal, 'route': row['route']}
            if 'reason' in row:
                if set(row) != {'type', 'ordinal', 'route', 'reason'} or row['reason'] not in _REASONS:
                    raise ValueError('invalid unavailable record')
                record.update(context='unknown', reason=row['reason'])
                complete &= row['reason'] in ('response_limit', 'unsupported_evidence')
            else:
                if set(row) != {'type', 'ordinal', 'route', 'body', 'evidence'}:
                    raise ValueError('invalid response record')
                if not isinstance(row['body'], str) or not isinstance(row['evidence'], str):
                    raise ValueError('invalid response types')
                if len(row['body']) > 1_000_000 or len(row['evidence']) > 128:
                    raise ValueError('response bounds exceeded')
                record.update(classify(row['body'], row['evidence']))
            records.append(record)
        if _row(stream) != {'type': 'end'}:
            raise ValueError('invalid end')
        report['capture_status'] = 'captured' if complete else 'history_unavailable'
    except TimeoutError:
        report['capture_status'] = 'deadline_exceeded'
    except Exception:
        # Never stringify input or exceptions: either can contain a response or session credential.
        report['capture_status'] = 'capture_error'
    return report


def serve(socket_path: Path, *, output: Path = OUTPUT) -> int:
    classify = _classifier()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(socket_path))
        socket_path.chmod(0o600)
        server.listen(1)
        server.settimeout(1800)  # The wrapper owns and terminates this process after the baseline exits.
        connection, _ = server.accept()
        previous = signal.signal(signal.SIGALRM, _expired)
        try:
            signal.setitimer(signal.ITIMER_REAL, HISTORY_SECONDS)
            with connection, connection.makefile('rb') as stream:
                report = capture(stream, classify)
                # Only bounded classifications persist. The peer gets no response body or evidence back.
                output.write_text(json.dumps(report, ensure_ascii=True, sort_keys=True) + '\n')
                connection.sendall(b'captured\n')
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
    return 0


if __name__ == '__main__':
    try:
        result = serve(Path(sys.argv[1]))
    except Exception:
        # The wrapper's separate availability gate reports failure; raw transport errors stay private.
        result = 1
    raise SystemExit(result)
