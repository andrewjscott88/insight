"""Exercise the actual pinned baseline scanner against a loopback-only synthetic PII fixture.

The fixture deliberately triggers rule 10062. Its synthetic number is never taken from an application
scan, and its result establishes observer compatibility, not a false-positive verdict for other runs.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

# Synthetic Maestro-shaped UUID tail with a valid Luhn checksum for ZAP rule 10062.
TAIL = '501000000007'
CLIENT = f'00000000-0000-4000-8000-{TAIL}'
PAGE = (
    '<!doctype html><html><head><title>Observer fixture</title></head><body>'
    f'<script type="module" nonce="{"a" * 43}">\n'
    'const app = createApp(parseElements(String.raw`{}`), {\n'
    f'version: "3.19.0", prefix: "", query: {{"client_id": "{CLIENT}", '
    '"next_message_id": 0, "implicit_handshake": true},\n'
    'extraHeaders: {}, transports: ["websocket", "polling"],\n});\n'
    '</script></body></html>'
).encode()


class _Fixture(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, _format: str, *_args: object) -> None:
        return  # The fixture needs no request log, and never receives an application session.


def _observer_stage(output: str) -> str:
    if 'Script type is required, but not specified' in output:
        return 'missing_script_type'
    stages = re.findall(
        r'Insight baseline original-response observer unavailable at '
        r'(report|transport|history|acknowledgement)\.',
        output,
    )
    return stages[-1] if stages else 'script_not_observed'


def _diagnostics(result: subprocess.CompletedProcess[str]) -> None:
    """Print fixed categories and an exit number, never replay raw scanner output or response text."""
    stage = _observer_stage(result.stdout + '\n' + result.stderr)
    observed = 'Using the Automation Framework' in result.stdout
    print(
        'Pinned baseline observer diagnostics: '
        f'exit={result.returncode}; automation_framework={observed}; stage={stage}.'
    )


def main() -> int:
    root = Path(__file__).resolve().parent
    with HTTPServer(('127.0.0.1', 0), _Fixture) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    str(root / 'zap_baseline_provenance.py'),
                    '-t',
                    f'http://127.0.0.1:{server.server_port}/',
                    '-I',
                    '-r',
                    'zap-report.html',
                    '-J',
                    'zap-report.json',
                    '-z',
                    '-silent',
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=240,
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)
    # No raw scanner output is replayed, even if the fixture or framework unexpectedly changes.
    if result.returncode != 0 or 'Using the Automation Framework' not in result.stdout:
        print('Pinned baseline observer compatibility failed: scanner engine or exit result.')
        _diagnostics(result)
        return 1
    checked = subprocess.run(
        [sys.executable, str(root / 'zap_baseline_provenance.py'), '--check'], check=False
    )
    if checked.returncode:
        _diagnostics(result)
        return 1
    evidence = json.loads(Path('/zap/wrk/zap-pii-provenance.json').read_text())
    if evidence['observed_alerts'] < 1 or not any(
        row.get('context') == 'candidate_nicegui_uuid4_tail_only' for row in evidence['records']
    ):
        print('Pinned baseline observer compatibility failed: no original synthetic response classified.')
        return 1
    print('Pinned Automation Framework observer captured the original synthetic response.')
    return 0


if __name__ == '__main__':
    try:
        status = main()
    except Exception:
        print('Pinned baseline observer compatibility could not complete.')
        status = 1
    raise SystemExit(status)
