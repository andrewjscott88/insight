"""Original-response diagnostics must neither disclose evidence nor downgrade a scanner finding."""

from __future__ import annotations

import copy
import json
import signal
from collections.abc import Callable
from dataclasses import dataclass
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml
from scripts import zap_pii_provenance as provenance

ROOT = Path(__file__).resolve().parents[2]
# Synthetic Luhn-valid Maestro tail; no value from a real scan is used in these fixtures.
TAIL = '501000000009'
CLIENT = f'00000000-0000-4000-8000-{TAIL}'
NONCE = 'a' * 43
PRIVATE = 'private-response-cookie-and-exception-marker'


def _bootstrap(
    *, client: str = CLIENT, elements: str = '{}', preamble: str = '', version: str = '3.19.0'
) -> str:
    return (
        f'{preamble}\nconst app = createApp(parseElements(String.raw`{elements}`), {{\n'
        f'  version: "{version}", prefix: "", query: {{"client_id": "{client}", '
        '"next_message_id": 0, "implicit_handshake": true},\n'
        '  extraHeaders: {}, transports: ["websocket", "polling"],\n});\n'
        'app.mount("#app");'
    )


def _module(code: str, *, attrs: str = f'type="module" nonce="{NONCE}"') -> str:
    return f'<script {attrs}>\n{code}\n</script>'


def _page(content: str | None = None, *, before: str = '', after: str = '') -> str:
    return (
        '<!doctype html><html><head><title>Test</title><meta charset="utf-8" /></head>\n<body>\n'
        + before
        + (_module(_bootstrap()) if content is None else content)
        + after
        + '\n</body></html>'
    )


def test_exact_bootstrap_tail_is_only_a_context_candidate() -> None:
    """Regression: a report evidence string alone cannot establish where it occurred in the page."""
    result = provenance.classify(_page(), TAIL)
    assert result['context'] == 'candidate_nicegui_uuid4_tail_only'
    assert result['occurrences'] == result['bootstrap_uuid_occurrences'] == 1
    assert result['other_occurrences'] == 0
    assert TAIL not in json.dumps(result)
    assert 'false_positive' not in json.dumps(result)


@pytest.mark.parametrize('version', ['3.19.0', '3.19.0+insight.1'])
def test_regression_reviewed_backport_preserves_bootstrap_provenance(version: str) -> None:
    """Regression: the explicit security build has the identical reviewed framework template."""
    result = provenance.classify(_page(_module(_bootstrap(version=version))), TAIL)
    assert result['context'] == 'candidate_nicegui_uuid4_tail_only'
    assert result['other_occurrences'] == 0
    assert 'false_positive' not in json.dumps(result)


def test_pinned_nicegui_template_with_real_python_query_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pinned template renders Python True/False; NiceGUI defines those JavaScript constants."""
    import nicegui
    from nicegui.client import templates

    from insight.csp_nicegui import install_csp_templates

    monkeypatch.setattr(templates.env, 'loader', templates.env.loader)
    install_csp_templates()
    html = templates.env.get_template('index.html').render(
        request=SimpleNamespace(state=SimpleNamespace(csp_nonce=NONCE)),
        version=nicegui.__version__,
        head_html='',
        body_html='<style>/* framework */</style>',
        imports='{}',
        elements='{}',
        prefix='',
        socket_io_js_query_params={
            'client_id': CLIENT,
            'next_message_id': 0,
            'implicit_handshake': True,
        },
        socket_io_js_extra_headers={},
        socket_io_js_transports=['websocket', 'polling'],
        vue_config='{}',
        translations=SimpleNamespace(),
    )
    assert "'implicit_handshake': True" in html
    assert provenance.classify(html, TAIL)['context'] == 'candidate_nicegui_uuid4_tail_only'


@pytest.mark.parametrize(
    'extra',
    [f'<p>Invoice card: {TAIL}</p>', f'<input name="card_number" value="{TAIL}">', f'<!-- {TAIL} -->'],
)
def test_matching_card_text_outside_bootstrap_is_mixed(extra: str) -> None:
    """Regression: a matching generated identifier must not conceal another occurrence in user content."""
    result = provenance.classify(_page(before=extra), TAIL)
    assert result['context'] == 'mixed_bootstrap_and_other'
    assert result['bootstrap_uuid_occurrences'] == result['other_occurrences'] == 1


def test_serialized_element_text_is_counted_outside_the_bootstrap_query() -> None:
    """Regression: client_id text inside String.raw element JSON is not the framework query field."""
    elements = json.dumps({'1': {'text': f'Card {TAIL}', 'client_id': CLIENT}})
    result = provenance.classify(_page(_module(_bootstrap(elements=elements))), TAIL)
    assert result['context'] == 'mixed_bootstrap_and_other'
    assert result['bootstrap_uuid_occurrences'] == 1
    assert result['other_occurrences'] == 2


@pytest.mark.parametrize('card', [TAIL, '4111111111111111'])
def test_plain_card_fields_are_never_identifier_candidates(card: str) -> None:
    """A genuine-looking card remains outside the bootstrap even when a different valid UUID is present."""
    bootstrap = _bootstrap(client='00000000-0000-4000-8000-abcdefabcdef')
    result = provenance.classify(
        _page(_module(bootstrap), before=f'<p>Payment card: {card}</p><input name="card" value="{card}">'),
        card,
    )
    assert result['context'] == 'outside_nicegui_client_id'
    assert result['bootstrap_uuid_occurrences'] == 0
    assert result['other_occurrences'] == 2


@pytest.mark.parametrize('separator', ['\r', '\v', '\f', '\x85', '\u2028', '\u2029', '\r\n'])
def test_html_offsets_use_only_literal_newlines(separator: str) -> None:
    """Regression: splitlines disagrees with HTMLParser positions and can misplace evidence spans."""
    prefix = f'<p>prefix{separator}content</p>\n'
    assert provenance.classify(_page(before=prefix), TAIL)['context'] == 'candidate_nicegui_uuid4_tail_only'
    result = provenance.classify(_page(before=prefix + f'<p>{TAIL}</p>'), TAIL)
    assert result['context'] == 'mixed_bootstrap_and_other'
    assert result['bootstrap_uuid_occurrences'] == result['other_occurrences'] == 1


@pytest.mark.parametrize(
    'tag',
    [
        'template',
        'textarea',
        'noscript',
        'xmp',
        'iframe',
        'noembed',
        'noframes',
        'plaintext',
        'svg',
        'math',
        'div',
    ],
)
def test_bootstrap_in_inert_foreign_or_nested_html_is_unknown(tag: str) -> None:
    """Regression: a script printed in inert HTML is not the live direct-body NiceGUI bootstrap."""
    result = provenance.classify(_page(f'<{tag}>{_module(_bootstrap())}</{tag}>'), TAIL)
    assert result['context'] == 'unknown'
    assert result['bootstrap_uuid_occurrences'] == 0


@pytest.mark.parametrize(
    'code',
    [
        '/*\n' + _bootstrap() + '\n*/',
        '// ' + _bootstrap().lstrip().replace('\n', ' '),
        'const quoted = ' + json.dumps(_bootstrap()) + ';',
        'function neverCalled() {\n' + _bootstrap() + '\n}',
        'if (false) {\n' + _bootstrap() + '\n}',
        'const dynamic = `${value}`;\n' + _bootstrap(),
    ],
)
def test_marker_in_unsupported_javascript_context_is_unknown(code: str) -> None:
    """Regression: matching source text in comments, strings or unevaluated blocks is not provenance."""
    assert provenance.classify(_page(_module(code)), TAIL)['context'] == 'unknown'


def test_html_comment_and_fake_client_id_fields_are_unknown() -> None:
    commented = _page('<!--' + _module(_bootstrap()) + '-->')
    assert provenance.classify(commented, TAIL)['context'] == 'unknown'
    fake_query = _page(_module('const fake = ' + json.dumps({'client_id': CLIENT}) + ';'))
    assert provenance.classify(fake_query, TAIL)['context'] == 'unknown'


@pytest.mark.parametrize(
    'content',
    [
        _module(_bootstrap()) * 2,
        _module(_bootstrap(version='3.19.0+insight.2')),
        _module(_bootstrap(version='3.19.0+unreviewed.1')),
        _module(_bootstrap(version='3.19.1')),
        _module(_bootstrap(version='4.1.0')),
        _module(_bootstrap(client=CLIENT.replace('-4000-', '-1000-'))),
        _module(_bootstrap(client=CLIENT.replace('-8000-', '-7000-'))),
        _module(_bootstrap(), attrs='type="module"'),
        _module(_bootstrap(), attrs=f'type="module" nonce="{NONCE}" src="/other.js"'),
        _module(_bootstrap(), attrs=f'type="module" nonce="{NONCE}" nonce="duplicate"'),
        _module(_bootstrap(elements='["not-an-object"]')),
        _module(_bootstrap(elements='{bad JSON}')),
        _module(_bootstrap(elements='{"interpolation":"${value}"}')),
        _module(_bootstrap().replace('extraHeaders: {},', 'extraHeaders: {private: "value"},')),
        _module(_bootstrap().replace('"next_message_id": 0,', '"extra": 1, "next_message_id": 0,')),
        '<div><span></div>' + _module(_bootstrap()),
        '<script/>ignored</script>' + _module(_bootstrap()),
        '<plaintext></plaintext>' + _module(_bootstrap()),
    ],
)
def test_unsupported_or_ambiguous_bootstrap_is_unknown(content: str) -> None:
    """Unsupported versions, UUID forms or template structure cannot establish the generated field."""
    assert provenance.classify(_page(content), TAIL)['context'] == 'unknown'


def test_normal_comments_and_void_elements_preserve_real_bootstrap() -> None:
    preamble = (
        '// pinned framework preamble\nimport DOMPurify from "dompurify";\n'
        'Element.prototype.setHTML = function (html) { this.innerHTML = DOMPurify.sanitize(html); };\n'
        '/* complete harmless comment */\ninsightCsp.install(Vue);'
    )
    page = _page(_module(_bootstrap(preamble=preamble)), before='<br><hr/><input disabled><img src="/x">')
    assert provenance.classify(page, TAIL)['context'] == 'candidate_nicegui_uuid4_tail_only'


@pytest.mark.parametrize(
    ('body', 'evidence', 'reason'),
    [
        (None, TAIL, 'unsupported_input'),
        (_page(), None, 'unsupported_input'),
        (_page(), ' 501000000009 ', 'unsupported_evidence'),
        (_page(), '11111111111', 'unsupported_evidence'),
        (_page(), '1' * 20, 'unsupported_evidence'),
        (_page(), '4111111111111111', 'evidence_not_present'),
        (_page()[:-7], TAIL, 'bootstrap_not_recognized'),
        (_page() + 'x' * provenance.MAX_BODY_CHARACTERS, TAIL, 'response_limit'),
        (_page(before=TAIL * (provenance.MAX_OCCURRENCES + 1)), TAIL, 'occurrence_limit'),
    ],
)
def test_missing_or_bounded_out_context_remains_unknown(body: object, evidence: object, reason: str) -> None:
    result = provenance.classify(body, evidence)
    assert result['context'] == 'unknown'
    assert result['reason'] == reason


class FakeHistory:
    def __init__(self, messages: dict[str, object]) -> None:
        self.messages = messages
        self.calls: list[str] = []

    def message(self, id: str) -> object:
        self.calls.append(id)
        result = self.messages[id]
        if isinstance(result, Exception):
            raise result
        return result


@dataclass
class FakeZap:
    core: FakeHistory


@pytest.fixture
def output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / 'zap-pii-provenance.json'
    monkeypatch.setattr(provenance, 'OUTPUT', path)
    monkeypatch.setattr(provenance, '_pending', ())
    monkeypatch.setattr(provenance, '_capture_status', 'not_called')
    monkeypatch.setattr(provenance, '_observed', 0)
    return path


def _alert(message_id: str = '123') -> dict[str, object]:
    return {
        'messageId': message_id,
        'evidence': TAIL,
        'url': f'https://{PRIVATE}.test/?session={PRIVATE}',
        'risk': 'High',
        'other': PRIVATE,
    }


def _message(body: str | None = None) -> dict[str, object]:
    return {
        'responseBody': _page() if body is None else body,
        'responseHeader': 'Set-Cookie: ' + PRIVATE,
        'requestHeader': 'Cookie: ' + PRIVATE,
        'requestBody': PRIVATE,
    }


def _report(output: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    stored = output.read_text()
    captured = capsys.readouterr()
    assert captured.out == stored
    assert captured.err == ''
    for private in (TAIL, CLIENT, NONCE, PRIVATE, 'responseBody', 'responseHeader', '<html>', 'sha256'):
        assert private not in stored
    result: dict[str, Any] = json.loads(stored)
    return result


def test_hooks_observe_original_history_without_changing_high_alerts(
    output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: provenance needs original ZAP history, without refetching pages or clearing alerts."""
    alerts = {'10062': [_alert()], 'other-rule': [{'risk': 'High', 'evidence': PRIVATE}]}
    original = copy.deepcopy(alerts)
    zap = FakeZap(FakeHistory({'123': _message()}))

    capture: Callable[[object], object] = provenance.zap_get_alerts_wrap
    shutdown: Callable[[provenance.Zap], object] = provenance.zap_pre_shutdown
    assert capture(alerts) is None
    assert shutdown(zap) is None

    assert alerts == original
    assert zap.core.calls == ['123']
    report = _report(output, capsys)
    assert report['scope'] == 'recorded_10062_alerts_only'
    assert report['capture_status'] == 'captured'
    assert report['history_status'] == 'read'
    assert report['observed_alerts'] == 1
    assert report['truncated'] is False
    assert report['records'][0]['route'] == 'root_path'
    assert report['records'][0]['context'] == 'candidate_nicegui_uuid4_tail_only'


def test_official_packaged_scan_loader_can_execute_the_hooks(
    output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: ZAP executes a bare ModuleType, where dataclass annotation introspection fails."""
    loader = SourceFileLoader('zap_hooks', str(ROOT / 'scripts/zap_pii_provenance.py'))
    module = ModuleType(loader.name)
    loader.exec_module(module)
    module.__dict__['OUTPUT'] = output
    module.zap_get_alerts_wrap({'10062': [_alert()]})
    module.zap_pre_shutdown(FakeZap(FakeHistory({'123': _message()})))
    report = _report(output, capsys)
    assert report['history_status'] == 'read'
    assert report['records'][0]['context'] == 'candidate_nicegui_uuid4_tail_only'


@pytest.mark.parametrize(
    ('alerts', 'capture', 'history'),
    [
        (None, 'not_called', 'unavailable'),
        ({}, 'captured', 'read'),
        ([], 'capture_error', 'unavailable'),
        ({'10062': {}}, 'capture_error', 'unavailable'),
    ],
)
def test_missing_callback_is_distinct_from_zero_recorded_alerts(
    output: Path,
    capsys: pytest.CaptureFixture[str],
    alerts: object,
    capture: str,
    history: str,
) -> None:
    """A scan exception may skip the hook; absence must not masquerade as a clean observed report."""
    zap = FakeZap(FakeHistory({}))
    if alerts is not None:
        provenance.zap_get_alerts_wrap(alerts)
    provenance.zap_pre_shutdown(zap)
    report = _report(output, capsys)
    assert report['capture_status'] == capture
    assert report['history_status'] == history
    assert report['records'] == []
    assert zap.core.calls == []


def test_bad_history_and_malformed_records_are_partial_and_redacted(
    output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """History exceptions and malformed entries must not turn into empty-clean diagnostics or leak values."""
    provenance.zap_get_alerts_wrap({'10062': [_alert('1'), None, _alert(PRIVATE), _alert('2'), _alert('3')]})
    zap = FakeZap(
        FakeHistory(
            {
                '1': RuntimeError(PRIVATE + TAIL),
                '2': {'responseBody': ['malformed', PRIVATE]},
                '3': _message(_page() + 'x' * provenance.MAX_BODY_CHARACTERS),
            }
        )
    )
    provenance.zap_pre_shutdown(zap)
    report = _report(output, capsys)
    assert report['history_status'] == 'partial'
    assert [row['reason'] for row in report['records']] == [
        'history_read_error',
        'invalid_message_id',
        'invalid_message_id',
        'unsupported_input',
        'response_limit',
    ]
    assert all(row['context'] == 'unknown' for row in report['records'])
    assert zap.core.calls == ['1', '2', '3']


def test_record_limit_reports_truncation_and_does_not_fetch_extra_messages(
    output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    alerts = [_alert(str(number)) for number in range(provenance.MAX_ALERTS + 3)]
    provenance.zap_get_alerts_wrap({'10062': alerts})
    zap = FakeZap(FakeHistory({str(number): _message() for number in range(provenance.MAX_ALERTS)}))
    provenance.zap_pre_shutdown(zap)
    report = _report(output, capsys)
    assert report['observed_alerts'] == provenance.MAX_ALERTS + 3
    assert report['truncated'] is True
    assert report['history_status'] == 'partial'
    assert len(report['records']) == len(zap.core.calls) == provenance.MAX_ALERTS


def test_deadline_stops_remaining_history_without_leaking_partial_evidence(
    output: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    provenance.zap_get_alerts_wrap({'10062': [_alert('1'), _alert('2'), _alert('3')]})
    zap = FakeZap(FakeHistory({'1': _message(), '2': provenance._HistoryDeadline(), '3': _message()}))
    handler = signal.getsignal(signal.SIGALRM)
    provenance.zap_pre_shutdown(zap)
    assert signal.getsignal(signal.SIGALRM) == handler
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    report = _report(output, capsys)
    assert report['history_status'] == 'deadline_or_timer_unavailable'
    assert report['observed_alerts'] == 3
    assert len(report['records']) == 1
    assert zap.core.calls == ['1', '2']


def test_existing_timer_is_not_replaced(
    output: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    provenance.zap_get_alerts_wrap({'10062': [_alert()]})
    zap = FakeZap(FakeHistory({}))
    monkeypatch.setattr(signal, 'getitimer', lambda _timer: (7.0, 0.0))
    handler = signal.getsignal(signal.SIGALRM)
    provenance.zap_pre_shutdown(zap)
    assert signal.getsignal(signal.SIGALRM) == handler
    assert zap.core.calls == []
    assert _report(output, capsys)['history_status'] == 'deadline_or_timer_unavailable'


def test_budget_restores_handler_when_clearing_timer_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Diagnostic cleanup must restore the caller's signal handler even if timer cleanup fails."""
    original = signal.getsignal(signal.SIGALRM)

    def timer(_which: int, seconds: float) -> tuple[float, float]:
        if seconds == 0:
            raise OSError(PRIVATE)
        return (0.0, 0.0)

    monkeypatch.setattr(signal, 'setitimer', timer)
    with pytest.raises(OSError, match=PRIVATE), provenance._history_budget():
        assert signal.getsignal(signal.SIGALRM) == provenance._expired
    assert signal.getsignal(signal.SIGALRM) == original


def test_unwritable_diagnostic_does_not_change_scan_control_flow(
    output: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: optional diagnostic storage failure must not replace the scanner's own exit result."""
    monkeypatch.setattr(provenance, 'OUTPUT', output.parent)
    provenance.zap_get_alerts_wrap({'10062': [_alert()]})
    provenance.zap_pre_shutdown(FakeZap(FakeHistory({'123': _message()})))
    captured = capsys.readouterr()
    assert captured.err == ''
    assert captured.out == 'ZAP PII provenance unavailable: diagnostic output could not be stored.\n'
    assert not output.exists()


def test_broken_output_and_its_exception_do_not_escape(
    output: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: both the normal diagnostic print and its fallback may fail without affecting ZAP."""

    def broken_print(_value: str) -> None:
        raise OSError(PRIVATE + TAIL)

    monkeypatch.setattr(provenance, 'print', broken_print, raising=False)
    provenance.zap_get_alerts_wrap({})
    provenance.zap_pre_shutdown(FakeZap(FakeHistory({})))
    captured = capsys.readouterr()
    assert captured.out == captured.err == ''
    assert PRIVATE not in output.read_text()
    assert json.loads(output.read_text())['history_status'] == 'read'


def test_workflow_keeps_active_scan_authentication_and_all_existing_failure_gates() -> None:
    """The history hook is read-only, and its output has no role in any security pass/fail decision."""
    workflow = yaml.safe_load((ROOT / '.github/workflows/milestone-gate.yml').read_text())
    steps = workflow['jobs']['sso-gate']['steps']
    [scan] = [step['run'] for step in steps if 'zap-full-scan.py' in step.get('run', '')]
    assert '${PWD}/scripts/zap_pii_provenance.py:/zap/pii_provenance.py:ro' in scan
    assert '--hook=/zap/pii_provenance.py' in scan
    assert 'zap-full-scan.py -t https://insight.insight.test/ -I -m 2 -T 25' in scan
    assert (
        'ghcr.io/zaproxy/zaproxy:stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af'
        in scan
    )
    assert 'python tests/e2e/sso_flow.py analyst' in scan
    assert 'test "$(session)" = 200' in scan
    assert 'replacer.full_list(0).replacement=${cookie}' in scan
    assert 'select(.riskcode == "3")' in scan
    assert 'test "${high}" = 0' in scan
    assert 'jq' not in scan.split('--hook=')[1].split('\n')[0]
    assert 'zap-pii-provenance.json' not in scan
    assert any(
        step.get('run') == 'python scripts/check_browser_headers.py zap/zap-active.json' for step in steps
    )
    assert all(step.get('continue-on-error') is not True for step in steps)
    [artifacts] = [step for step in steps if step.get('with', {}).get('name') == 'sso-gate']
    assert artifacts['if'] == 'always()'
    assert 'zap/' in artifacts['with']['path'].splitlines()
