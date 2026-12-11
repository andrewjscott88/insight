"""Classify recorded ZAP 10062 evidence in its original response, without publishing that response.

Packaged scan hooks: https://www.zaproxy.org/docs/docker/scan-hooks/
``zap_get_alerts_wrap`` observes the unchanged report list; ``zap_pre_shutdown`` reads history before
``core.shutdown`` (zaproxy/zaproxy, docker/zap-full-scan.py and docker/zap_common.py). No hook changes
alerts, scanner settings, authentication, report contents or exit policy. Missing diagnostics are unknown.
"""

from __future__ import annotations

import json
import re
import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
from types import FrameType
from typing import Protocol, cast
from urllib.parse import urlsplit

MAX_ALERTS = 10
MAX_BODY_CHARACTERS = 1_000_000
MAX_OCCURRENCES = 128
HISTORY_SECONDS = 10
OUTPUT = Path('/zap/wrk/zap-pii-provenance.json')
_MARKER = 'const app = createApp(parseElements(String.raw`'
_STRING = r"""(?:"(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f]){0,200}"|'(?:[^'\\\x00-\x1f]|\\[^\x00-\x1f]){0,200}')"""
_OPTIONS = re.compile(
    # The reviewed security backport preserves this template byte for byte (ADR 0081).
    r"""\),\s*\{\s*version:\s*(?:"3\.19\.0(?:\+insight\.1)?"|"""
    r"""'3\.19\.0(?:\+insight\.1)?'),\s*prefix:\s*"""
    + _STRING
    + r""",\s*query:\s*\{\s*(?:"client_id"|'client_id'):\s*(?P<quote>["'])"""
    r'(?P<client_id>[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})'
    r"""(?P=quote),\s*(?:"next_message_id"|'next_message_id'):\s*(?:0|[1-9][0-9]{0,15}),\s*"""
    r"""(?:"implicit_handshake"|'implicit_handshake'):\s*(?:true|false|True|False)\s*\},\s*"""
    r'extraHeaders:\s*\{\s*\},\s*transports:\s*\[\s*'
    r"""(?:"websocket"|'websocket'|"polling"|'polling')"""
    r"""(?:,\s*(?:"websocket"|'websocket'|"polling"|'polling'))?\s*\],\s*\}\);"""
)


class History(Protocol):
    def message(self, id: str) -> object: ...


class Zap(Protocol):
    @property
    def core(self) -> History: ...


class _RecordedAlert:
    # ZAP's SourceFileLoader executes a bare ModuleType outside sys.modules. A plain class avoids
    # dataclass annotation introspection there, and its default repr never includes evidence.
    __slots__ = ('evidence', 'message_id', 'ordinal', 'route')

    def __init__(self, ordinal: int, message_id: str | None, evidence: str | None, route: str) -> None:
        self.ordinal = ordinal
        self.message_id = message_id
        self.evidence = evidence
        self.route = route


_pending: tuple[_RecordedAlert, ...] = ()
_capture_status = 'not_called'
_observed = 0


def _object(value: object) -> dict[str, object]:
    return cast(dict[str, object], value) if isinstance(value, dict) else {}


def _route(value: object) -> str:
    if isinstance(value, str) and len(value) <= 4096:
        try:
            parts = urlsplit(value)
            if parts.scheme in ('http', 'https') and parts.netloc and parts.path == '/':
                return 'root_path'
        except ValueError:
            return 'unknown'
    return 'other'


def zap_get_alerts_wrap(alert_dict: object) -> None:
    """Observe only bounded copies of the reported rule's records; leave the supplied object untouched."""
    global _pending, _capture_status, _observed
    _pending, _capture_status, _observed = (), 'capture_error', 0
    try:
        if not isinstance(alert_dict, dict):
            return
        entries = alert_dict.get('10062', [])
        if not isinstance(entries, list):
            return
        _observed = len(entries)
        pending = []
        for ordinal, entry in enumerate(entries[:MAX_ALERTS], start=1):
            row = _object(entry)
            message_id, evidence = row.get('messageId'), row.get('evidence')
            pending.append(
                _RecordedAlert(
                    ordinal,
                    message_id
                    if isinstance(message_id, str) and re.fullmatch(r'[0-9]{1,20}', message_id)
                    else None,
                    evidence if isinstance(evidence, str) and len(evidence) <= 128 else None,
                    _route(row.get('url')),
                )
            )
        _pending, _capture_status = tuple(pending), 'captured'
    except Exception:
        # Diagnostic failures must neither expose values in exceptions nor change the scan result.
        _pending, _capture_status = (), 'capture_error'


class _Modules(HTMLParser):
    _VOID = frozenset(
        (
            'area',
            'base',
            'br',
            'col',
            'embed',
            'hr',
            'img',
            'input',
            'link',
            'meta',
            'param',
            'source',
            'track',
            'wbr',
        )
    )
    _RAW_TEXT = frozenset(('title', 'textarea', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript'))

    def __init__(self, body: str) -> None:
        super().__init__(convert_charrefs=False)
        # HTMLParser increments its line counter only for '\n', not CR or Unicode line separators.
        self.offsets = [0, *(match.end() for match in re.finditer('\n', body))]
        self.current: tuple[int, bool] | None = None
        self.spans: list[tuple[int, int]] = []
        self.stack: list[str] = []
        self.seen: set[str] = set()
        self.valid = True

    def _offset(self) -> int:
        line, column = self.getpos()
        return self.offsets[line - 1] + column

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ('html', 'head', 'body'):
            parents = [] if tag == 'html' else ['html']
            self.valid &= self.stack == parents and tag not in self.seen
            self.valid &= tag != 'head' or 'body' not in self.seen
            self.valid &= tag != 'body' or 'head' in self.seen
            self.seen.add(tag)
        elif not self.stack or tag == 'plaintext':
            self.valid = False
        if tag == 'script':
            values = dict(attrs)
            supported = (
                self.valid
                and self.stack == ['html', 'body']
                and len(values) == len(attrs)
                and values.get('type') == 'module'
                and 'src' not in values
                and re.fullmatch(r'[A-Za-z0-9_-]{43}', values.get('nonce') or '') is not None
            )
            self.current = (self._offset() + len(self.get_starttag_text() or ''), supported)
        if tag not in self._VOID:
            self.stack.append(tag)
        if tag in self._RAW_TEXT:
            # HTMLParser handles script/style as raw text itself. Match the other non-executing text
            # containers too; do not reinterpret a script printed inside one as a live child element.
            self.set_cdata_mode(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in self._VOID:
            self.valid = False  # HTML self-closing syntax on a non-void element has ambiguous ancestry.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == 'script' and self.current is not None:
            start, supported = self.current
            if supported:
                self.spans.append((start, self._offset()))
            self.current = None
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.valid = False


def _top_level_code(prefix: str) -> bool:
    """Recognize code position conservatively, skipping comments and quoted/opaque template strings."""
    index = depth = 0
    while index < len(prefix):
        char = prefix[index]
        if prefix.startswith('//', index):
            index = prefix.find('\n', index + 2)
            if index < 0:
                return False
        elif prefix.startswith('/*', index):
            end = prefix.find('*/', index + 2)
            if end < 0:
                return False
            index = end + 1
        elif char in ('"', "'", '`'):
            quote = char
            index += 1
            while index < len(prefix) and prefix[index] != quote:
                if quote == '`' and prefix.startswith('${', index):
                    return False  # Unsupported JavaScript interpolation is not proven context.
                index += 2 if prefix[index] == '\\' else 1
            if index >= len(prefix):
                return False
        elif char == '/':
            return False  # No regex/division appears before the pinned bootstrap; do not guess its syntax.
        elif char == '{':
            depth += 1
        elif char == '}':
            depth -= 1
            if depth < 0:
                return False
        index += 1
    return depth == 0


def _bootstrap_span(body: str) -> tuple[int, int] | None:
    # The pinned template escapes backticks/$ in serialized elements. Treat extra raw markers anywhere
    # (including comments or attacker text) as ambiguous rather than choosing a convenient occurrence.
    if not body.rstrip().lower().endswith('</html>') or body.count(_MARKER) != 1:
        return None
    marker = body.index(_MARKER)
    modules = _Modules(body)
    modules.feed(body)
    modules.close()
    if not modules.valid or modules.stack or modules.seen != {'html', 'head', 'body'}:
        return None
    containing = [(start, end) for start, end in modules.spans if start <= marker < end]
    if len(containing) != 1:
        return None
    start, end = containing[0]
    if not _top_level_code(body[start:marker]):
        return None
    elements_start = marker + len(_MARKER)
    elements_end = body.find('`', elements_start, end)
    if elements_end < 0 or '${' in body[elements_start:elements_end]:
        return None
    if not isinstance(json.loads(body[elements_start:elements_end]), dict):
        return None
    options = _OPTIONS.match(body, elements_end + 1, end)
    return options.span('client_id') if options else None


def classify(body: object, evidence: object) -> dict[str, object]:
    """Describe all exact occurrences; a bootstrap candidate is context, never a false-positive verdict."""
    result: dict[str, object] = {'context': 'unknown', 'reason': 'unsupported_input'}
    if not isinstance(body, str) or not isinstance(evidence, str):
        return result
    result['evidence_characters'] = len(evidence)
    result['response_characters'] = len(body)
    if len(body) > MAX_BODY_CHARACTERS:
        return {**result, 'reason': 'response_limit'}
    if re.fullmatch(r'[0-9]{12,19}', evidence) is None:
        return {**result, 'reason': 'unsupported_evidence'}
    positions = []
    cursor = 0
    while (position := body.find(evidence, cursor)) >= 0:
        positions.append(position)
        if len(positions) > MAX_OCCURRENCES:
            return {**result, 'reason': 'occurrence_limit', 'occurrences_at_least': len(positions)}
        cursor = position + 1
    result['occurrences'] = len(positions)
    if not positions:
        return {**result, 'reason': 'evidence_not_present'}
    try:
        span = _bootstrap_span(body)
    except (ValueError, RecursionError):
        span = None
    inside = sum(span is not None and span[0] <= pos and pos + len(evidence) <= span[1] for pos in positions)
    result.update({'bootstrap_uuid_occurrences': inside, 'other_occurrences': len(positions) - inside})
    if span is None:
        return {**result, 'reason': 'bootstrap_not_recognized'}
    context = (
        'candidate_nicegui_uuid4_tail_only'
        if inside == len(positions)
        else 'mixed_bootstrap_and_other'
        if inside
        else 'outside_nicegui_client_id'
    )
    return {**result, 'context': context, 'reason': 'recorded_response_classified'}


class _HistoryDeadline(Exception):
    pass


def _expired(_signum: int, _frame: FrameType | None) -> None:
    raise _HistoryDeadline


@contextmanager
def _history_budget() -> Iterator[None]:
    # zap-api-python's history call has no timeout argument. Bound these read-only diagnostics on Linux
    # without changing any ZAP network option or replacing a timer another component owns.
    if threading.current_thread() is not threading.main_thread() or signal.getitimer(signal.ITIMER_REAL) != (
        0.0,
        0.0,
    ):
        raise _HistoryDeadline
    previous = signal.signal(signal.SIGALRM, _expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, HISTORY_SECONDS)
        yield
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            signal.signal(signal.SIGALRM, previous)


def zap_pre_shutdown(zap: Zap) -> None:
    """Read original messages while ZAP is alive; emit only fixed labels and bounded integer metadata."""
    records: list[dict[str, object]] = []
    report: dict[str, object] = {
        'schema': 'zap-pii-provenance-v1',
        'scope': 'recorded_10062_alerts_only',
        'capture_status': _capture_status,
        'observed_alerts': _observed,
        'alert_limit': MAX_ALERTS,
        'truncated': _observed > MAX_ALERTS,
        'history_status': 'unavailable',
        'records': records,
    }
    try:
        if _capture_status == 'captured':
            with _history_budget():
                for alert in _pending:
                    record: dict[str, object] = {'ordinal': alert.ordinal, 'route': alert.route}
                    try:
                        if alert.message_id is None:
                            record.update({'context': 'unknown', 'reason': 'invalid_message_id'})
                        else:
                            message = _object(zap.core.message(alert.message_id))
                            record.update(classify(message.get('responseBody'), alert.evidence))
                    except _HistoryDeadline:
                        raise
                    except Exception:
                        record.update({'context': 'unknown', 'reason': 'history_read_error'})
                    records.append(record)
            report['history_status'] = (
                'partial'
                if _observed > MAX_ALERTS or any(record.get('context') == 'unknown' for record in records)
                else 'read'
            )
    except _HistoryDeadline:
        report['history_status'] = 'deadline_or_timer_unavailable'
    except Exception:
        report['history_status'] = 'diagnostic_error'
    try:
        # No API response, headers, cookies, URL, evidence, digests or exception detail enters this object.
        encoded = json.dumps(report, ensure_ascii=True, sort_keys=True)
        OUTPUT.write_text(encoded + '\n', encoding='utf-8')
        print(encoded)
    except Exception:
        try:
            print('ZAP PII provenance unavailable: diagnostic output could not be stored.')
        except Exception:
            return  # Broken diagnostic output must not change ZAP's scan result or shutdown path.
