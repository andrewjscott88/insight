"""Bounded, same-origin browser diagnostics for CI; never log page data or raw error messages."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import nicegui
from nicegui import dependencies

MAX_RECORDS = 24
ERROR_CLASSES = frozenset(
    {
        'Error',
        'EvalError',
        'RangeError',
        'ReferenceError',
        'SyntaxError',
        'TypeError',
        'URIError',
        'AggregateError',
    }
)
DIRECTIVES = frozenset(
    {
        'default-src',
        'script-src',
        'script-src-elem',
        'script-src-attr',
        'style-src',
        'style-src-elem',
        'style-src-attr',
        'connect-src',
        'img-src',
        'font-src',
        'frame-src',
        'worker-src',
        'object-src',
        'base-uri',
        'form-action',
        'frame-ancestors',
    }
)
BLOCKED_KINDS = frozenset({'inline', 'eval', 'wasm-eval', 'data', 'blob', 'url', 'other'})
_OBSERVER = """(origin, directives) => {
  if (location.origin !== origin) return;
  let remaining = 24;
  document.addEventListener('securitypolicyviolation', event => {
    if (remaining-- <= 0) return;
    const blocked = event.blockedURI;
    const kind = ['inline', 'eval', 'wasm-eval'].includes(blocked) ? blocked :
      blocked.startsWith('data:') ? 'data' : blocked.startsWith('blob:') ? 'blob' :
      /^https?:/.test(blocked) ? 'url' : 'other';
    // Only the directive and a category cross the test binding, never the URL, nonce or source sample.
    const directive = directives.includes(event.effectiveDirective) ? event.effectiveDirective : 'other';
    void window.__insightBrowserDiagnostic({directive, blocked: kind});
  });
}"""


def _choice(value: object, allowed: frozenset[str]) -> str:
    return value if isinstance(value, str) and value in allowed else 'other'


def _trusted_sources() -> dict[str, str]:
    """Exact framework paths from the reviewed manifest, plus the fixed workspace bootstrap/assets."""
    asset_dir = Path(__file__).parents[2] / 'src' / 'insight' / 'static'
    manifest: dict[str, Any] = json.loads((asset_dir / 'csp-assets.json').read_text())
    prefix = f'/_nicegui/{manifest["nicegui"]}/'
    sources = {'/': '/', '/login': '/login'}
    for name in ('csp-runtime.js', 'csp-templates.js', 'csp-commands.js'):
        sources[f'/static/{name}'] = f'src/insight/static/{name}'
    for relative in manifest['framework']:
        if relative.startswith('static/') and relative.endswith(('.js', '.mjs')):
            sources[prefix + relative] = 'nicegui/' + relative
    package = Path(nicegui.__file__).parent
    for key, component in dependencies.js_components.items():
        if not component.path.is_relative_to(package):
            continue
        relative = component.path.relative_to(package).as_posix()
        if relative in manifest['framework']:
            sources[prefix + 'components/' + key] = 'nicegui/' + relative
    return sources


class BrowserDiagnostics:
    """Observe before navigation and retain at most 24 fixed-shape records; no effect on test outcomes."""

    def __init__(self, context: Any, base_url: str) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError('Browser diagnostics need an HTTP test origin without credentials')
        self._origin = (parsed.scheme, parsed.netloc)
        self._sources = _trusted_sources()
        self._records: list[dict[str, str | int]] = []
        self._indexes: dict[str, int] = {}
        self._truncated = False
        self.page_error_seen = False
        context.expose_binding('__insightBrowserDiagnostic', self._policy)
        origin = json.dumps(parsed.scheme + '://' + parsed.netloc)
        context.add_init_script(f'({_OBSERVER})({origin}, {json.dumps(sorted(DIRECTIVES))});')
        context.on('page', self._page)

    def _same_origin(self, url: str) -> bool:
        try:
            parsed = urlsplit(url)
        except ValueError:
            return False
        return (parsed.scheme, parsed.netloc) == self._origin

    def _location(self, url: object, line: object) -> dict[str, str | int]:
        if not isinstance(url, str) or len(url) > 4096 or not self._same_origin(url):
            return {}
        source = self._sources.get(urlsplit(url).path)
        if source is None:
            return {}
        result: dict[str, str | int] = {'source': source}
        if type(line) is int and 1 <= line <= 10_000_000:
            result['line'] = line
        return result

    def _append(self, record: dict[str, str | int]) -> None:
        key = json.dumps(record, sort_keys=True)
        if key in self._indexes:
            existing = self._records[self._indexes[key]]
            existing['count'] = min(int(existing['count']) + 1, 999)
        elif len(self._records) < MAX_RECORDS:
            self._indexes[key] = len(self._records)
            self._records.append({**record, 'count': 1})
        else:
            self._truncated = True

    def _policy(self, source: dict[str, Any], report: object) -> None:
        if not self._same_origin(source['frame'].url) or not isinstance(report, dict):
            return
        if set(report) != {'directive', 'blocked'}:
            return
        self._append(
            {
                'kind': 'csp',
                'directive': _choice(report['directive'], DIRECTIVES),
                'blocked': _choice(report['blocked'], BLOCKED_KINDS),
            }
        )

    def _page(self, page: Any) -> None:
        page.on('pageerror', lambda error: self._error(page, error))
        page.on('console', lambda message: self._console(page, message))

    def _error(self, page: Any, error: Any) -> None:
        self.page_error_seen = True
        if not self._same_origin(page.url):
            return
        record: dict[str, str | int] = {'kind': 'pageerror', 'class': _choice(error.name, ERROR_CLASSES)}
        # The stack's first line contains the message. Scan bounded location tokens only; retain none
        # of the stack, messages, query strings, fragment identifiers or unrecognized source paths.
        stack = error.stack if isinstance(error.stack, str) else ''
        locations = '\n'.join(stack[:8192].splitlines()[1:17])
        for match in re.finditer(r'https?://[^\s()]+', locations):
            url, _, column = match.group().rpartition(':')
            url, _, line = url.rpartition(':')
            if column.isdecimal() and line.isdecimal() and len(line) <= 8:
                location = self._location(url, int(line))
                if location:
                    record.update(location)
                    break
        self._append(record)

    def _console(self, page: Any, message: Any) -> None:
        if message.type != 'error' or not self._same_origin(page.url):
            return
        location = message.location
        line = location.get('lineNumber')
        self._append(
            {
                'kind': 'console-error',
                **self._location(location.get('url'), line + 1 if type(line) is int else None),
            }
        )

    def summary(self) -> str:
        """Only this projection may be printed; it cannot contain arbitrary browser-supplied text."""
        return json.dumps(
            {'browser_diagnostics': self._records, 'truncated': self._truncated}, sort_keys=True
        )
