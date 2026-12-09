"""Browser gate diagnostics must be useful without copying page data or broadening the policy."""

from __future__ import annotations

import json
import shutil
import subprocess
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from tests.e2e.browser_diagnostics import MAX_RECORDS, BrowserDiagnostics

ORIGIN = 'https://insight.insight.test'


def observe() -> tuple[BrowserDiagnostics, MagicMock, MagicMock]:
    context = MagicMock()
    diagnostics = BrowserDiagnostics(context, ORIGIN)
    page = MagicMock(url=ORIGIN + '/')
    context.on.call_args.args[1](page)
    return diagnostics, context, page


def records(diagnostics: BrowserDiagnostics) -> list[dict[str, Any]]:
    value: list[dict[str, Any]] = json.loads(diagnostics.summary())['browser_diagnostics']
    return value


def handler(page: MagicMock, name: str) -> Any:
    return next(call.args[1] for call in page.on.call_args_list if call.args[0] == name)


def test_runtime_failure_keeps_only_its_class_and_reviewed_source_location() -> None:
    """Regression: failed SSO workspace assertions omitted the browser failure's source location."""
    diagnostics, _, page = observe()
    error = SimpleNamespace(
        name='TypeError',
        stack=f'TypeError: private document text\n    at {ORIGIN}/static/csp-runtime.js:28:7',
    )
    handler(page, 'pageerror')(error)
    assert records(diagnostics) == [
        {
            'kind': 'pageerror',
            'class': 'TypeError',
            'source': 'src/insight/static/csp-runtime.js',
            'line': 28,
            'count': 1,
        }
    ]
    assert 'private' not in diagnostics.summary()


@pytest.mark.parametrize(
    'source',
    [
        ORIGIN + '/api/documents/private-title:12:3',
        'https://other.example/static/csp-runtime.js:12:3',
        'https://insight.insight.test.other.example/static/csp-runtime.js:12:3',
        'https://credential@insight.insight.test/static/csp-runtime.js:12:3',
        ORIGIN + '/static/csp-runtime.js:100000000000:3',
    ],
)
def test_unreviewed_sources_are_never_logged(source: str) -> None:
    diagnostics, _, page = observe()
    handler(page, 'pageerror')(SimpleNamespace(name='secret-error-name', stack=f'private\n at {source}'))
    assert records(diagnostics) == [{'kind': 'pageerror', 'class': 'other', 'count': 1}]


def test_secret_query_fragment_and_error_message_are_discarded() -> None:
    diagnostics, _, page = observe()
    handler(page, 'pageerror')(
        SimpleNamespace(
            name='Error',
            stack=(
                f'private {ORIGIN}/static/csp-templates.js:1:1\n'
                f' at {ORIGIN}/static/csp-runtime.js?token=private#private:14:2'
            ),
        )
    )
    assert records(diagnostics)[0]['source'] == 'src/insight/static/csp-runtime.js'
    assert records(diagnostics)[0]['line'] == 14
    assert 'private' not in diagnostics.summary()


def test_console_errors_never_read_text_or_arguments() -> None:
    diagnostics, _, page = observe()

    class Console:
        type = 'error'

        def __init__(self) -> None:
            self.location = {'url': ORIGIN + '/static/csp-runtime.js?private', 'lineNumber': 5}

        def __getattr__(self, name: str) -> None:
            raise AssertionError('Console text and arguments must remain unread')

    handler(page, 'console')(Console())
    assert records(diagnostics) == [
        {'kind': 'console-error', 'source': 'src/insight/static/csp-runtime.js', 'line': 6, 'count': 1}
    ]


def test_policy_binding_projects_only_finite_fields_and_ignores_provider_pages() -> None:
    diagnostics, context, page = observe()
    binding = context.expose_binding.call_args.args[1]
    binding({'frame': page}, {'directive': 'script-src-elem', 'blocked': 'inline'})
    binding({'frame': page}, {'directive': 'private', 'blocked': ORIGIN + '/private'})
    binding({'frame': page}, {'directive': 'script-src', 'blocked': 'eval', 'sample': 'private'})
    page.url = 'https://idp.insight.test/'
    binding({'frame': page}, {'directive': 'script-src', 'blocked': 'eval'})
    handler(page, 'pageerror')(SimpleNamespace(name='Error', stack='private'))
    assert records(diagnostics) == [
        {'kind': 'csp', 'directive': 'script-src-elem', 'blocked': 'inline', 'count': 1},
        {'kind': 'csp', 'directive': 'other', 'blocked': 'other', 'count': 1},
    ]


def test_record_count_and_repeated_event_counters_are_bounded() -> None:
    diagnostics, _, page = observe()
    console = handler(page, 'console')
    for line in range(MAX_RECORDS + 20):
        console(SimpleNamespace(type='error', location={'url': ORIGIN + '/', 'lineNumber': line}))
    for _ in range(1200):
        console(SimpleNamespace(type='error', location={'url': ORIGIN + '/', 'lineNumber': 0}))
    handler(page, 'pageerror')(SimpleNamespace(name='Error', stack='not retained after the cap'))
    assert len(records(diagnostics)) == MAX_RECORDS
    assert records(diagnostics)[0]['count'] == 999
    assert json.loads(diagnostics.summary())['truncated'] is True
    assert diagnostics.page_error_seen  # A full diagnostic buffer cannot make the acceptance check pass.


def test_browser_observer_filters_before_crossing_the_binding_and_caps_events() -> None:
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js is required by the browser milestone gate')
    _, context, _ = observe()
    script = context.add_init_script.call_args.args[0]
    check = """
const vm = require('node:vm');
const assert = require('node:assert/strict');
const script = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const values = [];
let observe;
const context = vm.createContext({
  location: {origin: 'https://insight.insight.test'},
  document: {addEventListener(name, handler) { observe = handler; }},
  window: {__insightBrowserDiagnostic(value) { values.push(value); }},
}, {codeGeneration: {strings: false, wasm: false}});
vm.runInContext(script, context);
observe({effectiveDirective: 'private', blockedURI: 'https://example.test/private?secret'});
observe({effectiveDirective: 'script-src-elem', blockedURI: 'inline'});
for (let i = 0; i < 100; i++) observe({effectiveDirective: 'style-src', blockedURI: 'data:private'});
assert.equal(values.length, 24);
assert.equal(JSON.stringify(values).includes('private'), false);
assert.deepEqual(JSON.parse(JSON.stringify(values[0])), {directive: 'other', blocked: 'url'});
assert.deepEqual(JSON.parse(JSON.stringify(values[1])), {directive: 'script-src-elem', blocked: 'inline'});
const other = vm.createContext({location: {origin: 'https://idp.insight.test'}});
vm.runInContext(script, other); // no document/binding access on the identity provider's page
"""
    result = subprocess.run(
        [node, '-e', check], input=json.dumps(script), text=True, capture_output=True, check=False, timeout=10
    )
    assert result.returncode == 0, result.stderr
