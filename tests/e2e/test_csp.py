"""Strict CSP acceptance in the real browser. The milestone container runs INSIGHT_CSP=enforce."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import pytest

if not os.environ.get('INSIGHT_E2E_URL') or not os.environ.get('INSIGHT_E2E_PASSWORD'):
    pytest.skip('set INSIGHT_E2E_URL and INSIGHT_E2E_PASSWORD to run browser tests', allow_module_level=True)

from .browser_diagnostics import DIRECTIVES, BrowserDiagnostics
from .test_browser import BASE_URL, TIMEOUT, browser, expect, show, sign_in
from .test_readability import screens
from .test_theme_and_mobile import new_context

__all__ = ['browser']
pytestmark = pytest.mark.e2e

_OBSERVE = """() => {
  window.insightPolicyViolations = [];
  document.addEventListener('securitypolicyviolation', (event) => {
    if (window.insightPolicyViolations.length >= 24) return;
    const directives = __DIRECTIVES__;
    const directive = directives.includes(event.effectiveDirective) ? event.effectiveDirective : 'other';
    window.insightPolicyViolations.push({directive});
  });
}""".replace('__DIRECTIVES__', json.dumps(sorted(DIRECTIVES)))


def test_every_screen_and_dynamic_dialog_work_with_csp_enforced(browser: Any) -> None:
    context = new_context(browser, reduced_motion='reduce')
    diagnostics = BrowserDiagnostics(context, BASE_URL)
    context.add_init_script(f'({_OBSERVE})();')
    page = context.new_page()
    try:
        response = page.goto('/login')
        assert response is not None
        assert 'content-security-policy' in response.headers, (
            'Start the test instance with INSIGHT_CSP=enforce'
        )
        assert 'unsafe-eval' not in response.headers['content-security-policy']
        assert page.evaluate('window.insightPolicyViolations') == []
        sign_in(page)
        show(page, 'Investigate', 'Reports')
        page.get_by_role('button', name='Load demo').click()
        expect(page.get_by_text('Synthetic demo loaded').first).to_be_visible()
        page.get_by_role('button', name='Dismiss').click()
        for screen in screens(page):
            assert page.evaluate('window.insightPolicyViolations') == [], screen
            assert not diagnostics.page_error_seen, screen
        page.get_by_role('button', name='Larger text').click()
        expect(page.locator('html')).to_have_attribute('data-text', 'large')
        assert page.evaluate('window.insightPolicyViolations') == []
        assert not diagnostics.page_error_seen
    finally:
        sys.stdout.write(diagnostics.summary() + '\n')
        context.close()


def test_enforcement_blocks_injected_code_and_inline_styles(browser: Any) -> None:
    """Regression: strict-dynamic trusts programmatic scripts; rejected markup must enter through parsing."""
    context = new_context(browser)
    diagnostics = BrowserDiagnostics(context, BASE_URL)
    context.add_init_script(f'({_OBSERVE})();')
    page = context.new_page()
    fetched_policies: list[str] = []

    def inject_parser_markup(route: Any) -> None:
        fetched = route.fetch(max_redirects=0, timeout=TIMEOUT)
        assert fetched.status == 200
        body = fetched.text()
        head_count = body.count('</head>')
        assert head_count == 1
        fetched_policies.append(fetched.headers.get('content-security-policy', ''))
        # Use the actual response and headers. A privileged evaluate/createElement call would instead
        # exercise strict-dynamic's allowed non-parser-inserted path (CSP3 section 6.7.3.3).
        injection = (
            '<script id="csp-injected-script">window.injectedCodeRan = true;</script>'
            '<style id="csp-injected-style">body { --injected-style: blocked; }</style>'
        )
        route.fulfill(response=fetched, body=body.replace('</head>', injection + '</head>', 1))

    page.route(BASE_URL.rstrip('/') + '/login', inject_parser_markup)
    try:
        response = page.goto('/login')
        assert response is not None
        policy_unchanged = (
            len(fetched_policies) == 1
            and bool(fetched_policies[0])
            and response.headers.get('content-security-policy') == fetched_policies[0]
        )
        assert policy_unchanged, 'The parser fixture must retain the actual enforced response policy'
        for selector in ('#csp-injected-script', '#csp-injected-style'):
            assert page.locator(selector).evaluate('element => element.nonce === ""')
        page.wait_for_function('() => window.insightPolicyViolations.length >= 2', timeout=TIMEOUT)
        assert page.evaluate('window.injectedCodeRan === undefined')
        assert page.evaluate('getComputedStyle(document.body).getPropertyValue("--injected-style")') == ''
        assert {item['directive'] for item in page.evaluate('window.insightPolicyViolations')} >= {
            'script-src-elem',
            'style-src-elem',
        }
    finally:
        sys.stdout.write(diagnostics.summary() + '\n')
        context.close()
