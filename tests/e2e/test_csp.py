"""Strict CSP acceptance in the real browser. The milestone container runs INSIGHT_CSP=enforce."""

from __future__ import annotations

import os
from typing import Any

import pytest

if not os.environ.get('INSIGHT_E2E_URL') or not os.environ.get('INSIGHT_E2E_PASSWORD'):
    pytest.skip('set INSIGHT_E2E_URL and INSIGHT_E2E_PASSWORD to run browser tests', allow_module_level=True)

from .test_browser import browser, expect, show, sign_in
from .test_readability import screens
from .test_theme_and_mobile import new_context

__all__ = ['browser']
pytestmark = pytest.mark.e2e

_OBSERVE = """() => {
  window.insightPolicyViolations = [];
  document.addEventListener('securitypolicyviolation', (event) => {
    window.insightPolicyViolations.push({directive: event.effectiveDirective, blocked: event.blockedURI});
  });
}"""


def test_every_screen_and_dynamic_dialog_work_with_csp_enforced(browser: Any) -> None:
    context = new_context(browser, reduced_motion='reduce')
    context.add_init_script(f'({_OBSERVE})();')
    page = context.new_page()
    errors: list[str] = []
    page.on('pageerror', lambda error: errors.append(str(error)))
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
            assert errors == [], screen
        page.get_by_role('button', name='Larger text').click()
        expect(page.locator('html')).to_have_attribute('data-text', 'large')
        assert page.evaluate('window.insightPolicyViolations') == []
        assert errors == []
    finally:
        context.close()


def test_enforcement_blocks_injected_code_and_inline_styles(browser: Any) -> None:
    context = new_context(browser)
    context.add_init_script(f'({_OBSERVE})();')
    page = context.new_page()
    try:
        response = page.goto('/login')
        assert response is not None
        assert 'content-security-policy' in response.headers
        page.evaluate("""() => {
          const script = document.createElement('script');
          script.textContent = 'window.injectedCodeRan = true';
          document.body.append(script);
          const style = document.createElement('style');
          style.textContent = 'body { --injected-style: blocked; }';
          document.body.append(style);
        }""")
        page.wait_for_function('window.insightPolicyViolations.length >= 2')
        assert page.evaluate('window.injectedCodeRan === undefined')
        assert page.evaluate('getComputedStyle(document.body).getPropertyValue("--injected-style")') == ''
        assert {item['directive'] for item in page.evaluate('window.insightPolicyViolations')} >= {
            'script-src-elem',
            'style-src-elem',
        }
    finally:
        context.close()
