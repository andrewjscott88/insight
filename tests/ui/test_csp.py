"""Nonces belong only to trusted page code; simulate real middleware and the NiceGUI workspace."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui.testing.user import User

pytestmark = pytest.mark.ui


class CodeTags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ('script', 'style'):
            self.tags.append(dict(attrs))


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'csp': 'enforce'}


async def test_workspace_uses_one_nonce_for_trusted_code_and_static_css(
    user: User, ui_env: SimpleNamespace
) -> None:
    await user.should_see('Intel brief')
    response = await ui_env.client.get('/')
    assert response.status_code == 200
    policy = response.headers['Content-Security-Policy']
    nonce = re.findall(r"'nonce-([A-Za-z0-9_-]{43})'", policy)[0]
    parsed = CodeTags()
    parsed.feed(response.text)
    assert len(parsed.tags) > 8
    assert all(tag.get('nonce') == nonce for tag in parsed.tags)
    assert '/static/csp-utilities.css' in response.text
    assert '/static/csp-runtime.js' in response.text
    assert 'tailwindcss.min.js' not in response.text
    assert 'insightCsp.install(Vue)' in response.text
    # Simulate a dynamic dialog over the socket: server-side state, permission checks and fields survive.
    await user.should_see('Add intelligence')
    user.find('Add intelligence').click()
    await user.should_see('Document title')


def test_template_does_not_nonce_arbitrary_head_or_body_content() -> None:
    """Regression: stamping every tag in the rendered response would authorize injected source HTML."""
    from nicegui.client import templates

    from insight.csp_nicegui import install_csp_templates

    install_csp_templates()
    template = templates.env.get_template('index.html')
    html = template.render(
        request=SimpleNamespace(state=SimpleNamespace(csp_nonce='trusted')),
        head_html='<script id="untrusted-head">bad()</script><style id="untrusted-style">bad{}</style>',
        body_html='<style>/* framework */</style><script id="untrusted-body">bad()</script>',
        imports='{}',
        elements='{}',
        socket_io_js_query_params='{}',
        socket_io_js_extra_headers='{}',
        socket_io_js_transports='[]',
        vue_config='{}',
        translations=SimpleNamespace(),
    )
    tags = CodeTags()
    tags.feed(html)
    injected = [tag for tag in tags.tags if str(tag.get('id', '')).startswith('untrusted')]
    assert len(injected) == 3
    assert all('nonce' not in tag for tag in injected)
    assert '<style nonce="trusted">/* framework */</style>' in html
