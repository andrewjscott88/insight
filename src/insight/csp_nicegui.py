"""Nonce only trusted template literals, with reviewed static browser assets (ADR 0054).

This modifies the installed template *source*, before rendering. It never parses or nonces a response,
report, Markdown or arbitrary HTML. Hash checks fail closed when framework internals change.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from jinja2 import ChoiceLoader, DictLoader

_ASSETS = Path(__file__).parent / 'static'


class _TemplateLoader(ChoiceLoader):
    """A recognizable override avoids nesting the shared Jinja loader across app instances."""


def install_csp_templates() -> None:
    """Attach the nonce at framework-controlled tags and install the finite client command bridge."""
    import nicegui
    from nicegui.client import templates

    root = Path(nicegui.__file__).parent
    manifest: dict[str, Any] = json.loads((_ASSETS / 'csp-assets.json').read_text())
    if manifest.get('nicegui') != nicegui.__version__:
        raise RuntimeError(
            'The NiceGUI version differs from the reviewed CSP assets. Install requirements.lock.'
        )
    for relative, expected in manifest['framework'].items():
        actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(
                'The installed NiceGUI files differ from the reviewed CSP assets. '
                'Install requirements.lock, or rebuild and review scripts/build_csp_assets.py output.'
            )
    source = (root / 'templates/index.html').read_text()
    # These are literals in the hash-checked trusted template, never in rendered page content.
    source = source.replace('<script', '<script nonce="{{ request.state.csp_nonce }}"')
    source = source.replace('<style', '<style nonce="{{ request.state.csp_nonce }}"')
    source = source.replace(
        '<link rel="modulepreload"',
        '<link nonce="{{ request.state.csp_nonce }}" rel="modulepreload"',
    )
    source = source.replace(
        '{{ head_html | safe }}',
        '<link rel="stylesheet" href="/static/csp-utilities.css">\n{{ head_html | safe }}',
    )
    source = source.replace(
        '    {{ body_html | safe }}',
        # build_response always prepends exactly one framework resource style tag. The contents are
        # derived from installed components; the remainder (including user-added HTML) is untouched.
        "    {% set style_open = '<style nonce=\"' + request.state.csp_nonce + '\">' %}\n"
        "    {{ body_html | replace('<style>', style_open, 1) | safe }}",
    )
    source = source.replace('style="display: none"', 'hidden')
    marker = '<script nonce="{{ request.state.csp_nonce }}" defer '
    target = marker + 'src="{{ prefix | safe }}/_nicegui/{{version}}/static/nicegui.js"></script>'
    source = source.replace(
        target,
        target
        + '\n'
        + marker
        + 'src="/static/csp-templates.js"></script>\n'
        + marker
        + 'src="/static/csp-commands.js"></script>\n'
        + marker
        + 'src="/static/csp-runtime.js"></script>',
    )
    source = source.replace(
        '      const app = createApp(',
        '      insightCsp.install(Vue);\n      const app = createApp(',
    )
    # A newly-created app may share the NiceGUI module with a prior test app. Replace, do not stack,
    # our one named override. The original loader stays available for other framework templates.
    loader = templates.env.loader
    if isinstance(loader, _TemplateLoader):
        loader = loader.loaders[-1]
    replacement = (
        _TemplateLoader([DictLoader({'index.html': source}), loader])
        if loader
        else DictLoader({'index.html': source})
    )
    templates.env.loader = replacement
    if templates.env.cache is not None:
        templates.env.cache.clear()
