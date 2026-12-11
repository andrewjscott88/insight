"""Plain-text hunt guidance and copyable static examples; this view never executes a query."""

from __future__ import annotations

from collections.abc import Callable

from nicegui import ui

from .. import services
from ..hunt_guide import GuideQuery, HuntGuide, bounded
from ..hunt_guide_display import rendering_guide
from ..hunt_guide_payload import to_document
from ..permissions import Permission
from .hunt_guide_coverage import render_guide_coverage
from .hunt_guide_sources import render_catalog_sources
from .messages import tell
from .theme import tlp_badge
from .typography import heading
from .workspace import Workspace

PLATFORMS = {
    'kql': 'Microsoft Defender KQL',
    'spl': 'Splunk SPL',
    'elastic-eql': 'Elastic EQL',
    'security-onion': 'Security Onion Hunt (OQL / Lucene)',
}


def _copy_query(ws: Workspace, guide: HuntGuide, query: GuideQuery) -> None:
    if not ws.authorized() or (not ws.public and not ws.allowed(Permission.READ)):
        return
    if not ws.within_public_budget():
        return
    limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
    try:
        with ws.read() as db:
            current = rendering_guide(
                to_document(services.hunt_guide(db, guide.kind, guide.ref, max_tlp=limit))
            )
        if any(query in section.queries for section in current.sections):
            ui.clipboard.write(query.text)
            return
    except (LookupError, ValueError):
        pass
    tell('This example is no longer available. Build the guide again.', 'warning')


def render_hunt_guide(ws: Workspace, guide: HuntGuide, *, on_link: Callable[[], None] | None = None) -> None:
    guide = bounded(guide)
    heading(guide.title, 3)
    ui.label(guide.summary).classes('prose break-value')
    tlp_badge(guide.tlp)
    if guide.content_hash:
        ui.label(f'Guide version: {guide.content_hash[:12]}').classes('muted prose')
        ui.label(f'Review again by: {guide.valid_until}').classes('muted prose')
    render_guide_coverage(ws, guide, on_change=on_link)
    query_number = 0
    for section in rendering_guide(to_document(guide)).sections:
        with ui.column().classes('w-full gap-2 min-w-0'):
            heading(section.title, 4, 'subsection-title')
            if section.title == 'Catalog sources' and guide.catalog_sources:
                render_catalog_sources(ws, guide, section, on_link)
                continue
            for line in section.lines:
                ui.label(line).classes('prose break-value whitespace-pre-wrap')
            for query in section.queries:
                platform = PLATFORMS[query.language]
                with ui.expansion(platform, icon='code').classes('w-full').mark(f'hunt-query-{query_number}'):
                    ui.label(query.title).classes('font-semibold')
                    ui.label('Check the named tables and fields before using this example.').classes(
                        'muted prose'
                    )
                    display = ui.label(query.text).classes('source-body w-full overflow-x-auto font-mono')
                    display.tag = 'pre'
                    display.style('white-space: pre;')
                    display.props['aria-label'] = query.title
                    display.props['tabindex'] = 0
                    display.mark(f'hunt-query-code-{query_number}')

                    def copy_query(example: GuideQuery = query) -> None:
                        _copy_query(ws, guide, example)

                    copy = ui.button('Copy query', icon='content_copy', on_click=copy_query).props('outline')
                    copy.props['aria-label'] = f'Copy {query.title}'
                    copy.mark(f'hunt-query-copy-{query_number}')
                query_number += 1
