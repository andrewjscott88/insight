"""An explicit analyst link from a catalog reference to an already imported current report."""

from __future__ import annotations

from collections.abc import Callable

from nicegui import ui

from .. import services
from ..hunt_guide import GuideCatalogSource, GuideSection, HuntGuide
from ..hunt_guide_sources import source_line
from ..permissions import Permission
from .messages import tell
from .typography import heading
from .workspace import Workspace


def _link_dialog(
    ws: Workspace, guide: HuntGuide, source: GuideCatalogSource, on_link: Callable[[], None] | None
) -> None:
    if not ws.allowed(Permission.HUNTING):
        return
    limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
    try:
        with ws.read() as db:
            choices = services.hunt_guide_source_choices(
                db, guide.kind, guide.ref, source.source_id, source.url, max_tlp=limit
            )
    except (LookupError, ValueError):
        tell('This source is no longer available. Build the guide again.', 'warning')
        return
    with ui.dialog() as dialog, ui.card().classes('w-full max-w-2xl min-w-0'):
        heading('Link this source', 3)
        ui.label(source.title).classes('font-semibold break-value')
        ui.label(source.url).classes('prose break-value')
        if not choices:
            ui.label(
                'No current report with this exact source URL is available within your sharing limit. '
                'Use Import Intel to add the report with this URL, then build the guide again.'
            ).classes('prose')
        else:
            ui.label(
                'Choose an imported report to link to this hunt focus. This records your decision; '
                'a shared source does not prove attribution. Existing notes and sharing labels are kept. '
                'The latest 50 matching current reports are offered.'
            ).classes('prose')
            choice = (
                ui.select(
                    {document_id: f'{title} · TLP:{tlp}' for document_id, title, tlp in choices},
                    label='Imported report',
                )
                .classes('w-full')
                .mark('hunt-source-report')
            )

            def confirm() -> None:
                if not ws.allowed(Permission.HUNTING) or not choice.value:
                    return
                current_limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
                try:
                    with ws.write(Permission.HUNTING) as db:
                        services.link_hunt_guide_source(
                            db,
                            guide.kind,
                            guide.ref,
                            source.source_id,
                            source.url,
                            str(choice.value),
                            max_tlp=current_limit,
                        )
                except (LookupError, ValueError):
                    tell('This source or report is no longer available. Build the guide again.', 'warning')
                    return
                dialog.close()
                if on_link is not None:
                    on_link()
                tell('Source linked to the selected report.', 'success')

            ui.button('Confirm source link', icon='link', on_click=confirm).mark('hunt-source-confirm')
        ui.button('Close', on_click=dialog.close).props('flat')
    dialog.open()


def render_catalog_sources(
    ws: Workspace, guide: HuntGuide, section: GuideSection, on_link: Callable[[], None] | None
) -> None:
    rendered = {source_line(source): (number, source) for number, source in enumerate(guide.catalog_sources)}
    for line in section.lines:
        with ui.column().classes('w-full gap-1 min-w-0'):
            ui.label(line).classes('prose break-value whitespace-pre-wrap')
            match = rendered.get(line)
            if match is None:
                continue
            number, source = match
            if not source.linked and ws.can(Permission.HUNTING):
                ui.button(
                    'Link this source',
                    icon='link',
                    on_click=lambda item=source: _link_dialog(ws, guide, item, on_link),
                ).props('outline').mark(f'hunt-source-link-{number}')
