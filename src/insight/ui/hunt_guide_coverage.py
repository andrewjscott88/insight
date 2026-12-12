"""An honest coverage summary and a current-access, paged list for every guide kind."""

from __future__ import annotations

from collections.abc import Callable

from nicegui import ui

from .. import services
from ..hunt_guide import HuntGuide
from ..hunt_guide_coverage import coverage_page, guide_coverage
from ..hunt_guide_identity import checked_preview
from ..permissions import Permission
from .messages import tell
from .typography import heading, new_tab_link
from .workspace import Workspace

_PAGE_SIZE = 25


def render_guide_coverage(
    ws: Workspace, guide: HuntGuide, *, on_change: Callable[[], None] | None = None
) -> None:
    coverage = guide_coverage(guide)
    summary = coverage.summary
    with ui.column().classes('w-full gap-2 min-w-0').mark('hunt-guide-coverage'):
        heading('Guide coverage', 4)
        ui.label(f'Techniques in scope: {summary.techniques_in_scope}').mark('coverage-in-scope')
        ui.label(f'With a shown playbook: {summary.techniques_with_examples}').mark('coverage-with-example')
        if summary.techniques_with_inferred_examples:
            ui.label(
                f'Matched through a parent or sub-technique: {summary.techniques_with_inferred_examples}. '
                'These are planning inferences.'
            ).mark('coverage-inferred')
        ui.label('Runnable here: Not assessed').mark('coverage-readiness')
        ui.label('These are planning examples. Query checks and local log coverage are not known.').classes(
            'muted prose'
        )
        ui.label(f'Outside the {summary.detail_cap}-technique detail cap: {summary.outside_detail_cap}').mark(
            'coverage-detail-cap'
        )
        ui.label(
            f'Left out by the {summary.playbook_cap}-playbook cap: {summary.omitted_by_playbook_cap}'
        ).mark('coverage-playbook-cap')
        ui.label(f'Left out by the one-per-telemetry-family rule: {summary.omitted_by_family_cap}').mark(
            'coverage-family-cap'
        )
        if summary.omitted_by_render_bounds:
            ui.label(
                f'Picked, but no full query bundle is shown: {summary.omitted_by_render_bounds}'
            ).classes('muted prose')
        if summary.unmapped_queries:
            ui.label(
                'Some shown queries have no exact template match. They earn no coverage credit.'
            ).classes('muted prose')
        if not summary.techniques_in_scope:
            ui.label('No known techniques are mapped to this guide.').classes('muted prose')

        with ui.dialog().mark('coverage-dialog') as dialog, ui.card().classes('w-full min-w-0'):
            heading('Full technique list', 3)
            content = ui.column().classes('w-full gap-3 min-w-0').mark('coverage-techniques')
            ui.button('Close', on_click=dialog.close).props('flat')

        def read_page(offset: int) -> None:
            content.clear()
            if not ws.authorized() or (not ws.public and not ws.allowed(Permission.READ)):
                dialog.close()
                return
            if not ws.within_public_budget():
                dialog.close()
                return
            ceiling = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
            try:
                with ws.read() as db:
                    current = services.hunt_guide(db, guide.kind, guide.ref, max_tlp=ceiling)
                if (
                    not ws.authorized()
                    or (not ws.public and not ws.allowed(Permission.READ))
                    or ceiling != services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
                ):
                    dialog.close()
                    if on_change is not None:
                        on_change()
                    return
                current, changes = checked_preview(guide, current)
            except (LookupError, ValueError):
                dialog.close()
                if on_change is not None:
                    on_change()
                tell('This guide is no longer available. Build a new guide.', 'warning')
                return
            if changes:
                dialog.close()
                if on_change is not None:
                    on_change()
                tell('The guide changed or needs a new review. Start from its first page.', 'warning')
                return
            page = coverage_page(guide_coverage(current), offset=offset, limit=_PAGE_SIZE)
            with content:
                start = page.offset + 1 if page.items else 0
                ui.label(
                    f'Showing {start} to {page.offset + len(page.items)} of {page.total} techniques.'
                ).mark('coverage-page-range')
                for item in page.items:
                    with ui.column().classes('w-full gap-1 min-w-0').mark(f'coverage-technique-{item.id}'):
                        new_tab_link(f'{item.id}: {item.name}', item.source_url).classes('break-value')
                        ui.label(f'Rank {item.rank}. {item.detail_reason}').classes('prose break-value')
                        ui.label(item.hunt_reason).classes('prose break-value')
                        for matched in item.template_matches:
                            if matched.match.relation != 'exact':
                                relation = (
                                    'Parent match'
                                    if matched.match.relation == 'parent'
                                    else 'Sub-technique match'
                                )
                                ui.label(
                                    f'{relation} to {matched.match.template_technique_id} '
                                    f'({matched.template_id}). This is a planning inference.'
                                ).classes('prose break-value')
                with ui.row().classes('w-full gap-2'):
                    previous = ui.button('Previous', on_click=lambda: show_page(max(0, offset - _PAGE_SIZE)))
                    previous.mark('coverage-previous').set_enabled(offset > 0)
                    following = ui.button('Next', on_click=lambda: show_page(offset + _PAGE_SIZE))
                    following.mark('coverage-next').set_enabled(page.next_offset is not None)
            dialog.open()

        def show_page(offset: int) -> None:
            # Clearing rows or rebuilding the preview can delete the clicked button's parent slot.
            # Keep permission warnings and refreshed notifications in the surviving page context.
            with content.client:
                read_page(offset)

        all_techniques = ui.button('See all techniques', icon='list', on_click=lambda: show_page(0))
        all_techniques.props('outline').mark('coverage-open').set_enabled(summary.techniques_in_scope > 0)
