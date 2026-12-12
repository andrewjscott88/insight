"""Current-access hunt cards with authored effort filters; no estimate or readiness inference."""

from __future__ import annotations

from collections.abc import Callable
from typing import cast

from nicegui import ui

from .. import services
from ..hunt_effort import ESTIMATE_NOTICE, DifficultyFilter, EffortOrder, select_hunts, time_label
from ..hunt_guide import HuntGuide
from ..hunt_guide_hunts import PlannedHunt
from ..hunt_guide_identity import checked_preview
from ..permissions import Permission
from .messages import tell
from .typography import heading
from .workspace import NotPermitted, Workspace


def _scope(ws: Workspace) -> tuple[bool, str | None, str | None] | None:
    if not ws.authorized() or (not ws.public and not ws.allowed(Permission.READ)):
        return None
    public = ws.public
    ceiling = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
    try:
        actor = None if public else ws.actor(Permission.READ)
    except NotPermitted:
        return None
    return public, ceiling, actor


def render_hunt_effort(
    ws: Workspace,
    guide: HuntGuide,
    *,
    hunt_ids: frozenset[str],
    render_hunt: Callable[[PlannedHunt, int], None],
    on_change: Callable[[], None] | None = None,
) -> None:
    """Filter only hunts that survived the shared display bounds; keep the source guide unchanged."""
    initial_scope = _scope(ws)
    if initial_scope is None:
        return
    with ui.column().classes('w-full gap-3 min-w-0').mark('hunt-effort-panel'):
        heading('Hunts that fit your time', 4, 'subsection-title')
        ui.label(
            'These filters change the list below. Downloads and package creation use the full guide.'
        ).classes('muted prose')
        ui.label(ESTIMATE_NOTICE).classes('muted prose')
        with ui.row().classes('w-full gap-3 items-end'):
            level = (
                ui.select(
                    {
                        'all': 'All levels',
                        'foundation': 'Foundation',
                        'intermediate': 'Intermediate',
                        'advanced': 'Advanced',
                    },
                    value='all',
                    label='Hunt level',
                )
                .classes('w-full sm:w-48')
                .mark('hunt-effort-level')
            )
            available = (
                ui.select(
                    {
                        'all': 'Any time',
                        '30': 'Up to 30 min',
                        '60': 'Up to 60 min',
                        '120': 'Up to 120 min',
                        '240': 'Up to 240 min',
                        '480': 'Up to 480 min',
                    },
                    value='all',
                    label='Time available',
                )
                .classes('w-full sm:w-48')
                .mark('hunt-effort-time')
            )
            order = (
                ui.select(
                    {
                        'guide': 'Guide order',
                        'difficulty': 'Level: easier first',
                        'time': 'Time: shorter first',
                    },
                    value='guide',
                    label='Sort hunts',
                )
                .classes('w-full sm:w-48')
                .mark('hunt-effort-order')
            )
        content = ui.column().classes('w-full gap-3 min-w-0').mark('hunt-effort-cards')
        content.props('aria-live=polite')

    def render_cards(current: HuntGuide) -> None:
        hunts = tuple(hunt for hunt in current.hunts if hunt.id in hunt_ids)
        selected = select_hunts(
            hunts,
            difficulty=cast(DifficultyFilter, level.value),
            available_minutes=None if available.value == 'all' else int(available.value),
            order=cast(EffortOrder, order.value),
        )
        numbers = {hunt.id: number for number, hunt in enumerate(current.hunts, 1)}
        with content:
            ui.label(f'Showing {len(selected)} of {len(hunts)} hunts.').mark('hunt-effort-count')
            if not selected:
                ui.label('No hunts match these filters. Try another level or more time.').classes(
                    'muted prose'
                )
            for hunt in selected:
                number = numbers[hunt.id]
                with ui.card().classes('w-full gap-2 min-w-0').mark(f'hunt-effort-card-{number}'):
                    title = f'Playbook {number}: {hunt.title}' if hunt.template_id else hunt.title
                    heading(title[:120], 4, 'subsection-title')
                    with ui.row().classes('w-full gap-2'):
                        if hunt.effort is None:
                            ui.label('Not rated').classes('border rounded px-2 py-1 font-semibold')
                        else:
                            ui.label(hunt.effort.difficulty.capitalize()).classes(
                                'border rounded px-2 py-1 font-semibold'
                            )
                            ui.label(f'{time_label(hunt.effort)} estimate').classes(
                                'border rounded px-2 py-1 font-semibold'
                            )
                    if hunt.effort is None:
                        ui.label('This planning outline has no set level or time estimate.').classes(
                            'muted prose'
                        )
                    else:
                        ui.label('Useful skills: ' + '; '.join(hunt.effort.skills) + '.').classes(
                            'prose break-value'
                        )
                        ui.label('Suggested roles: ' + '; '.join(hunt.effort.roles) + '.').classes(
                            'prose break-value'
                        )
                    render_hunt(hunt, number)

    def changed(message: str) -> None:
        if on_change is not None:
            on_change()
        tell(message, 'warning')

    def refresh() -> None:
        # Clear old facts before permission, budget, scope or evidence checks can fail.
        content.clear()
        with content.client:
            scope = _scope(ws)
            if scope is None or not ws.within_public_budget():
                return
            if scope != initial_scope:
                changed('Your access changed. Build the guide again before filtering.')
                return
            try:
                with ws.read() as db:
                    current = services.hunt_guide(db, guide.kind, guide.ref, max_tlp=scope[1])
                if _scope(ws) != scope:
                    changed('Your access changed. Build the guide again before filtering.')
                    return
                current, changes = checked_preview(guide, current)
            except (LookupError, ValueError):
                changed('This guide is no longer available. Build a new guide.')
                return
            if changes:
                changed('The guide changed or needs a new review. Build it again before filtering.')
                return
            render_cards(current)

    level.on_value_change(refresh)
    available.on_value_change(refresh)
    order.on_value_change(refresh)
    render_cards(guide)
