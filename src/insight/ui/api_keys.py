"""Read-only key inventory and per-key activity in Settings (ADR 0053)."""

from __future__ import annotations

from nicegui import ui

from .. import services
from ..permissions import Permission
from .typography import heading
from .workspace import Workspace


def _when(value: str | None) -> str:
    return value[:19].replace('T', ' ') + ' UTC' if value else 'never'


def build_api_keys(ws: Workspace) -> None:
    """Admin-only operational metadata. Management stays on the host; a key cannot mint another key."""
    if not ws.can(Permission.API_KEYS):
        return
    offset = 0
    size = 25

    def activity(key_id: str) -> None:
        if not ws.allowed(Permission.API_KEYS):
            return
        with ws.read() as db:
            key = services.api_key_info(db, key_id)
            events = services.api_key_activity(db, key_id)
        with ui.dialog() as dialog, ui.card().classes('w-full max-w-xl gap-3'):
            heading(f'Activity for {key.name}', 3)
            ui.label(
                'The latest 50 actions include changes to this key and its older keys. '
                'Report text and key secrets stay hidden.'
            ).classes('muted')
            for event in events:
                ui.label(f'{_when(event.created_at)} · {event.action} · {event.actor}').classes('break-value')
            if not events:
                ui.label('No activity was recorded for this key.').classes('muted')
            ui.button('Close', on_click=dialog.close).props('flat')
        dialog.open()

    def move(step: int) -> None:
        nonlocal offset
        if ws.allowed(Permission.API_KEYS):
            offset = max(0, offset + step)
            inventory.refresh()

    @ui.refreshable
    def inventory() -> None:
        if not ws.allowed(Permission.API_KEYS):
            return
        with ws.read() as db:
            page = services.api_key_page(db, offset=offset, limit=size)
        if not page.keys:
            ui.label('No API keys to show. Create one from the host.').classes('muted')
        for key in page.keys:
            with ui.column().classes('panel w-full p-3 gap-1').mark(f'api-key-{key.key_id}'):
                heading(key.name, 3)
                ui.label(f'{key.key_id} · {key.status} · {key.owner_kind}: {key.owner}').classes(
                    'break-value'
                )
                grant = ', '.join(key.scopes) if key.legacy_access is None else f'Legacy {key.legacy_access}'
                ui.label(f'Scopes: {grant}').classes('text-sm break-value')
                ui.label(f'TLP ceiling: {key.max_tlp or "instance limit"}').classes('text-sm')
                ui.label(f'Source IPs: {", ".join(key.source_networks) or "any address"}').classes('text-sm')
                ui.label(f'Expires: {_when(key.expires_at)} · Last used: {_when(key.last_used_at)}').classes(
                    'muted'
                )
                if key.retire_at:
                    ui.label(f'Rotation ends: {_when(key.retire_at)}').classes('muted')
                if key.legacy_access is not None:
                    ui.label(
                        'This migrated key keeps its old access. Pick scopes when you rotate it.'
                    ).classes('muted')
                ui.button('View activity', on_click=lambda key_id=key.key_id: activity(key_id)).props(
                    'outline'
                ).mark(f'api-key-activity-{key.key_id}')
        if page.total:
            ui.label(f'Keys {offset + 1}–{offset + len(page.keys)} of {page.total}').classes('muted')
        with ui.row():
            ui.button('Previous keys', on_click=lambda: move(-size)).props('flat').set_enabled(offset > 0)
            ui.button('Next keys', on_click=lambda: move(size)).props('flat').set_enabled(
                offset + len(page.keys) < page.total
            )

    heading('API keys', 2)
    ui.label(
        'Give each service its own key. Create, rotate or revoke keys with insight api-key on the host. '
        'Last use is saved at most every five minutes. It includes a valid key used for a refused action.'
    ).classes('muted prose')
    inventory()
    ws.on_refresh(inventory.refresh)
