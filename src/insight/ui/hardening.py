"""Admin-only access to the start-up self-check (ADR 0055)."""

from __future__ import annotations

from nicegui import ui

from ..permissions import Permission
from .typography import heading
from .workspace import Workspace


def build_hardening(ws: Workspace) -> None:
    if not ws.allowed(Permission.SECURITY):
        return
    heading('Start-up self-check', 2)
    if ws.app.state.settings.require_hardened is False:
        ui.label(
            'Start-up hardening checks were set to off. Review each gap before sharing this site.'
        ).classes('prose text-warn')
    ui.link('Review the start-up checks', '/settings/self-check').classes('target-link')
