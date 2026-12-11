"""Choose a focus, build a hunt guide, then download it or explicitly save a draft package."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable

from nicegui import ui

from .. import services
from ..hunt_guide import HuntGuide, to_markdown, to_pdf
from ..hunt_guide_identity import checked_preview
from ..permissions import Permission
from .cases import build_cases
from .focus_choices import FOCUS_KINDS
from .hunt_focus import HuntFocus
from .hunt_guide_view import render_hunt_guide
from .hunt_packages import build_hunt_packages
from .messages import tell
from .typography import heading
from .workspace import Workspace

KINDS = FOCUS_KINDS


def _guide_file(
    ws: Workspace, previous: HuntGuide, format: str, limit: str | None
) -> tuple[HuntGuide, bytes | None, tuple[str, ...]]:
    """Render fresh matching content off the event loop, then reject evidence changes during rendering."""
    with ws.read() as db:
        current = services.hunt_guide(db, previous.kind, previous.ref, max_tlp=limit)
        current, changed = checked_preview(previous, current)
        if changed:
            return current, None, changed
        content = to_pdf(current) if format == 'pdf' else to_markdown(current).encode('utf-8')
    with ws.read() as db:
        latest = services.hunt_guide(db, previous.kind, previous.ref, max_tlp=limit)
    latest, changed = checked_preview(previous, latest)
    if changed:
        return latest, None, changed
    return current, content, ()


def _guide_builder(ws: Workspace, open_saved: Callable[[str], None]) -> None:
    guide: HuntGuide | None = None
    saved_id: str | None = None
    # One file at a time per page: repeated clicks wait their turn, so files arrive in the order asked.
    rendering = asyncio.Lock()

    def invalidate() -> None:
        nonlocal guide, saved_id
        guide = None
        saved_id = None
        build.set_enabled(bool(picker.ref))
        markdown.disable()
        pdf.disable()
        save_package.disable()
        save_package.set_text('Save as hunt package')
        preview.refresh()

    heading('1. Choose your focus', 2, 'subsection-title')
    ui.label('What do you want to investigate? Start from a sector, a threat, a report or a clue.').classes(
        'prose'
    )
    picker = HuntFocus(ws, invalidate)

    @ui.refreshable
    def preview() -> None:
        with ui.column().classes('w-full gap-3 min-w-0').mark('hunt-guide-preview'):
            if guide is None:
                ui.label('Choose a focus, then build your guide to see it here.').classes('muted prose')
                return
            render_hunt_guide(ws, guide, on_link=build_guide)

    def build_guide() -> None:
        nonlocal guide
        if not ws.authorized() or not picker.ref:
            return
        if not ws.public and not ws.allowed(Permission.READ):
            return
        if not ws.within_public_budget():
            return
        invalidate()
        limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
        try:
            if ws.public:  # A visitor's preview writes nothing, not even an audit event (ADR 0046).
                with ws.read() as db:
                    built = services.hunt_guide(db, picker.kind, picker.ref, max_tlp=limit)
            else:
                with ws.write(Permission.READ) as db:
                    built = services.hunt_guide(db, picker.kind, picker.ref, max_tlp=limit)
                    services.audit(db, 'hunt.guide', built.ref, f'{built.kind}; preview; TLP:{built.tlp}')
        except (LookupError, ValueError):
            invalidate()
            tell('This focus is no longer available. Choose another one.', 'error')
            return
        guide = built
        preview.refresh()
        markdown.enable()
        pdf.enable()
        if ws.public:
            tell('Your guide is ready. Review it below, then download PDF or Markdown.', 'success')
            return
        save_package.enable()
        tell('Your guide is ready. Review it below, then save a hunt package or download it.', 'success')

    def save_as_package() -> None:
        nonlocal saved_id
        if not ws.allowed(Permission.HUNTING) or guide is None or not save_package.enabled:
            return
        if saved_id is not None:
            open_saved(saved_id)
            return
        save_package.disable()
        try:
            with ws.write(Permission.HUNTING) as db:
                package_id = services.create_hunt_package_from_guide(
                    db,
                    guide.kind,
                    guide.ref,
                    expected_hash=guide.content_hash,
                    max_tlp=services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp),
                ).id
        except (LookupError, ValueError):
            tell('This guide could not be saved. Build it again from the current intelligence.', 'error')
            return
        finally:
            save_package.enable()
        saved_id = package_id
        save_package.set_text('Open saved package')
        open_saved(package_id)
        tell('Saved as a draft hunt package. Review it before publishing.', 'success')

    def may_download() -> bool:
        if not ws.authorized() or guide is None:
            return False
        return ws.public or ws.allowed(Permission.READ)

    async def download(format: str) -> None:
        nonlocal guide, saved_id
        # Count the click before waiting, so a flood of clicks is refused instead of queued.
        if not may_download() or not ws.within_public_budget():
            return
        requested = guide
        async with rendering:
            # Check again after waiting: the session, role or chosen focus may have changed meanwhile.
            if not may_download() or guide is None or guide is not requested:
                return
            public = ws.public
            limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
            actor = None if public else ws.actor(Permission.READ)
            try:
                current, content, changed = await asyncio.to_thread(_guide_file, ws, guide, format, limit)
            except (LookupError, ValueError):
                if guide is not requested:
                    return
                invalidate()
                tell('This focus is no longer available. Choose another one.', 'error')
                return
            if not may_download() or guide is not requested:
                return
            fresh_limit = services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)
            if (public, limit, actor) != (
                ws.public,
                fresh_limit,
                None if ws.public else ws.actor(Permission.READ),
            ):
                invalidate()
                tell('Your access changed. Build the guide again before downloading.', 'warning')
                return
            if not public:
                action = 'preview' if changed else format
                with ws.write(Permission.READ) as db:
                    services.audit(
                        db, 'hunt.guide', current.ref, f'{current.kind}; {action}; TLP:{current.tlp}'
                    )
            if changed or content is None:
                guide, saved_id = current, None
                save_package.set_text('Save as hunt package')
                preview.refresh()
                tell(
                    'The guide changed. ' + ' '.join(changed) + ' Review it, then download again.', 'warning'
                )
                return
            name = re.sub(r'[^a-zA-Z0-9_-]', '-', f'hunt-guide-{current.kind}-{current.ref}')
            ui.download.content(
                content,
                f'{name}.{format}',
                'application/pdf' if format == 'pdf' else 'text/markdown',
            )

    heading('2. Build your guide', 2, 'subsection-title')
    ui.label(
        'The guide brings together known tactics, useful reports and checks for your team. '
        'It uses the intelligence already in Insight. Review it before you begin a hunt.'
    ).classes('prose')
    build = ui.button('Build guide', icon='description', on_click=build_guide).mark('hunt-guide-build')
    build.disable()
    step = ui.column().classes('w-full gap-3 p-0')
    with step:
        heading(
            '3. Download your hunt' if ws.public else '3. Save or download your hunt', 2, 'subsection-title'
        )
        ui.label(
            'Download PDF or Markdown to use with your hunting tools.'
            if ws.public
            else 'Save this selection and its guide as a draft hunt package to review and keep in Insight. '
            'Or download PDF or Markdown to use with your hunting tools.'
        ).classes('prose')
    with step, ui.row().classes('w-full gap-3'):
        save_package = (
            ui.button('Save as hunt package', icon='save', on_click=save_as_package)
            .classes('flex-1 sm:flex-none')
            .mark('hunt-guide-save-package')
        )
        markdown = (
            ui.button('Download Markdown', icon='download', on_click=lambda: download('md'))
            .props('outline')
            .classes('flex-1 sm:flex-none')
            .mark('hunt-guide-markdown')
        )
        pdf = (
            ui.button('Download PDF', icon='download', on_click=lambda: download('pdf'))
            .props('outline')
            .classes('flex-1 sm:flex-none')
            .mark('hunt-guide-pdf')
        )
    markdown.disable()
    pdf.disable()
    save_package.disable()
    save_package.set_visibility(ws.can(Permission.HUNTING))
    preview()

    def start_hunt(ref: str) -> None:
        if not ws.authorized():
            return
        if picker.select_actor(ref):
            ws.show_section('cases')
        else:
            tell('This group is no longer available. Choose another one.', 'error')

    ws.start_hunt = start_hunt

    def refresh() -> None:
        if ws.authorized():
            picker.find_choices()

    ws.on_refresh(refresh)


def build_threat_hunt(ws: Workspace) -> None:
    heading('Threat hunt', 1)
    ui.label(
        'Turn a threat you care about into a guide your team can use. '
        'Choose a focus, review the guide, then take it to your hunting tools.'
    ).classes('muted prose')

    def open_saved(package_id: str) -> None:
        packages.open()
        show_package(package_id)

    with ui.column().classes('w-full gap-4 min-w-0').mark('hunt-guide-builder'):
        _guide_builder(ws, open_saved)
    if ws.public:  # Saved packages and reports are a team's working drafts, not published intelligence.
        return
    ui.separator().classes('my-4')
    with (
        ui.expansion('Saved hunt packages', icon='inventory_2')
        .classes('w-full')
        .mark('saved-hunt-packages') as packages
    ):
        show_package = build_hunt_packages(ws, embedded=True)
    with (
        ui.expansion('Advanced: intelligence reports', icon='folder_open')
        .classes('w-full mt-4')
        .mark('saved-intelligence-reports')
    ):
        ui.label(
            'Write a separate assessment here. This does not build a hunt from the selection above.'
        ).classes('muted prose')
        build_cases(ws, embedded=True)
