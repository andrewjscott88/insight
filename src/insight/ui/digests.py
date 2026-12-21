"""Daily and weekly editions at the front of Intel Brief; deeper exploration stays one step away."""

from __future__ import annotations

from dataclasses import dataclass, field

from nicegui import ui

from .. import services
from ..digest_types import Cadence
from ..permissions import Permission
from .digest_content import digest_time, render_digest
from .landscape import build_landscape
from .messages import tell
from .typography import heading
from .workspace import Workspace


@dataclass(slots=True)
class _Selection:
    cadence: Cadence = 'daily'
    edition_id: str | None = None
    show_all: bool = False
    pages: list[int] = field(default_factory=lambda: [0])

    def reset(self, edition_id: str | None = None) -> None:
        self.edition_id = edition_id
        self.pages = [0]


def _archive_label(item: services.DigestEditionView, show_all: bool) -> str:
    if show_all:
        return digest_time(item.window_end, item.timezone)
    day = item.archive_date.strftime('%d %b %Y')
    return f'Week of {day}' if item.cadence == 'weekly' else day


def build_digests(ws: Workspace) -> None:
    selection = _Selection()
    requested = ws.request.query_params.get('edition', '')[:100]
    if requested:
        selection.edition_id = requested[:100]
        with ws.read() as db:
            try:
                requested_edition = services.get_digest_edition(db, requested, max_tlp=ws.reader_limit)
                selection.cadence = 'weekly' if requested_edition.cadence == 'weekly' else 'daily'
            except LookupError:
                pass

    def choose(cadence: Cadence) -> None:
        if not ws.authorized():
            return
        selection.cadence = cadence
        selection.reset()
        explorer.set_visibility(False)
        editions.set_visibility(True)
        for name, button in buttons.items():
            button.props(f'aria-pressed={str(name == cadence).lower()}')
            button.classes(
                add='digest-active' if name == cadence else '',
                remove='' if name == cadence else 'digest-active',
            )
        edition.refresh()

    def explore() -> None:
        if ws.authorized():
            editions.set_visibility(False)
            explorer.set_visibility(True)
            for button in buttons.values():
                button.props('aria-pressed=false').classes(remove='digest-active')

    def choose_edition(value: str) -> None:
        if ws.authorized():
            if value == 'latest':
                selection.reset()
            else:
                selection.edition_id = value
            edition.refresh()

    def change_page(offset: int | None = None) -> None:
        if ws.authorized():
            if offset is not None:
                selection.pages.append(offset)
            elif len(selection.pages) > 1:
                selection.pages.pop()
            edition.refresh()

    def change_view(show_all: bool) -> None:
        if ws.authorized():
            selection.show_all = show_all
            selection.reset(selection.edition_id)
            edition.refresh()

    def publish(config: services.DigestScheduleView) -> None:
        if not ws.allowed(Permission.PRODUCTS):
            return
        try:
            with ws.write(Permission.PRODUCTS) as db:
                saved = services.publish_digest_edition(
                    db,
                    selection.cadence,
                    max_tlp=ws.reader_limit,
                    timezone=config.timezone,
                    local_time=config.local_time,
                    weekday=config.weekday,
                    refresh_minutes=config.refresh_minutes,
                )
            selection.reset(saved.id)
            tell('This edition is now published.', 'success')
            ws.refresh_all()
        except services.DigestPublicationBlocked as exc:
            tell(str(exc), 'warning')
        except (ValueError, LookupError):
            tell('This edition could not be published. Its sources or status may have changed.', 'warning')

    def withdraw(edition_id: str) -> None:
        if not ws.allowed(Permission.PRODUCTS):
            return
        with ui.dialog() as dialog, ui.card().classes('dialog-card w-full max-w-xl'):
            heading('Withdraw this edition', 2)
            ui.label('It will leave the public archive. The saved record is kept.').classes('prose')
            reason = ui.input('Reason').props('outlined maxlength=500').classes('w-full')

            def confirm() -> None:
                if not ws.allowed(Permission.PRODUCTS):
                    return
                try:
                    with ws.write(Permission.PRODUCTS) as db:
                        services.withdraw_digest_edition(
                            db,
                            edition_id,
                            max_tlp=ws.reader_limit,
                            reason=str(reason.value or ''),
                        )
                except (ValueError, LookupError):
                    tell('Give a reason. The edition must still be available.', 'warning')
                    return
                dialog.close()
                selection.reset()
                tell('The edition has been withdrawn.', 'success')
                ws.refresh_all()

            with ui.row().classes('gap-3'):
                ui.button('Withdraw edition', on_click=confirm).mark('digest-withdraw-confirm')
                ui.button('Cancel', on_click=dialog.close).props('flat')
        dialog.open()

    @ui.refreshable
    def edition() -> None:
        if not ws.authorized():
            return
        offset = selection.pages[-1]
        limit = 20 if selection.show_all else 10
        with ws.read() as db:
            config = next(s for s in services.digest_schedules(db) if s.cadence == selection.cadence)
            archive_page = services.digest_archive_page(
                db,
                max_tlp=ws.reader_limit,
                cadence=selection.cadence,
                limit=limit,
                offset=offset,
                compact=not selection.show_all,
            )
            archive = archive_page.items
            current = None
            if selection.edition_id:
                try:
                    current = services.get_digest_edition(db, selection.edition_id, max_tlp=ws.reader_limit)
                except LookupError:
                    ui.label('This edition is not available. Choose Daily digest or Weekly digest.').classes(
                        'muted prose'
                    ).mark('digest-unavailable')
                    return
            elif offset == 0 and archive:
                current = archive[0]
            elif offset:
                latest = services.list_digest_editions(
                    db,
                    max_tlp=ws.reader_limit,
                    cadence=selection.cadence,
                    limit=limit,
                    compact=not selection.show_all,
                )
                current = latest[0] if latest else None
            digest = (
                current.digest
                if current
                else services.preview_digest_edition(
                    db,
                    selection.cadence,
                    max_tlp=ws.reader_limit,
                    timezone=config.timezone,
                    local_time=config.local_time,
                    weekday=config.weekday,
                    refresh_minutes=config.refresh_minutes,
                )
            )
        if (
            not selection.edition_id
            and offset == 0
            and config.state in {'collecting', 'enriching', 'ready', 'blocked'}
        ):
            message = (
                'The next edition is not ready yet. Showing the latest available edition.'
                if current is not None
                else 'No scheduled edition is ready yet. This is a preview.'
            )
            ui.label(message).classes('muted prose').mark('digest-pending')
        if archive or offset or current or archive_page.next_offset is not None:
            with ui.row().classes('digest-archive w-full items-center gap-3'):
                options = {'latest': 'Latest edition'}
                latest_id = archive[0].id if not offset and archive else None
                for item in archive:
                    if item.id != latest_id:
                        options[item.id] = _archive_label(item, selection.show_all)
                selected = selection.edition_id if selection.edition_id != latest_id else None
                if current is not None and selected and current.id not in options:
                    options[current.id] = digest_time(current.window_end, current.timezone)
                ui.select(
                    options,
                    value=selected or 'latest',
                    label='Edition archive',
                    on_change=lambda e: choose_edition(str(e.value)),
                ).props('outlined').classes('w-full sm:w-80').mark(
                    'digest-archive-select', 'digest-all-updates' if selection.show_all else 'digest-periods'
                )
                ui.switch(
                    'Show all updates',
                    value=selection.show_all,
                    on_change=lambda e: change_view(bool(e.value)),
                ).mark('digest-show-all')
                if offset:
                    ui.button('Newer editions', on_click=lambda: change_page()).props('flat')
                if archive_page.next_offset is not None:
                    ui.button('Older editions', on_click=lambda: change_page(archive_page.next_offset)).props(
                        'flat'
                    )
        if config.enabled and config.refresh_minutes == 120 and not selection.edition_id:
            ui.label('Refresh: every two hours, after collection and checks.').classes('muted').mark(
                'digest-refresh-status'
            )
        render_digest(
            ws,
            digest,
            timezone=current.timezone if current else config.timezone,
            published_at=current.published_at if current else None,
        )
        if current is not None:
            ui.link('Link to this edition', f'/?edition={current.id}').classes('target-link')
        if ws.can(Permission.PRODUCTS):
            with ui.row().classes('digest-publish w-full gap-3'):
                ui.button('Publish latest edition', icon='publish', on_click=lambda: publish(config)).props(
                    'outline'
                ).mark('digest-publish')
                if current is not None:
                    ui.button('Withdraw edition', on_click=lambda ref=current.id: withdraw(ref)).props('flat')

    with ui.column().classes('digest-landing w-full min-w-0 gap-4').mark('digest-landing'):
        with ui.row().classes('w-full items-end justify-between gap-3'), ui.column().classes('gap-1'):
            heading('Intel brief', 1)
            ui.label('Know what changed. Understand what matters.').classes('muted prose')
        with ui.row().classes('digest-navigation w-full items-center gap-2'):
            buttons = {
                'daily': ui.button('Daily digest', on_click=lambda: choose('daily')).props('flat no-caps'),
                'weekly': ui.button('Weekly digest', on_click=lambda: choose('weekly')).props('flat no-caps'),
            }
            for name, button in buttons.items():
                button.mark(f'digest-{name}').props(f'aria-pressed={str(name == selection.cadence).lower()}')
                if name == selection.cadence:
                    button.classes('digest-active')
            ui.button('Explore intelligence', icon='manage_search', on_click=explore).props(
                'flat no-caps'
            ).mark('digest-explore')
        with ui.column().classes('w-full min-w-0 gap-4') as editions:
            edition()
        with ui.column().classes('w-full min-w-0 gap-4') as explorer:
            build_landscape(ws, embedded=True)
        explorer.set_visibility(False)
    ws.on_refresh(edition.refresh)
