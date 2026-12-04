"""One full-catalog search field with visible, bounded matches and an explicit focus selection."""

from __future__ import annotations

from collections.abc import Callable

from nicegui import ui

from .. import services
from .focus_choices import FOCUS_KINDS
from .workspace import Workspace


class HuntFocus:
    def __init__(self, ws: Workspace, changed: Callable[[], None]) -> None:
        self.ws, self.changed, self.updating = ws, changed, False
        with ws.read() as db:
            initial = services.hunt_guide_choices(db, kind='theme', max_tlp=ws.reader_limit)['theme']
        self.focus = (
            ui.select(FOCUS_KINDS, value='theme', label='Start from')
            .props('outlined')
            .classes('w-full min-w-0')
            .mark('hunt-guide-kind')
        )
        with ui.row().classes('w-full gap-3 items-center'):
            self.query = (
                ui.input('Search this list')
                .props('outlined maxlength=120 clearable debounce=250')
                .classes('flex-1 min-w-0')
                .mark('hunt-guide-query')
            )
            search = ui.button('Search', icon='search').props('outline').mark('hunt-guide-search')
        ui.label(
            'Search the full list by name, alias, ID, report title or source. Matches update as you type.'
        ).classes('muted prose')
        self.matches = (
            ui.column()
            .classes('w-full gap-1 overflow-y-auto max-h-80')
            .props('aria-live=polite')
            .mark('hunt-guide-matches')
        )
        # NiceGUI's editable select only filters the loaded options. Keep all typing in the full search.
        self.subject = (
            ui.select(dict(initial), label=FOCUS_KINDS['theme'])
            .props('outlined clearable options-dense')
            .classes('w-full min-w-0')
            .mark('hunt-guide-subject')
        )
        self.found = ui.label('Choose from the list, or type to find more.').classes('muted prose')
        self.focus.on_value_change(self._choose_kind)
        self.subject.on_value_change(self._selected)
        self.query.on_value_change(self.find_choices)
        search.on_click(self.find_choices)
        self.query.on('keydown.enter', self.find_choices)

    @property
    def kind(self) -> str:
        return str(self.focus.value)

    @property
    def ref(self) -> str | None:
        return str(self.subject.value) if self.subject.value else None

    def _selected(self) -> None:
        if self.updating or not self.ws.authorized():
            return
        if self.kind == 'actor' and self.ref:
            try:
                with self.ws.read() as db:
                    services.resolve_group(db, self.ref, max_tlp=self.ws.reader_limit)
            except LookupError:
                self.find_choices()
                return
        self.changed()

    def _choose_kind(self) -> None:
        if self.updating or not self.ws.authorized():
            return
        self.updating = True
        try:
            self.query.set_value('')
            self.subject.set_label(FOCUS_KINDS[self.kind])
        finally:
            self.updating = False
        self.find_choices()

    def find_choices(self) -> None:
        if self.updating or not self.ws.authorized():
            return
        kind, query = self.kind, (self.query.value or '').strip()[:120]
        with self.ws.read() as db:
            options = dict(
                services.hunt_guide_choices(db, kind=kind, q=query, max_tlp=self.ws.reader_limit)[kind]
            )
        self.updating = True
        try:
            self.subject.set_options(options, value=None)
        finally:
            self.updating = False
        self.matches.clear()
        if query:
            with self.matches:
                for ref, label in options.items():
                    ui.button(label, on_click=lambda r=ref: self._choose_match(kind, query, r)).props(
                        'flat no-caps align=left'
                    ).classes('w-full break-value').mark(f'hunt-guide-match-{ref}')
        self.found.set_text(
            'Choose from these matches. Refine your search if you cannot see what you need.'
            if options
            else 'No matches. Try a different search, or add a report to Insight.'
        )
        self.changed()

    def _choose_match(self, kind: str, query: str, ref: str) -> None:
        if not self.ws.authorized() or kind != self.kind or query != (self.query.value or '').strip()[:120]:
            return
        # A result button can outlive a source or its sharing label. Re-read before selecting it.
        with self.ws.read() as db:
            options = dict(
                services.hunt_guide_choices(db, kind=kind, q=query, max_tlp=self.ws.reader_limit)[kind]
            )
        if ref not in options:
            self.find_choices()
            return
        self.subject.set_value(ref)

    def select_actor(self, ref: str) -> bool:
        """Select an exact visible reference without relying on the first page or creating a guide."""
        if not self.ws.authorized():
            return False
        try:
            with self.ws.read() as db:
                actor = services.resolve_group(db, ref, max_tlp=self.ws.reader_limit)
        except LookupError:
            self.subject.set_value(None)
            self.changed()
            return False
        self.updating = True
        try:
            self.focus.set_value('actor')
            self.query.set_value(actor.name)
            self.subject.set_label(FOCUS_KINDS['actor'])
            self.subject.set_options({actor.ref: f'{actor.name} ({actor.ref})'}, value=actor.ref)
            self.matches.clear()
            self.found.set_text('Actor selected. Build the guide when you are ready.')
        finally:
            self.updating = False
        self.changed()
        return True
