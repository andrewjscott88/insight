"""Per-page state and cross-panel coordination."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

from fastapi import FastAPI, Request
from nicegui import ui
from sqlalchemy.orm import Session

from ..models import SessionFactory
from ..permissions import NOT_PERMITTED, Permission
from ..ratelimit import PUBLIC_GUIDE
from .messages import tell

ALL_STATUSES: Final = 'All statuses'
ALL_TLP: Final = 'All TLP levels'
TOO_MANY_REQUESTS: Final = 'You have made a lot of requests. Wait a minute, then try again.'


@dataclass(slots=True)
class WorkspaceState:
    """What the analyst is looking at. One instance per open browser tab."""

    selected: str | None = None
    q: str = ''
    status: str = ALL_STATUSES
    tlp: str = ALL_TLP
    include_superseded: bool = False
    needs_review: bool = False
    #: The results view that opened Reports; its filters remain in their existing controls.
    report_origin: tuple[str, str | None] | None = None
    entity_q: str = ''
    #: The period of the threat landscape, in days.
    landscape_days: int = 30
    #: The period on the ATT&CK techniques tab, in days (0: all time).
    technique_days: int = 30
    #: The period on the prioritised CVE tab, in days.
    cve_days: int = 30
    #: The industry on the industry threats tab (TIP 2.10).
    threat_industry: str = 'government'
    #: Unsaved note text per document. Panels re-render whenever anything changes (a review, a finished source
    #: sync in the background, ...); without this, re-rendering silently discarded the analyst's typing.
    note_drafts: dict[str, str] = field(default_factory=dict)


def _noop(*_: Any) -> None:
    return None


class NotPermitted(PermissionError):
    """The current session's role does not allow this workspace action (ADR 0046)."""


class _Caller(Protocol):
    """Who uses the page (``web.callers.Caller``; the workspace does not import the web front end)."""

    @property
    def kind(self) -> str: ...

    @property
    def max_tlp(self) -> str | None: ...

    @property
    def actor(self) -> str: ...

    @property
    def user_id(self) -> str | None: ...

    def may(self, permission: Permission) -> bool: ...


@dataclass(slots=True)
class Workspace:
    """Shared context handed to every panel.

    Panels register their refresh functions with :meth:`on_refresh` and publish navigation hooks
    (``open_document``, ``show_inbox``, ``show_entity``) so other panels can use them without importing each
    other.
    """

    app: FastAPI
    sessions: SessionFactory
    request: Request
    state: WorkspaceState = field(default_factory=WorkspaceState)
    refreshers: list[Callable[[], Any]] = field(default_factory=list)
    open_document: Callable[[str], None] = _noop
    show_inbox: Callable[[], None] = _noop
    #: Return from Reports to the view that opened it, without rebuilding that view.
    back_to_results: Callable[[], None] = _noop
    refresh_report_navigation: Callable[[], Any] = _noop
    #: Look up one indicator in the entity explorer (set by the entities panel).
    find_entity: Callable[[str], None] = _noop
    #: Switch to the entity explorer and look up one indicator (set by the page).
    show_entity: Callable[[str], None] = _noop
    #: Switch section and Investigate view; legacy ``triage`` opens Reports (set by the page).
    show_section: Callable[..., None] = _noop
    #: Open one requirement's dialog in the Requirements section (set by that section).
    show_requirement: Callable[[str], None] = _noop
    #: Search the inbox for a word, as if typed into its search box (set by the inbox).
    search_reports: Callable[[str], None] = _noop
    #: Open a group's threat guide by its ATT&CK ID or actor ID (set by the industry threats tab).
    open_guide: Callable[[str], None] = _noop
    #: Select a visible group in the hunt builder without building or saving (set by Threat Hunt).
    start_hunt: Callable[[str], None] = _noop

    def authorized(self) -> bool:
        """Re-checked on every callback: signing out in another tab revokes this page immediately."""
        if self._caller() is None:
            ui.navigate.to('/login')
            return False
        return True

    def _caller(self) -> _Caller | None:
        """The signed-in caller or, with the public view on, a visitor (ADR 0046); looked up every time."""
        caller: _Caller | None = self.app.state.workspace_caller(self.request.session)
        return caller

    @property
    def public(self) -> bool:
        """A visitor reading the public view: no writes, API access or settings. Bounded CLEAR hunt-guide
        files may be delivered directly to this browser (ADR 0048)."""
        caller = self._caller()
        return caller is not None and caller.kind == 'public'

    @property
    def reader_limit(self) -> str | None:
        """The TLP limit every read passes: ``CLEAR`` for a visitor, none for people who are signed in."""
        caller = self._caller()
        return 'CLEAR' if caller is None else caller.max_tlp

    @property
    def person(self) -> str | None:
        """The ID of the person signed in through the identity provider; ``None`` for the operator."""
        caller = self._caller()
        return None if caller is None or caller.kind != 'session' else caller.user_id

    def can(self, permission: Permission) -> bool:
        """Whether to offer a control: the role allows ``permission`` (a visitor never changes anything)."""
        caller = self._caller()
        return caller is not None and caller.kind != 'public' and caller.may(permission)

    def allowed(self, permission: Permission) -> bool:
        """``authorized`` plus the role, checked on every callback: says so when it does not allow this.

        Only spares the person an error; ``write`` and ``actor`` check again and are the control.
        """
        caller = self._caller()
        if caller is None:
            ui.navigate.to('/login')
            return False
        if caller.kind == 'public' or not caller.may(permission):
            tell(NOT_PERMITTED, 'warning')
            return False
        return True

    def within_public_budget(self) -> bool:
        """A visitor's guide builds, query copies and downloads share a per-address budget (ADR 0048).

        Page loads are counted separately; these callbacks are not. Signed-in people always pass.
        """
        if not self.public:
            return True
        client = self.request.client.host if self.request.client else 'unknown'
        if self.app.state.rate_limiter.hit(f'public:{client}', PUBLIC_GUIDE).allowed:
            return True
        tell(TOO_MANY_REQUESTS, 'warning')
        return False

    def actor(self, permission: Permission) -> str:
        """Who audit events name for ``permission`` done outside :meth:`write` (an outside lookup, a sync).

        The current session's role is checked now; raises :class:`NotPermitted`.
        """
        caller = self._caller()
        if caller is None or caller.kind == 'public' or not caller.may(permission):
            raise NotPermitted(f'{NOT_PERMITTED} ({permission})')
        return caller.actor

    def on_refresh(self, refresh: Callable[[], Any]) -> None:
        self.refreshers.append(refresh)

    def refresh_all(self) -> None:
        for refresh in self.refreshers:
            refresh()

    @contextmanager
    def read(self) -> Generator[Session, None, None]:
        with self.sessions() as db:
            yield db

    @contextmanager
    def write(self, permission: Permission) -> Generator[Session, None, None]:
        """A write transaction for ``permission``. The current session's role is checked here, on every
        callback, so a role change or a disabled account applies at once (raises :class:`NotPermitted`).
        Audit events name the person: ``operator``, or ``user:<id>``."""
        actor = self.actor(permission)
        with self.sessions.begin() as db:
            db.info['actor'] = actor
            yield db
