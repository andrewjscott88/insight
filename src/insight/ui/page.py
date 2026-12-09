"""Page assembly: authentication gate, the side menu and its sections.

The workspace follows an analyst's day (Intel Brief, Investigate, Threat Hunt, Share, Settings).
The side menu is a vertical tab list, so keyboard and screen-reader users get the usual tab semantics; on a
phone it wraps into rows above the content.
"""

from __future__ import annotations

from typing import Final

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from nicegui import app as nicegui_app
from nicegui import ui
from starlette.responses import Response

from ..appearance import (
    TEXT_SIZE_COOKIE,
    THEME_COOKIE,
    Theme,
    dark_mode_value,
    text_size_choice,
    theme_choice,
)
from ..csp_nicegui import install_csp_templates
from ..models import SessionFactory
from ..permissions import Permission
from ..ratelimit import READ
from .api_keys import build_api_keys
from .appearance import TextSizeSwitch, ThemeSwitch
from .confidence import build_source_ratings
from .digest_settings import build_digest_settings
from .digests import build_digests
from .glossary import open_glossary
from .hardening import build_hardening
from .ingest import build_ingest_dialog
from .investigate import INVESTIGATE as INVESTIGATE
from .investigate import build_investigate, connect_navigation
from .ioc_export import open_ioc_export_dialog
from .people import build_people
from .requirements import build_requirements
from .share import build_share
from .sources import build_sources
from .theme import apply_theme
from .threat_hunt import build_threat_hunt
from .typography import heading
from .watch_terms import build_watch_terms
from .workspace import Workspace

RECONNECT_SECONDS: Final = 30.0
TAGLINE: Final = 'Cyber Threat Intelligence Platform'
#: The side menu, in the order of an analyst's day: (name, label).
SECTIONS: Final = (
    ('today', 'Intel Brief'),
    ('investigate', 'Investigate'),
    ('cases', 'Threat Hunt'),
    ('share', 'Share'),
    ('settings', 'Settings'),
)
#: Sections a visitor to the public view does not see: settings, and sharing (keys, exports, TAXII).
PRIVATE_SECTIONS: Final = frozenset({'settings', 'share'})


def _brand() -> None:
    with ui.row(wrap=False).classes('items-center gap-3 side-brand'):
        ui.label('✳').classes('text-3xl text-primary').props('aria-hidden="true"')
        with ui.column().classes('gap-0'):
            ui.label('Insight').classes('text-2xl font-medium')
            ui.label(TAGLINE).classes('brand-description muted')


def _toolbar(app: FastAPI, ws: Workspace, ingest_dialog: ui.dialog, dark: ui.dark_mode, theme: Theme) -> None:
    with ui.row().classes('workspace-toolbar w-full justify-between items-center gap-3'):
        with ui.row().classes('items-center gap-3'):
            if ws.can(Permission.ADD_REPORTS):
                ui.button('Import Intel', icon='add', on_click=ingest_dialog.open).classes(
                    'flex-1 sm:flex-none'
                )
            if not ws.public:  # The export downloads through the API, which needs a sign-in or a key.
                ui.button('Export IOCs', on_click=lambda: open_ioc_export_dialog(ws)).props(
                    'outline'
                ).classes('flex-1 sm:flex-none')
            ui.button('What the words mean', icon='help_outline', on_click=open_glossary).props(
                'flat no-caps'
            )
        with ui.row().classes('workspace-controls items-center gap-2 sm:gap-4 max-w-full'):
            ThemeSwitch(ws, dark, theme)
            TextSizeSwitch(ws, text_size_choice(ws.request.cookies.get(TEXT_SIZE_COOKIE)))
            if ws.public:
                ui.link('Sign in', '/login').classes('muted target-link whitespace-nowrap')
            else:
                # Backend provides a CSRF-protected logout confirmation form.
                ui.link('End session' if app.state.settings.dev_no_auth else 'Sign out', '/logout').classes(
                    'muted target-link whitespace-nowrap'
                )


def _public_banner() -> None:
    with ui.column().classes('panel w-full p-3 sm:p-4 gap-1').mark('public-view-banner'):
        ui.label('Public view').classes('font-semibold')
        ui.label(
            'You can read the published TLP:CLEAR intelligence here. Sign in to add, review or share it.'
        ).classes('prose')


def _too_many_page_loads(app: FastAPI, request: Request) -> Response | None:
    """Visitors to the public view are rate-limited by address (ADR 0046); signed-in people are not here."""
    client = request.client.host if request.client else 'unknown'
    decision = app.state.rate_limiter.hit(f'public:{client}', READ)
    if decision.allowed:
        return None
    return PlainTextResponse('Too many requests; try again shortly.', 429, headers=decision.headers())


def _settings(ws: Workspace) -> ui.expansion:
    """The Settings section; returns the advanced intelligence questions, which other links open."""
    heading('Settings', 1)
    if ws.can(Permission.SECURITY):
        with ui.column().classes('panel w-full p-4 sm:p-5'):
            build_hardening(ws)
    if ws.can(Permission.API_KEYS):
        with ui.column().classes('panel w-full p-4 sm:p-5').mark('api-keys'):
            build_api_keys(ws)
    with ui.column().classes('panel w-full p-4 sm:p-5'):
        build_digest_settings(ws)
    with ui.column().classes('panel w-full p-4 sm:p-5'):
        build_sources(ws)
    with ui.column().classes('panel w-full p-4 sm:p-5'):
        build_source_ratings(ws)
    with ui.column().classes('panel w-full p-4 sm:p-5'):
        build_watch_terms(ws)
    if ws.can(Permission.PEOPLE):
        with ui.column().classes('panel w-full p-4 sm:p-5').mark('people'):
            build_people(ws)
    with (
        ui.expansion('Intelligence questions (advanced)', icon='help_outline')
        .classes('panel w-full')
        .mark('advanced-requirements') as questions
    ):
        build_requirements(ws, embedded=True)
    return questions


def register_ui(app: FastAPI, session_factory: SessionFactory) -> None:
    """Register pages and mount NiceGUI after the backend routes and middleware."""

    install_csp_templates()

    @ui.page('/', title=f'Insight · {TAGLINE}')
    async def workspace(request: Request) -> Response | None:
        caller = app.state.workspace_caller(request.session)
        if caller is None:
            return RedirectResponse('/login', status_code=303)
        if caller.kind == 'public' and (refused := _too_many_page_loads(app, request)) is not None:
            return refused
        # A theme picked on this device wins over the instance default (INSIGHT_THEME).
        theme = theme_choice(request.cookies.get(THEME_COOKIE), app.state.settings.theme)
        apply_theme(theme, text_size_choice(request.cookies.get(TEXT_SIZE_COOKIE)))
        dark = ui.dark_mode(dark_mode_value(theme))
        ws = Workspace(app=app, sessions=session_factory, request=request)
        public = caller.kind == 'public'  # Signing in loads the page again.
        ingest_dialog = build_ingest_dialog(ws)
        questions: ui.expansion | None = None
        with ui.element('div').classes('app-shell'):
            with ui.element('nav').props('aria-label="Main"').classes('side-nav'):
                _brand()
                with ui.tabs().props('vertical no-caps').classes('side-tabs') as menu:
                    for name, label in SECTIONS:
                        if not (public and name in PRIVATE_SECTIONS):
                            ui.tab(name, label)
            # A div: NiceGUI's page is already the one <main> landmark (axe: landmark-no-duplicate-main).
            with ui.element('div').classes('workspace gap-4 sm:gap-6'):
                _toolbar(app, ws, ingest_dialog, dark, theme)
                if public:
                    _public_banner()
                if app.state.settings.dev_no_auth:
                    with ui.column().classes('panel w-full p-3 sm:p-4 gap-1').mark('open-access-banner'):
                        ui.label('Temporary open access').classes('font-semibold')
                        ui.label(
                            'Anyone with this link can view or change the data in this workspace.'
                        ).classes('prose')
                with ui.tab_panels(menu, value='today').classes('w-full bg-transparent p-0'):
                    with ui.tab_panel('today').classes('p-0 flex flex-col gap-6'):
                        build_digests(ws)
                    # Only the open section is in the page, so each has an h1 (axe: page-has-heading-one).
                    with ui.tab_panel('investigate').classes('p-0 flex flex-col gap-4'):
                        heading('Investigate', 1)
                        investigate = build_investigate(ws)
                    with ui.tab_panel('cases').classes('panel p-4 sm:p-5'):
                        build_threat_hunt(ws)
                    if not public:
                        with ui.tab_panel('share').classes('panel p-4 sm:p-5'):
                            build_share(ws)
                    if not public:
                        with ui.tab_panel('settings').classes('p-0 flex flex-col gap-6'):
                            questions = _settings(ws)

        connect_navigation(ws, menu, investigate, questions, request.query_params.get('report', ''))
        return None

    ui.run_with(
        app,
        storage_secret=app.state.settings.session_secret,
        title='Insight',
        favicon='✳',
        dark=None,  # Per page from the theme preference; None ("auto") follows the device.
        language='en-US',  # <html lang>: screen readers and read-aloud tools pick the right voice.
        # A phone that loses signal or sleeps for a moment keeps its page (reading position, unsaved note)
        # instead of reloading it once NiceGUI's default 3 s have passed.
        reconnect_timeout=RECONNECT_SECONDS,
        show_welcome_message=False,
        tailwind=False,  # Reviewed static utilities replace runtime style injection (ADR 0054).
    )
    # Quasar's 2 px loading bar is decoration (results are announced as messages), but it is an unnamed
    # progressbar outside the page's landmarks: hide it from assistive technology (axe, ADR 0017).
    nicegui_app.config.quasar_config['loadingBar']['aria-hidden'] = 'true'
