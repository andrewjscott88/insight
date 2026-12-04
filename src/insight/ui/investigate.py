"""One place to read reports and explore their evidence, with a route back to the starting view."""

from __future__ import annotations

from typing import Final

from nicegui import ui

from .cves import build_cves
from .entities import build_entities
from .inbox import build_inbox
from .techniques import build_techniques
from .threats import build_threats
from .workspace import Workspace

INVESTIGATE: Final = (
    ('reports', 'Reports'),
    ('groups', 'Threat groups'),
    ('cves', 'Vulnerabilities'),
    ('indicators', 'Indicators'),
    ('techniques', 'Techniques'),
)


def build_investigate(ws: Workspace) -> ui.tabs:
    @ui.refreshable
    def return_link() -> None:
        if ws.state.report_origin is not None:
            ui.button('Back to results', icon='arrow_back', on_click=lambda: ws.back_to_results()).props(
                'flat no-caps'
            ).mark('report-back-to-results')

    ws.refresh_report_navigation = return_link.refresh
    with ui.tabs().props('align=left no-caps').classes('evidence-tabs w-full') as tabs:
        for name, label in INVESTIGATE:
            ui.tab(name, label)
    with ui.tab_panels(tabs, value='reports').classes('w-full bg-transparent p-0 pt-4'):
        with ui.tab_panel('reports').classes('p-0 flex flex-col gap-3'):
            return_link()
            build_inbox(ws)
        for name, build in (
            ('groups', build_threats),
            ('cves', build_cves),
            ('indicators', build_entities),
            ('techniques', build_techniques),
        ):
            with ui.tab_panel(name).classes('panel p-4 sm:p-5'):
                build(ws)
    return tabs


def connect_navigation(
    ws: Workspace, menu: ui.tabs, tabs: ui.tabs, questions: ui.expansion | None, report: str = ''
) -> None:
    navigating = False

    def clear_origin() -> None:
        if not navigating:
            ws.state.report_origin = None
            ws.refresh_report_navigation()

    def move(section: str, tab: str | None = None) -> None:
        nonlocal navigating
        navigating = True
        try:
            menu.set_value(section)
            if tab is not None:
                tabs.set_value(tab)
        finally:
            navigating = False

    def show_reports(*, remember: bool = True) -> None:
        if not ws.authorized():
            return
        origin = (str(menu.value), str(tabs.value) if menu.value == 'investigate' else None)
        if origin != ('investigate', 'reports'):
            ws.state.report_origin = origin if remember else None
        move('investigate', 'reports')
        ws.refresh_report_navigation()

    def show_section(name: str, tab: str | None = None) -> None:
        if not ws.authorized():
            return
        if name == 'triage' or (name == 'investigate' and tab == 'reports'):
            show_reports()
            return
        if (name == 'requirements' and questions is None) or (
            ws.public and name in ('requirements', 'settings', 'share')
        ):
            return
        clear_origin()
        move('settings' if name == 'requirements' else name, tab)
        if questions is not None and name == 'requirements':
            questions.open()

    def back_to_results() -> None:
        if not ws.authorized() or ws.state.report_origin is None:
            return
        section, tab = ws.state.report_origin
        clear_origin()
        show_section(section, tab)

    def show_entity(value: str) -> None:
        show_section('investigate', 'indicators')
        if ws.authorized():
            ws.find_entity(value)

    open_requirement = ws.show_requirement

    def show_requirement(requirement_id: str) -> None:
        if ws.authorized() and not ws.public:
            show_section('requirements')
            open_requirement(requirement_id)

    ws.show_section = show_section
    ws.show_inbox = show_reports
    ws.show_entity = show_entity
    ws.show_requirement = show_requirement
    ws.back_to_results = back_to_results
    menu.on_value_change(lambda _: clear_origin())
    tabs.on_value_change(lambda _: clear_origin())
    # Alert links retain their existing URL; hidden or deleted reports open no evidence.
    if 0 < len(report) <= 36:
        show_reports(remember=False)
        ws.open_document(report)
