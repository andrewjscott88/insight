"""The weekly landscape is a synthesis of visible reporting, with evidence and practical checks."""

from nicegui import ui

from ..brief_facts import count_of
from ..digest_types import DigestWeeklySynthesis
from .digest_sources import render_evidence
from .typography import heading
from .workspace import Workspace


def render_weekly_synthesis(ws: Workspace, synthesis: DigestWeeklySynthesis) -> None:
    with ui.column().classes('w-full gap-0').mark('digest-weekly-synthesis'):
        heading("The week's threat landscape", 2).classes('digest-section-heading')
        for topic in synthesis.topics:
            with ui.column().classes('digest-priority w-full gap-3').mark(f'weekly-topic-{topic.key}'):
                with ui.row().classes('w-full items-center justify-between gap-2'):
                    heading(topic.name, 3, 'digest-priority-title')
                    ui.label(
                        'Recurring in the reporting' if topic.pattern == 'recurring' else 'Limited reporting'
                    ).classes('digest-timing')
                ui.label(
                    f'{count_of(topic.reports, "distinct report")} · '
                    f'{count_of(topic.publisher_families, "publisher group")}'
                ).classes('muted').mark('weekly-topic-breadth')
                ui.label(topic.body).classes('prose').mark('weekly-topic-finding')
                with ui.element('div').classes('digest-weekly-actions w-full'):
                    with ui.column().classes('gap-2 min-w-0'):
                        heading('Why it matters', 4)
                        ui.label(topic.why_matters).classes('prose')
                    with ui.column().classes('digest-next-step gap-2 min-w-0'):
                        heading('What to check', 4)
                        ui.label(topic.what_to_check).classes('prose')
                with ui.expansion('Reports behind this theme').classes('w-full digest-evidence'):
                    if topic.reports > len(topic.evidence):
                        ui.label('These linked examples support the wider count above.').classes('muted')
                    render_evidence(ws, topic.evidence)
        if synthesis.comparison_note:
            ui.label(synthesis.comparison_note).classes('muted prose').mark('weekly-comparison-note')
        if synthesis.basis:
            with ui.expansion('How to read this weekly view').classes('w-full digest-evidence'):
                ui.label(synthesis.basis).classes('muted prose')
                ui.label('Each report has one main topic in this weekly view.').classes('muted')
