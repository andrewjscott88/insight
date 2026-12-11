"""Review sourced alias candidates without merging groups or silently changing matching."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from nicegui import ui
from pydantic import ValidationError

from .. import services
from ..permissions import Permission
from ..schemas import ActorAliasDecisionInput
from .actors import _labels
from .messages import problem_area, tell
from .typography import heading, new_tab_link
from .workspace import Workspace


def render_alias_review(
    ws: Workspace, subject: services.GroupSubject, refresh: Callable[[], Any]
) -> None:
    group = subject.catalog
    if group is None or not group.alias_candidates:
        return
    heading('Name candidates', 3, 'subsection-title mt-3')
    ui.label(
        'Sources may use other names for the same group, or for activity that only partly overlaps. '
        'Review each name before using it to find mentions. Groups stay separate.'
    ).classes('muted prose')
    with ws.read() as db:
        rows = services.actor_alias_candidates(db, group.id, max_tlp=ws.reader_limit)
    for row in rows:
        relation = 'Same cluster' if row.candidate.relation == 'same-cluster' else 'Partial overlap'
        with ui.column().classes('panel w-full p-3 gap-1'):
            ui.label(f'{row.candidate.name} · {relation} · {row.decision}').classes('font-medium break-value')
            ui.label(row.candidate.evidence).classes('prose text-sm')
            for source in row.candidate.sources:
                new_tab_link(source.name, source.url)
            if row.decision != 'pending':
                ui.label(f'Reviewed by {row.reviewed_by} · TLP:{row.tlp}').classes('muted text-sm')
                if row.reason:
                    ui.label(row.reason).classes('prose text-sm')
            if ws.can(Permission.NOTES_AND_LINKS):
                ui.button(
                    f'Review {row.candidate.name}',
                    on_click=lambda current=row: _review(ws, group.id, current, refresh),
                ).props('outline no-caps')


def _review(
    ws: Workspace, ref: str, row: services.AliasCandidateReview, refresh: Callable[[], Any]
) -> None:
    if not ws.allowed(Permission.NOTES_AND_LINKS):
        return
    labels, start = _labels(ws)
    if row.decision != 'pending':
        if row.tlp not in labels:
            tell('This review is above the instance sharing limit and cannot be changed here.', 'warning')
            return
        start = row.tlp
    with (
        ui.dialog().props('aria-label="Review a name candidate"') as dialog,
        ui.card().classes('panel dialog-card w-full p-5 gap-3'),
    ):
        heading(f'Review {row.candidate.name}', 2)
        ui.label(
            'Approve to include this name in mention searches. Reject to stop using it. '
            'Neither choice merges groups or links reports.'
        ).classes('muted prose')
        reason = ui.textarea('Review note', value=row.reason).props('outlined maxlength=2000')
        label = ui.select(labels, value=start, label='Review sharing label').props('outlined')
        problem = problem_area()

        def save(decision: Literal['approved', 'rejected']) -> None:
            if not ws.allowed(Permission.NOTES_AND_LINKS):
                return
            try:
                payload = ActorAliasDecisionInput.model_validate(
                    {
                        'decision': decision,
                        'expected_revision': row.revision,
                        'reason': reason.value or '',
                        'tlp': label.value,
                    }
                )
                with ws.write(Permission.NOTES_AND_LINKS) as db:
                    services.record_actor_alias_decision(
                        db, ref, row.candidate.id, payload, max_tlp=ws.app.state.settings.max_tlp
                    )
            except ValidationError:
                problem.set_text('Choose a sharing label and keep the note under 2,000 characters.')
                return
            except (LookupError, ValueError) as exc:
                problem.set_text(str(exc))
                return
            dialog.close()
            refresh()
            tell('Name review saved.', 'success')

        with ui.row():
            ui.button('Approve name', on_click=lambda: save('approved'))
            ui.button('Reject name', on_click=lambda: save('rejected')).props('outline')
            ui.button('Cancel', on_click=dialog.close).props('flat')
    dialog.open()
