"""Read-only hunt plans from an authorized package or comparison."""

from __future__ import annotations

from nicegui import ui

from ..hunt_guide_changes import GuideHuntItem, GuideItemChange, GuidePackageItems, ItemField
from .hunt_guide_view import PLATFORMS
from .typography import heading

_FIELDS = {
    'title': 'title',
    'template_id': 'template',
    'hypotheses': 'hypotheses',
    'requirements': 'data needs',
    'queries': 'queries',
}


def _list(label: str, values: tuple[str, ...]) -> None:
    if values:
        ui.label(f'{label} · {", ".join(values)}').classes('muted prose break-value')


def _hunt(hunt: GuideHuntItem, marker: str, fields: tuple[ItemField, ...] | None = None) -> None:
    """Show all original items, or just the fields that differ for each side of a comparison."""
    if fields and 'title' in fields:
        ui.label(hunt.title).classes('font-semibold break-value')
    if (fields is None and hunt.template_id) or (fields and 'template_id' in fields):
        ui.label(f'Template · {hunt.template_id or "None"}').classes('muted break-value')
    if fields is None or 'hypotheses' in fields:
        ui.label('Hypotheses').classes('font-semibold')
        for hypothesis in hunt.hypotheses:
            ui.label(hypothesis.statement).classes('prose break-value whitespace-pre-wrap')
            _list('Techniques', hypothesis.technique_ids)
            if fields:
                ui.label(f'Basis · {hypothesis.basis.replace("_", " ")}').classes('muted')
                _list('Evidence', hypothesis.evidence_ids)
    if fields is None or 'requirements' in fields:
        ui.label('Data to check').classes('font-semibold')
        if not hunt.requirements:
            ui.label('No data needs listed.').classes('muted')
        for need in hunt.requirements:
            ui.label(need.description).classes('prose break-value whitespace-pre-wrap')
            _list('Platforms', tuple(PLATFORMS.get(p, p) for p in need.platforms))
            _list('Tables', need.table_identifiers)
            _list('Fields', need.field_identifiers)
            if fields:
                _list('Evidence', need.evidence_ids)
    if fields is not None and 'queries' not in fields:
        return
    if not hunt.queries:
        ui.label('Planning only. This hunt has no example queries.').classes('muted prose')
        return
    ui.label('Example queries').classes('font-semibold')
    ui.label('These examples are unverified. Check your tables and fields first.').classes('muted prose')
    for index, query in enumerate(hunt.queries):
        with ui.expansion(PLATFORMS[query.language], icon='code').classes('w-full min-w-0'):
            ui.label(query.title).classes('font-semibold break-value')
            _list('Techniques', query.technique_ids)
            if fields:
                ui.label(query.id).classes('muted break-value')
                _list('Evidence', query.evidence_ids)
            code = ui.label(query.text).classes('source-body w-full overflow-x-auto font-mono')
            code.tag = 'pre'
            code.style('white-space: pre;')
            code.props['aria-label'] = query.title
            code.props['tabindex'] = 0
            code.mark(f'{marker}-query-{index}')


def render_original_plan(items: GuidePackageItems) -> None:
    with ui.column().classes('w-full gap-2 min-w-0').mark('hunt-package-plan'):
        heading('Original hunt plan', 3)
        ui.label(f'Saved guide · {items.guide_hash[:12]}').classes('muted')
        ui.label(
            'This plan stays as you saved it. Later reviews and edits leave it intact. '
            'Insight has not run a search or checked which logs you have.'
        ).classes('muted prose')
        if not items.hunts:
            ui.label('This guide had no hunts.').classes('muted')
        for index, hunt in enumerate(items.hunts):
            marker = f'hunt-package-plan-{index}'
            with ui.expansion(hunt.title).classes('w-full min-w-0').mark(marker):
                _hunt(hunt, marker)


def render_plan_changes(changes: tuple[GuideItemChange, ...]) -> None:
    with ui.column().classes('w-full gap-2 min-w-0').mark('hunt-plan-changes'):
        heading('Hunt plan changes', 4)
        ui.label('These changes compare the last review with the current guide.').classes('muted prose')
        for index, change in enumerate(changes):
            before, after = change.before, change.after
            hunt = after or before
            if hunt is None:
                continue
            action = 'Added' if before is None else 'Removed' if after is None else 'Changed'
            with ui.expansion(f'{action} · {hunt.title}').classes('w-full min-w-0'):
                _list('Changes', tuple(_FIELDS[field] for field in change.fields))
                if before:
                    ui.label('Last review').classes('font-semibold')
                    _hunt(before, f'hunt-plan-before-{index}', change.fields)
                if after:
                    ui.label('Current guide').classes('font-semibold')
                    _hunt(after, f'hunt-plan-after-{index}', change.fields)
