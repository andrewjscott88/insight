"""Compare saved guide membership and explicitly acknowledge a freshly reviewed version."""

from __future__ import annotations

from collections.abc import Callable

from nicegui import ui

from .. import services
from ..hunt_guide_changes import GuideChanges
from ..permissions import Permission
from ..schemas import HuntGuideReviewInput
from .hunt_guide_view import render_hunt_guide
from .hunt_package_guide import render_plan_changes
from .messages import problem_area, tell
from .theme import tlp_badge
from .typography import heading
from .workspace import Workspace

_NAMES = {
    'techniques': 'Techniques',
    'hunts': 'Hunt plans',
    'sources': 'Sources',
    'indicators': 'Indicators',
}


def render_guide_changes(
    ws: Workspace,
    package_id: str,
    *,
    editable: bool,
    on_review: Callable[[], None],
    on_unavailable: Callable[[str], None],
) -> None:
    if not ws.authorized() or not ws.allowed(Permission.READ):
        return
    client = ui.context.client
    with ui.column().classes('w-full gap-2').mark('hunt-guide-changes') as panel:
        heading('Guide changes', 3)
        state: GuideChanges | None = None
        reviewed_hash: str | None = None
        current_dialog: ui.dialog | None = None

        def clear_preview() -> None:
            nonlocal current_dialog
            if current_dialog is not None:
                current_dialog.delete()
                current_dialog = None

        def ceiling() -> str | None:
            return services.stricter_limit(ws.reader_limit, ws.app.state.settings.max_tlp)

        def unavailable(
            message: str = 'This guide comparison is not available with your current access.',
        ) -> None:
            nonlocal state, reviewed_hash
            state, reviewed_hash = None, None
            on_unavailable(message)

        @ui.refreshable
        def detail() -> None:
            if state is None:
                ui.label('Check the saved guide against the current evidence.').classes('muted prose')
                return
            ui.label(state.notice).classes('muted prose')
            if not state.available or state.before is None or state.after is None:
                return
            tlp_badge(state.tlp)
            ui.label(f'Saved review: {state.before.created_at}').classes('muted prose')
            ui.label(f'Review again by: {state.before.valid_until}').classes('muted prose')
            ui.label(f'Guide focus: {state.before.kind} · {state.before.ref}').classes('prose break-value')
            if state.expired:
                ui.label('The saved review window has ended. Review the current guide.').classes(
                    'text-warn prose'
                )
            if state.content_changed:
                ui.label('The guide content changed since this review.').classes('text-warn prose')
            else:
                ui.label('The guide content hash is unchanged.').classes('prose')
            changed = any(delta.added or delta.removed for delta in state.deltas)
            if state.item_changes:
                render_plan_changes(state.item_changes)
            elif state.content_changed and not changed:
                ui.label(
                    'The four member lists are unchanged. Other text, the schema or the build changed. '
                    'Open the current guide before saving a review.'
                ).classes('prose')
            for delta in state.deltas:
                with (
                    ui.expansion(
                        f'{_NAMES[delta.kind]}: {len(delta.added)} added, {len(delta.removed)} removed'
                    )
                    .classes('w-full')
                    .mark(f'hunt-guide-diff-{delta.kind}')
                ):
                    for label, members in (('Added', delta.added), ('Removed from the guide', delta.removed)):
                        for member in members:
                            ui.label(f'{label}: {member.label}').classes('prose break-value')
            if editable and ws.allowed(Permission.HUNTING):
                ui.label(
                    'Open the current guide and review it first. Saving a review keeps this comparison '
                    'as history; it does not change package items or run a query.'
                ).classes('muted prose')
                ui.button('Open current guide', on_click=preview).props('outline').mark('hunt-guide-current')
                save = (
                    ui.button('Save this guide review', on_click=review)
                    .props('outline')
                    .mark('hunt-guide-review')
                )
                if reviewed_hash != state.after.content_hash:
                    save.disable()

        def read_changes() -> None:
            nonlocal state, reviewed_hash
            clear_preview()
            state = None
            reviewed_hash = None
            if not ws.authorized() or not ws.allowed(Permission.READ):
                unavailable()
                return
            try:
                with ws.read() as db:
                    limit = ceiling()
                    services.get_hunt_package(db, package_id, max_tlp=limit)
                    state = services.get_hunt_guide_changes(db, package_id, max_tlp=limit)
            except LookupError:
                unavailable()
                return
            except ValueError:
                error.set_text('The guide changed while it was checked. Try checking it again.')
            else:
                error.set_text('')
            detail.refresh()

        def open_preview() -> None:
            nonlocal state, reviewed_hash, current_dialog
            clear_preview()
            reviewed_hash = None
            if not ws.authorized() or not ws.allowed(Permission.READ):
                unavailable()
                return
            if state is None or state.before is None or state.after is None:
                state, reviewed_hash = None, None
                detail.refresh()
                return
            try:
                with ws.read() as db:
                    limit = ceiling()
                    services.get_hunt_package(db, package_id, max_tlp=limit)
                    checked = services.get_hunt_guide_changes(db, package_id, max_tlp=limit)
                    if (
                        checked.before is None
                        or checked.after is None
                        or checked.before.snapshot_id != state.before.snapshot_id
                        or checked.after.content_hash != state.after.content_hash
                    ):
                        raise ValueError('Guide changed')
                    current = services.hunt_guide(db, checked.after.kind, checked.after.ref, max_tlp=limit)
                if current.content_hash != checked.after.content_hash:
                    raise ValueError('Guide changed')
            except LookupError:
                unavailable('The guide is no longer available as shown. Check its changes again.')
                return
            except ValueError:
                state, reviewed_hash = None, None
                detail.refresh()
                error.set_text('The guide is no longer available as shown. Check its changes again.')
                return
            state = checked
            with (
                panel,
                ui.dialog().props('aria-label="Current guide"').mark('hunt-guide-current-dialog') as dialog,
                ui.card().classes('dialog-card w-full'),
            ):
                render_hunt_guide(ws, current)
                ui.button('Done', on_click=dialog.close)
            current_dialog = dialog
            reviewed_hash = current.content_hash
            detail.refresh()
            dialog.open()

        def save_review() -> None:
            nonlocal state, reviewed_hash
            clear_preview()
            if not ws.authorized() or not ws.allowed(Permission.READ) or not ws.allowed(Permission.HUNTING):
                unavailable()
                return
            if (
                not editable
                or state is None
                or state.before is None
                or state.after is None
                or state.before.snapshot_id is None
                or reviewed_hash != state.after.content_hash
            ):
                state, reviewed_hash = None, None
                detail.refresh()
                return
            payload = HuntGuideReviewInput(
                expected_hash=state.after.content_hash, previous_snapshot_id=state.before.snapshot_id
            )
            try:
                with ws.write(Permission.HUNTING) as db:
                    limit = ceiling()
                    services.get_hunt_package(db, package_id, max_tlp=limit)
                    services.review_hunt_guide(db, package_id, payload, max_tlp=limit)
            except LookupError:
                unavailable()
            except ValueError:
                state, reviewed_hash = None, None
                detail.refresh()
                error.set_text('This review could not be saved. Check the guide again before saving.')
            else:
                state, reviewed_hash = None, None
                on_review()
                tell('Guide review saved. Earlier reviews are kept.', 'success')

        # Callbacks may refresh their own panel. Keep the event's active slot at the surviving
        # client root, and attach the preview to the outer panel rather than its refreshed detail.
        def check() -> None:
            with client:
                read_changes()

        def preview() -> None:
            with client:
                open_preview()

        def review() -> None:
            with client:
                save_review()

        ui.button('Check guide changes', on_click=check).props('outline').mark('hunt-guide-check-changes')
        detail()
        error = problem_area()
