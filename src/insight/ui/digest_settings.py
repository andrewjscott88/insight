"""Explicit, admin-controlled digest calendars; no scheduling occurs from reading a page."""

from __future__ import annotations

from datetime import UTC, datetime

from nicegui import ui

from .. import services
from ..permissions import Permission
from .digest_content import digest_time
from .messages import tell
from .typography import heading
from .workspace import Workspace

_DAYS = {0: 'Monday', 1: 'Tuesday', 2: 'Wednesday', 3: 'Thursday', 4: 'Friday', 5: 'Saturday', 6: 'Sunday'}


def _calendar(ws: Workspace, config: services.DigestScheduleView) -> None:
    with (
        ui.column().classes('digest-calendar w-full min-w-0 gap-3').mark(f'digest-calendar-{config.cadence}')
    ):
        heading('Daily digest' if config.cadence == 'daily' else 'Weekly digest', 3)
        ui.label(
            'Reporting window: past 24 hours.'
            if config.cadence == 'daily'
            else 'Reporting window: past seven days.'
        ).classes('muted')
        if not ws.can(Permission.SCHEDULES):
            ui.label('Scheduled publishing is on.' if config.enabled else 'Scheduled publishing is off.')
            return
        enabled = ui.switch('Publish after scheduled collection', value=config.enabled)
        refresh = (
            ui.select(
                {0: 'Calendar schedule', 120: 'Every two hours (UTC)'},
                value=config.refresh_minutes,
                label='Refresh frequency',
            )
            .props('outlined')
            .classes('w-full')
            .mark(f'digest-refresh-{config.cadence}')
        )
        ui.label('Collect at 00:00, 02:00 and each even hour in UTC. Publish when checks finish.').classes(
            'muted prose'
        ).bind_visibility_from(refresh, 'value', value=120)
        with ui.column().classes('w-full gap-3').bind_visibility_from(refresh, 'value', value=0):
            with ui.row().classes('w-full gap-3'):
                local_time = (
                    ui.input('Collection time (24-hour)', value=config.local_time)
                    .props('outlined maxlength=5')
                    .classes('w-full sm:w-52')
                )
                timezone = (
                    ui.input('Time zone', value=config.timezone)
                    .props('outlined maxlength=80')
                    .classes('w-full sm:flex-1')
                )
            day = None
            if config.cadence == 'weekly':
                day = (
                    ui.select(_DAYS, value=config.weekday, label='Publish on')
                    .props('outlined')
                    .classes('w-full')
                )
        if config.next_run_at:
            ui.label(f'Next collection slot: {digest_time(config.next_run_at, config.timezone)}').classes(
                'muted'
            )
        if config.status_message:
            ui.label(config.status_message).classes(
                'text-warn prose' if config.state == 'blocked' else 'muted prose'
            ).mark(f'digest-status-{config.cadence}')
        if config.slot_at:
            ui.label(f'Last scheduled slot: {digest_time(config.slot_at, config.timezone)}').classes('muted')
        if config.captured_at:
            ui.label(f'Collection finished: {digest_time(config.captured_at, config.timezone)}').classes(
                'muted'
            )

        def save() -> None:
            if not ws.allowed(Permission.SCHEDULES):
                return
            minutes = int(refresh.value or 0)
            try:
                with ws.write(Permission.SCHEDULES) as db:
                    services.set_digest_schedule(
                        db,
                        config.cadence,
                        enabled=bool(enabled.value),
                        at=datetime.now(UTC),
                        local_time='00:00' if minutes else str(local_time.value or '').strip(),
                        timezone='UTC' if minutes else str(timezone.value or '').strip(),
                        weekday=0 if minutes or day is None else int(day.value),
                        refresh_minutes=minutes,
                    )
            except ValueError:
                tell('Check the time and time zone. Use a time zone such as UTC.', 'warning')
                return
            tell('Digest schedule saved.', 'success')
            ws.refresh_all()

        ui.button('Save digest schedule', on_click=save).props('outline').mark(
            f'digest-save-{config.cadence}'
        )


def build_digest_settings(ws: Workspace) -> None:
    heading('Digest publication', 2)
    ui.label(
        'Daily covers 24 hours. Weekly covers seven days. Each can refresh every two hours or on a calendar.'
    ).classes('prose')
    ui.label('Only TLP:CLEAR sources are used. Both schedules start off.').classes('muted prose')
    ui.label(
        'The default collection time is 00:00 UTC each day. Weekly editions follow the Monday collection.'
    ).classes('muted prose')
    ui.label(
        'Set matching source schedules below. The digest waits for those sources and enabled EPSS checks.'
    ).classes('muted prose')
    ui.label(
        'If a required check fails, no new edition is published. Check Recent sync activity for details.'
    ).classes('muted prose')
    if not ws.app.state.settings.run_jobs:
        ui.label('Automatic publishing is paused while background jobs are off.').classes('text-warn prose')

    @ui.refreshable
    def calendars() -> None:
        if not ws.authorized() or ws.public:
            return
        with ws.read() as db:
            values = services.digest_schedules(db)
        with ui.element('div').classes('digest-calendars w-full'):
            for config in values:
                _calendar(ws, config)

    calendars()
    ws.on_refresh(calendars.refresh)
