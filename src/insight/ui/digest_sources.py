"""Digest source labels, publisher mix and linked evidence; no fetching or reclassification."""

from __future__ import annotations

from nicegui import ui

from ..brief_facts import count_of
from ..cve_scores import percent
from ..digest_types import Digest, DigestEvidence, DigestSourceCoverage
from .typography import heading
from .workspace import Workspace


def _open_report(ws: Workspace, document_id: str) -> None:
    if not ws.authorized():
        return
    ws.show_inbox()
    ws.open_document(document_id)
    ui.run_javascript(
        'setTimeout(() => {'
        "const behavior = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';"
        "document.querySelector('.document-reader')?.scrollIntoView({behavior, block:'start'});"
        '}, 150);'
    )


def render_evidence(ws: Workspace, references: tuple[DigestEvidence, ...], *, compact: bool = False) -> None:
    for item in references:
        with ui.column().classes('digest-reference w-full min-w-0 gap-0'):
            button = (
                ui.button(
                    f'Read saved report · {item.source_name}'
                    if compact
                    else f'{item.title} · {item.source_name}',
                    on_click=lambda ref=item.document_id: _open_report(ws, ref),
                )
                .props('flat no-caps align=left')
                .classes('brief-evidence w-full break-value text-left')
            )
            if compact:
                button.props['aria-label'] = f'Read saved report: {item.title} · {item.source_name}'
            labels = [value for value in (item.source_kind, item.publisher_family) if value]
            if labels:
                ui.label(' · '.join(labels)).classes('muted').mark('digest-source-label')
            if item.timing in ('continuing', 'catch-up'):
                ui.label(
                    'Continuing watch' if item.timing == 'continuing' else 'Earlier material, collected now'
                ).classes('digest-timing')
            collected = f'Collected {item.collected_at[:10]}'
            if item.published_on:
                date = f'Published {item.published_on}'
            elif item.catalog_added_on:
                date = f'Added to KEV {item.catalog_added_on}'
            else:
                date = 'Publication date unavailable'
            ui.label(f'{date} · {collected}').classes('muted digest-reference-date')


def _mix_row(source: DigestSourceCoverage) -> None:
    with ui.row().classes('w-full items-start justify-between gap-x-4 gap-y-0'):
        family = source.publisher_family or 'Publisher family not known'
        ui.label(f'{family} · {source.source_kind}').classes('break-value')
        ui.label(f'{count_of(source.reports, "report")} · {source.share:.0%}').classes('digest-theme-count')


def render_source_summary(digest: Digest) -> None:
    with ui.column().classes('digest-coverage w-full gap-2').mark('digest-source-summary'):
        heading('Sources behind this edition', 3)
        if digest.evidence_policy not in (
            'source-aware-v1',
            'threat-updates-v1',
            'technical-stories-v1',
            'weekly-synthesis-v1',
        ):
            ui.label('Saved before source checks were added.').classes('muted').mark('digest-legacy-sources')
            ui.label('Source types and publisher groups were not recorded in this edition.').classes('muted')
            return
        ui.label(
            f'{count_of(digest.primary_report_count, "report")} eligible for priorities '
            f'out of {count_of(digest.report_count, "current report")}.'
        ).mark('digest-priority-report-count')
        if digest.evidence_policy in ('threat-updates-v1', 'technical-stories-v1', 'weekly-synthesis-v1'):
            ui.label(
                'We use reports with clear technical findings. They shape the selected stories and themes.'
                if digest.evidence_policy in ('technical-stories-v1', 'weekly-synthesis-v1')
                else 'We use reports with clear technical findings. '
                'They shape priorities, themes and threat updates.'
            ).classes('muted')
            ui.label(
                'Journalism, opinion, commentary, newsletters and podcasts are left out. '
                'Items with no clear technical basis are left out too.'
            ).classes('muted')
            ui.label('Shares use all current reports, including those left out.').classes('muted')
        else:
            ui.label('Shares use all current reports, with news included.').classes('muted')
        if digest.source_mix:
            ordered = sorted(digest.source_mix, key=lambda item: (-item.reports, item.publisher_family))
            with ui.column().classes('w-full gap-1').mark('digest-source-mix'):
                for source in ordered[:4]:
                    _mix_row(source)
                if len(ordered) > 4:
                    with ui.expansion('More publisher groups').classes('w-full digest-evidence'):
                        for source in ordered[4:]:
                            _mix_row(source)
        else:
            ui.label('No current reporting is available for a source breakdown.').classes('muted')
        ui.label('Reports may share an origin. Independence is not verified.').classes('muted')
        ui.label('Source types describe the publisher, not whether a claim is true.').classes('muted')


def render_threat_updates(ws: Workspace, digest: Digest) -> None:
    if not digest.threat_updates:
        return
    with ui.column().classes('w-full gap-0').mark('digest-threat-updates'):
        heading('Threat updates', 2).classes('digest-section-heading')
        ui.label('More technical reporting from this edition window.').classes('muted')
        for story in digest.threat_updates:
            with (
                ui.column()
                .classes('digest-source-entry w-full min-w-0 gap-2')
                .mark(f'digest-update-{story.key}')
            ):
                heading(story.title, 3, 'digest-small-heading break-value')
                if story.claim_label:
                    ui.label(story.claim_label).classes('digest-timing')
                ui.label(story.body).classes('prose')
                render_evidence(ws, story.evidence[:1], compact=True)
                if len(story.evidence) > 1:
                    with ui.expansion('More saved evidence').classes('w-full digest-evidence'):
                        render_evidence(ws, story.evidence[1:])


def render_overview_strip(digest: Digest) -> None:
    with ui.element('div').classes('digest-status-strip w-full').mark('digest-status-strip'):
        with ui.column().classes('digest-status-cell gap-1').mark('digest-collection-status'):
            ui.label('Collection').classes('digest-small-heading')
            ui.label(digest.coverage_summary or 'No collection status saved.').classes('muted')
            ui.label('Full source checks, dates and limits are below.').classes('muted')
        with ui.column().classes('digest-status-cell gap-1').mark('digest-report-coverage'):
            ui.label('Reporting').classes('digest-small-heading')
            reports = 'report' if digest.report_count == 1 else 'reports'
            sources = 'source' if digest.source_count == 1 else 'sources'
            ui.label(f'Current reporting: {digest.report_count} {reports} · {digest.source_count} {sources}')
            if digest.since_last_count is not None:
                unit = 'report' if digest.since_last_count == 1 else 'reports'
                ui.label(f'{digest.since_last_count} {unit} newly collected since the last edition').classes(
                    'muted'
                )
            dates = []
            if digest.catchup_report_count:
                unit = 'arrival' if digest.catchup_report_count == 1 else 'arrivals'
                dates.append(f'{digest.catchup_report_count} older {unit}')
            if digest.publication_date_unknown_count:
                unit = 'date' if digest.publication_date_unknown_count == 1 else 'dates'
                dates.append(f'{digest.publication_date_unknown_count} publication {unit} unavailable')
            if dates:
                ui.label(' · '.join(dates)).classes('muted')
            if digest.continuing_report_count:
                unit = 'report' if digest.continuing_report_count == 1 else 'reports'
                ui.label(f'{digest.continuing_report_count} {unit} in continuing watch').classes('muted')
        with ui.column().classes('digest-status-cell gap-1').mark('digest-epss-status'):
            ui.label('EPSS forecast').classes('digest-small-heading')
            current = [
                (s.probability, s)
                for s in digest.vulnerabilities.epss_items
                if s.status == 'current' and s.probability is not None
            ]
            if current:
                probability, score = max(current, key=lambda item: item[0])
                ui.label(f'Highest shown: {percent(probability)}')
                ui.label(f'{score.cve} · Score date {score.score_date}').classes('muted')
                ui.label('Exploitation estimate over the next 30 days from that date.').classes('muted')
            else:
                ui.label('No current score available').classes('muted')
            if digest.vulnerability_scope == 'continuing':
                ui.label('Continuing watch context').classes('digest-timing')
