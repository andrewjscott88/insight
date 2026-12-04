"""Readable digest stories and report-based landscape, shared by live and saved editions."""

from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from nicegui import ui

from ..brief_facts import count_of
from ..cve_scores import percent
from ..digest_types import Digest, DigestStory, DigestTheme
from .digest_sources import (
    render_evidence,
    render_overview_strip,
    render_source_summary,
    render_threat_updates,
)
from .digest_weekly import render_weekly_synthesis
from .theme import tlp_badge
from .typography import heading
from .workspace import Workspace

_CHANGES = {
    'rising': 'More reporting',
    'new': 'New in these reports',
    'steady': 'Similar reporting',
    'quieter': 'Less reporting',
    'no-history': 'More history needed',
}


def digest_time(value: str, timezone: str) -> str:
    return datetime.fromisoformat(value).astimezone(ZoneInfo(timezone)).strftime('%d %b %Y, %H:%M %Z')


def _priority(ws: Workspace, story: DigestStory, *, context: bool = False) -> None:
    with ui.column().classes('digest-priority w-full min-w-0 gap-4').mark(f'digest-story-{story.key}'):
        if story.topic:
            ui.label(story.topic).classes('eyebrow digest-topic').mark('digest-story-topic')
        if story.timing == 'continuing':
            ui.label('Continuing watch').classes('digest-timing').mark('digest-continuing')
        if story.claim_label:
            ui.label(story.claim_label).classes('digest-timing').mark('digest-claim-label')
        heading(story.title, 3, 'digest-priority-title')
        with ui.element('div').classes('digest-priority-grid w-full'):
            with ui.column().classes('gap-2 min-w-0'):
                heading(
                    'What was reported'
                    if context
                    else 'What remains in view'
                    if story.timing == 'continuing'
                    else 'What was found'
                    if story.evidence_basis
                    else 'What changed',
                    4,
                )
                ui.label(story.body).classes('prose')
            if story.why_matters:
                with ui.column().classes('gap-2 min-w-0'):
                    heading('Why it matters', 4)
                    ui.label(story.why_matters).classes('prose')
            with ui.column().classes('digest-next-step gap-2 min-w-0'):
                heading('What to check', 4)
                ui.label(story.what_to_check).classes('prose')
        if story.evidence:
            with ui.column().classes('digest-priority-evidence w-full gap-2'):
                ui.label('Evidence').classes('digest-small-heading')
                render_evidence(ws, story.evidence[:2])
            if len(story.evidence) > 2:
                with ui.expansion('More supporting reports').classes('w-full digest-evidence'):
                    render_evidence(ws, story.evidence[2:])
        if story.selection_basis or story.evidence_basis:
            reason = 'Why this context was included' if context else 'Why this priority was chosen'
            with ui.expansion(reason).classes('w-full digest-evidence'):
                if story.evidence_basis:
                    ui.label(story.evidence_basis).classes('muted prose').mark('digest-story-basis')
                if story.selection_basis:
                    ui.label(story.selection_basis).classes('muted prose')


def _theme_row(ws: Workspace, theme: DigestTheme, maximum: int, *, source_aware: bool) -> None:
    with ui.column().classes('digest-theme w-full min-w-0 gap-2'):
        with ui.row().classes('w-full items-center justify-between gap-2'):
            heading(theme.name, 3)
            ui.label(_CHANGES[theme.change]).classes('muted')
        reports = 'report' if theme.reports == 1 else 'reports'
        ui.label(f'{theme.reports} {reports} now · {theme.previous_reports} in the prior period').classes(
            'digest-theme-count'
        )
        denominator = 'priority-eligible reporting' if source_aware else 'reports in this saved edition'
        ui.label(f'{theme.report_share:.0%} of {denominator}').classes('muted')
        if source_aware:
            ui.label(
                f'{count_of(theme.publisher_families, "publisher family", "publisher families")} · '
                f'{count_of(theme.evidence_groups, "origin group")}'
            ).classes('muted')
        label = f'{theme.name}: {theme.reports} reports now; {theme.previous_reports} in the prior period.'
        with ui.element('div').classes('digest-theme-bars w-full').props(f'role="img" aria-label="{label}"'):
            ui.element('div').classes('digest-bar-current').style(
                f'width:{100 * theme.reports / maximum:.2f}%'
            )
            ui.element('div').classes('digest-bar-previous').style(
                f'width:{100 * theme.previous_reports / maximum:.2f}%'
            )
        if theme.usual_per_period is not None:
            baseline = f'{theme.usual_per_period:.1f}'.removesuffix('.0')
            unit = 'report' if baseline == '1' else 'reports'
            ui.label(f'Earlier baseline: {baseline} {unit} per period').classes('muted')
        with ui.expansion('Supporting reports').classes('w-full digest-evidence'):
            render_evidence(ws, theme.evidence)


def _vulnerabilities(ws: Workspace, digest: Digest) -> None:
    context = digest.vulnerabilities
    with (
        ui.expansion('Known exploitation and EPSS scores')
        .classes('w-full digest-evidence')
        .mark('digest-vulnerability-evidence')
    ):
        if digest.vulnerability_scope == 'continuing':
            ui.label('Continuing watch · Context from earlier reporting.').classes('digest-timing')
        ui.label(
            'CISA records flaws known to be used in attacks. Its ransomware flag records known use '
            'in ransomware campaigns.'
        ).classes('prose')
        ui.label(context.caveat).classes('muted prose')
        for note in context.summary:
            ui.label(note).classes('prose')
        if context.known_exploited > len(context.kev_items):
            ui.label('Showing five known exploited flaws from this edition.').classes('muted')
        if sum(
            (context.current_scores, context.stale_scores, context.missing_scores, context.unusable_scores)
        ) > len(context.epss_items):
            ui.label('Showing five scores, with current estimates first.').classes('muted')
        for item in context.kev_items:
            with ui.column().classes('digest-source-entry w-full gap-1'):
                heading(f'{item.cve} · {item.product}', 3)
                ui.label(f'Added to the CISA known exploited list: {item.date_added}').classes('muted')
                ui.label(
                    'Known use in ransomware: Yes' if item.ransomware else 'Known use in ransomware: Unknown'
                )
                render_evidence(ws, item.evidence)
        for score in context.epss_items:
            with ui.row().classes('digest-source-entry w-full items-start gap-3'):
                ui.label(score.cve).classes('font-semibold')
                if score.probability is not None:
                    state = ' · Older score' if score.status == 'stale' else ''
                    ui.label(f'EPSS: {percent(score.probability)} · Score date: {score.score_date}{state}')
                else:
                    ui.label('EPSS: No usable score for this edition').classes('muted')
        if not context.kev_items and not context.epss_items:
            ui.label('No matched flaws or scores are available for this edition.').classes('muted')


def render_digest(ws: Workspace, digest: Digest, *, timezone: str, published_at: str | None = None) -> None:
    """Only render supplied, bounded plain text; every evidence link retains workspace access checks."""
    cadence = 'Daily digest' if digest.cadence == 'daily' else 'Weekly digest'
    with ui.column().classes('digest-edition w-full min-w-0 gap-0').mark('digest-edition'):
        with ui.row().classes('digest-meta w-full items-center justify-between gap-3'):
            ui.label(cadence).classes('eyebrow')
            tlp_badge(digest.tlp)
        ui.label(
            f'{digest_time(digest.window_start, timezone)} to {digest_time(digest.window_end, timezone)}'
        ).classes('muted digest-window').mark('digest-window')
        if published_at:
            ui.label(f'Published {digest_time(published_at, timezone)}').classes('muted')
        else:
            ui.label('Live view of this edition window').classes('muted').mark('digest-live')
        with ui.column().classes('digest-lead w-full gap-4').mark('digest-lead'):
            heading(digest.headline, 2, 'digest-headline').mark('digest-headline')
            for line in digest.summary[:2]:
                ui.label(line).classes('digest-summary prose').mark('digest-summary')
        technical = digest.evidence_policy in ('technical-stories-v1', 'weekly-synthesis-v1')
        if technical:
            ui.label(
                f'{count_of(digest.report_count, "report")} from '
                f'{count_of(digest.source_count, "source")} in this window · '
                + (
                    f'{count_of(len(digest.weekly_synthesis.topics), "weekly theme")}'
                    if digest.weekly_synthesis is not None
                    else f'{count_of(len(digest.stories), "story", "stories")} selected'
                )
            ).classes('muted digest-at-a-glance').mark('digest-at-a-glance')
            if digest.publication_date_unknown_count:
                ui.label(
                    'Some source dates are missing. We show when Insight collected those reports.'
                ).classes('muted')
        else:
            render_overview_strip(digest)
            render_source_summary(digest)
        if digest.weekly_synthesis is not None:
            render_weekly_synthesis(ws, digest.weekly_synthesis)
        if digest.stories and digest.weekly_synthesis is not None:
            with (
                ui.expansion('Selected reports in detail')
                .classes('w-full digest-evidence')
                .mark('weekly-detail-stories')
            ):
                for story in digest.stories:
                    _priority(ws, story)
        elif digest.stories:
            with ui.column().classes('w-full gap-0').mark('digest-priorities'):
                heading('What deserves your attention' if technical else 'Priorities', 2).classes(
                    'digest-section-heading'
                )
                for story in digest.stories:
                    _priority(ws, story)
        render_threat_updates(ws, digest)
        if digest.context_stories and digest.evidence_policy != 'threat-updates-v1':
            with ui.column().classes('w-full gap-0').mark('digest-news-context'):
                heading('News context', 2).classes('digest-section-heading')
                ui.label(
                    'Saved news context from an earlier edition. New digests show technical threat updates.'
                ).classes('muted prose').mark('digest-historical-news')
                ui.label(
                    'News adds context. It does not set the lead or count toward theme changes.'
                ).classes('muted prose')
                for story in digest.context_stories:
                    _priority(ws, story, context=True)
        shown = tuple(theme for theme in digest.themes if theme.reports or theme.previous_reports)[:5]
        if shown:
            source_aware = digest.evidence_policy in (
                'source-aware-v1',
                'threat-updates-v1',
                'technical-stories-v1',
                'weekly-synthesis-v1',
            )
            title = 'Themes in priority reporting' if source_aware else 'The landscape in your saved reports'
            with ui.expansion(title).classes('w-full digest-evidence'):
                ui.label(
                    'Themes cover only eligible collected reports. '
                    'These counts do not measure attacks worldwide.'
                    if source_aware
                    else 'This saved edition keeps its original counts. Source groups were not recorded.'
                ).classes('muted')
                ui.label('A report can match more than one theme.').classes('muted')
                maximum = max(1, *(max(theme.reports, theme.previous_reports) for theme in shown))
                with ui.element('div').classes('digest-themes w-full').mark('digest-themes'):
                    for theme in shown:
                        _theme_row(ws, theme, maximum, source_aware=source_aware)
        _vulnerabilities(ws, digest)
        if technical:
            with (
                ui.expansion('Sources and collection health')
                .classes('w-full digest-evidence')
                .mark('digest-source-details')
            ):
                render_overview_strip(digest)
                render_source_summary(digest)
        with (
            ui.column().classes('digest-coverage w-full gap-2').mark('digest-coverage'),
            ui.expansion('Source checks, dates and limits').classes('w-full').mark('digest-source-checks'),
        ):
            for note in digest.summary[2:]:  # Preserve access to older saved overviews.
                ui.label(note).classes('muted prose')
            if digest.decision_question:
                ui.label(digest.decision_question).classes('prose')
            if digest.catchup_report_count:
                ui.label(
                    f'{digest.catchup_report_count} older reports were collected in this window.'
                ).classes('muted prose')
            if digest.publication_date_unknown_count:
                ui.label(
                    f'{digest.publication_date_unknown_count} reports use collection dates because '
                    'their source dates are not stored.'
                ).classes('muted prose')
            for note in digest.selection_basis:
                ui.label(note).classes('muted prose')
            for note in digest.coverage:
                ui.label(note).classes('muted prose')
            ui.label('Source terms and copyright still apply to shared reports.').classes('muted prose')
