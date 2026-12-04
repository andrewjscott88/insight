"""Source transparency is visible without mixing news with priorities or rewriting old editions."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.digest_types import Digest, DigestEvidence, DigestSourceCoverage, DigestStory, DigestTheme
from insight.models import AuditEvent, DigestEdition, Document

from .test_digests_ui import _report

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'public_view': True, 'max_tlp': 'CLEAR'}


def source_digest(ui_env: SimpleNamespace) -> Digest:
    advisory = _report(ui_env, 'Synthetic vendor advisory')
    news = _report(ui_env, 'Synthetic news report')
    other_news = [_report(ui_env, 'Synthetic news ' + str(index)) for index in range(2)]
    with ui_env.app.state.session_factory() as db:
        base = services.preview_digest_edition(db, 'daily', max_tlp='CLEAR')
        document = db.get(Document, advisory)
        assert document is not None
        collected = document.created_at
    primary_evidence = DigestEvidence(
        document_id=advisory,
        title='Synthetic vendor advisory',
        source_name='Vendor research',
        collected_at=collected,
        source_kind='Technical research',
        publisher_family='Example vendor',
    )
    news_evidence = DigestEvidence(
        document_id=news,
        title='Synthetic news report',
        source_name='The Record',
        collected_at=collected,
        source_kind='News context',
        publisher_family='Recorded Future',
    )
    primary = DigestStory(
        key='technical',
        title='Review the vendor advisory',
        body='The vendor describes a software flaw.',
        why_matters='The affected software may be used in your environment.',
        what_to_check='Compare the affected versions with your software inventory.',
        evidence=(primary_evidence,),
        claim_label='Technical reporting',
    )
    context = DigestStory(
        key='news',
        title='A reported business impact',
        body='The news report describes a claimed outage.',
        why_matters='This is background for the technical review.',
        what_to_check='Read the report and check its named sources.',
        evidence=(news_evidence,),
        claim_label='Journalism, not verified technical evidence',
        selection_basis='News provides context and does not drive the priorities.',
    )
    theme = DigestTheme(
        key='credentials',
        name='Account access',
        reports=1,
        sources=1,
        previous_reports=0,
        report_share=1,
        baseline_share=None,
        usual_per_period=None,
        change='no-history',
        evidence=(primary_evidence,),
        publisher_families=1,
        evidence_groups=1,
    )
    return Digest.model_validate_json(
        base.model_copy(
            update={
                'headline': 'Review the vendor advisory',
                'summary': ('A vendor has described a flaw.', 'Check the versions in your environment.'),
                'stories': (primary,),
                'context_stories': (context,),
                'threat_updates': (),
                'themes': (theme,),
                'source_ids': (advisory, news, *other_news),
                'report_count': 4,
                'source_count': 2,
                'primary_report_count': 1,
                'evidence_policy': 'source-aware-v1',
                'source_mix': (
                    DigestSourceCoverage(
                        publisher_family='Example vendor',
                        source_kind='Technical research',
                        reports=1,
                        share=0.25,
                    ),
                    DigestSourceCoverage(
                        publisher_family='Recorded Future', source_kind='News context', reports=3, share=0.75
                    ),
                ),
                'coverage_summary': '1 of 2 source checks failed.',
                'coverage': (
                    'The news source check failed. No recent check is recorded for the vendor source.',
                ),
            }
        ).model_dump_json()
    )


async def test_source_mix_and_news_are_visible_without_claiming_independent_proof(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a dominant news publisher must be visible as context, never mixed with priorities."""
    digest = source_digest(ui_env)
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-source-summary')
    with visitor.scope(marker='digest-source-summary'):
        await visitor.should_see('1 report eligible for priorities out of 4 current reports.')
        await visitor.should_see('Recorded Future · News context')
        await visitor.should_see('3 reports · 75%')
        await visitor.should_see('Example vendor · Technical research')
        await visitor.should_see('1 report · 25%')
        await visitor.should_see('Independence is not verified.')
        await visitor.should_not_see('Saved before source checks were added.')
    with visitor.scope(marker='digest-priorities'):
        await visitor.should_see('Review the vendor advisory')
        await visitor.should_see('Technical reporting')
        await visitor.should_see('Technical research · Example vendor')
        await visitor.should_not_see('A reported business impact')
        await visitor.should_not_see('The Record')
    with visitor.scope(marker='digest-news-context'):
        await visitor.should_see('News context')
        await visitor.should_see('Saved news context from an earlier edition.')
        await visitor.should_see('Journalism, not verified technical evidence')
        await visitor.should_see('News context · Recorded Future')
        await visitor.should_see('What was reported')
        await visitor.should_not_see('Why this priority was chosen')
    await visitor.should_see('Themes in priority reporting')
    visitor.find(kind=ui.expansion, content='Themes in priority reporting').elements.pop().open()
    await visitor.should_see('100% of priority-eligible reporting')
    await visitor.should_see('1 publisher family · 1 origin group')
    await visitor.should_see('These counts do not measure attacks worldwide.')
    with visitor.scope(marker='digest-collection-status'):
        await visitor.should_see('1 of 2 source checks failed.')
        await visitor.should_see('Full source checks, dates and limits are below.')
    await visitor.should_see(marker='digest-source-checks')
    checks = visitor.find(marker='digest-source-checks').elements.pop()
    assert isinstance(checks, ui.expansion)
    checks.open()
    await visitor.should_see(
        'The news source check failed. No recent check is recorded for the vendor source.'
    )
    with visitor.scope(marker='digest-epss-status'):
        await visitor.should_see('EPSS forecast')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    assert (await ui_env.client.get('/api/session')).status_code == 401


async def test_news_evidence_link_uses_the_existing_public_report_reader(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    digest = source_digest(ui_env)
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-news-context')
    with visitor.scope(marker='digest-news-context'):
        await visitor.should_see(kind=ui.button, content='Synthetic news report · The Record')
        visitor.find(kind=ui.button, content='Synthetic news report · The Record').click()
    await visitor.should_see('Report text')
    await visitor.should_see('Credential theft and stolen credentials.')
    await visitor.should_not_see(kind=ui.button, content='Accept')


async def test_legacy_archive_shows_historical_notice_without_fabricated_source_counts(
    ui_env: SimpleNamespace,
) -> None:
    """Regression: additive zero defaults must not suggest an old saved edition had zero usable sources."""
    digest = source_digest(ui_env)
    with ui_env.app.state.session_factory.begin() as db:
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR')
        row = db.get(DigestEdition, edition.id)
        assert row is not None
        data = json.loads(digest.model_dump_json())
        for field in (
            'context_stories',
            'threat_updates',
            'source_mix',
            'primary_report_count',
            'evidence_policy',
        ):
            data.pop(field, None)
        for story in data['stories']:
            story.pop('claim_label', None)
        for theme in data['themes']:
            theme.pop('publisher_families', None)
            theme.pop('evidence_groups', None)
        # Old evidence still has the dates and links it originally recorded.
        for owner in (*data['stories'], *data['themes'], *data['vulnerabilities']['kev_items']):
            for evidence in owner['evidence']:
                evidence.pop('source_kind', None)
                evidence.pop('publisher_family', None)
        row.snapshot = json.dumps(data)
        before = row.snapshot
    visitor = User(ui_env.client)
    await visitor.open(f'/?edition={edition.id}')
    await visitor.should_see(marker='digest-legacy-sources', content='Saved before source checks were added.')
    with visitor.scope(marker='digest-source-summary'):
        await visitor.should_not_see(marker='digest-source-mix')
        await visitor.should_not_see(marker='digest-priority-report-count')
        await visitor.should_not_see('0 reports')
    with visitor.scope(marker='digest-themes'):
        await visitor.should_not_see('0 publisher families')
        await visitor.should_not_see('0 origin groups')
    with ui_env.app.state.session_factory() as db:
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        assert saved.snapshot == before


def _updates_digest(ui_env: SimpleNamespace) -> Digest:
    base = source_digest(ui_env)
    updates = []
    extra_ids = []
    for index in range(3):
        title = f'Synthetic technical finding {index}'
        identifier = _report(ui_env, title)
        extra_ids.append(identifier)
        evidence = DigestEvidence(
            document_id=identifier,
            title=title,
            source_name='Vendor research',
            collected_at=base.stories[0].evidence[0].collected_at,
            published_on=base.window_start[:10],
            source_kind='Technical research',
            publisher_family='Example vendor',
            timing='dated-in-window',
        )
        updates.append(
            DigestStory(
                key=f'update-{index}',
                title=f'Example vendor reports: {title}',
                body='The vendor describes a new way the malware gains access.',
                claim_label='Publisher technical finding',
                what_to_check='Read the saved evidence.',
                why_matters='Use the source to assess this finding.',
                evidence=(evidence,),
            )
        )
    return Digest.model_validate_json(
        base.model_copy(
            update={
                'evidence_policy': 'threat-updates-v1',
                'context_stories': (),
                'threat_updates': tuple(updates),
                'report_count': 7,
                'primary_report_count': 4,
                'themes': (base.themes[0].model_copy(update={'report_share': 0.25}),),
                'source_ids': (*base.source_ids, *extra_ids),
                'source_mix': (
                    DigestSourceCoverage(
                        publisher_family='Example vendor',
                        source_kind='Technical research',
                        reports=4,
                        share=4 / 7,
                    ),
                    DigestSourceCoverage(
                        publisher_family='Recorded Future', source_kind='News context', reports=3, share=3 / 7
                    ),
                ),
            }
        ).model_dump_json()
    )


@pytest.mark.parametrize('cadence', ['daily', 'weekly'])
async def test_current_technical_updates_are_compact_separate_and_read_only(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, cadence: str
) -> None:
    """Regression: current technical updates must be distinct from priorities and historical news cards."""
    digest = _updates_digest(ui_env)
    if cadence == 'weekly':
        end = datetime.fromisoformat(digest.window_end)
        digest = digest.model_copy(
            update={'cadence': cadence, 'window_start': (end - timedelta(days=7)).isoformat()}
        )
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    with ui_env.app.state.session_factory() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-threat-updates')
    with visitor.scope(marker='digest-threat-updates'):
        await visitor.should_see('Threat updates')
        for index in range(3):
            await visitor.should_see(marker=f'digest-update-update-{index}')
            await visitor.should_see(f'Example vendor reports: Synthetic technical finding {index}')
        await visitor.should_see('Publisher technical finding')
        await visitor.should_see(f'Published {digest.threat_updates[0].evidence[0].published_on}')
        await visitor.should_not_see('Review the vendor advisory')
        for label in ('What changed', 'Why it matters', 'What to check', 'Why this priority was chosen'):
            await visitor.should_not_see(label)
    with visitor.scope(marker='digest-priorities'):
        await visitor.should_not_see('Synthetic technical finding')
    with visitor.scope(marker='digest-source-summary'):
        await visitor.should_see('4 reports eligible for priorities out of 7 current reports.')
        await visitor.should_see(
            'We use reports with clear technical findings. They shape priorities, themes and threat updates.'
        )
        await visitor.should_see('Items with no clear technical basis are left out too.')
        await visitor.should_see('Shares use all current reports, including those left out.')
        await visitor.should_not_see(marker='digest-legacy-sources')
    await visitor.should_not_see(marker='digest-news-context')
    with visitor.scope(marker='digest-update-update-0'):
        await visitor.should_see(kind=ui.button, content='Read saved report · Vendor research')
        button = visitor.find(kind=ui.button, content='Read saved report · Vendor research').elements.pop()
        assert (
            button.props['aria-label'] == 'Read saved report: Synthetic technical finding 0 · Vendor research'
        )
        visitor.find(kind=ui.button, content='Read saved report · Vendor research').click()
    await visitor.should_see('Report text')
    await visitor.should_not_see(kind=ui.button, content='Accept')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    assert (await ui_env.client.get('/api/session')).status_code == 401


async def test_empty_technical_updates_leave_no_empty_section(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: an edition with no unused technical items must not show an empty updates card."""
    digest = _updates_digest(ui_env).model_copy(update={'threat_updates': ()})
    monkeypatch.setattr(services, 'preview_digest_edition', lambda *args, **kwargs: digest)
    visitor = User(ui_env.client)
    await visitor.open('/')
    await visitor.should_see(marker='digest-priorities')
    await visitor.should_not_see(marker='digest-threat-updates')
    await visitor.should_not_see(marker='digest-news-context')


async def test_source_aware_archive_keeps_historical_news_without_rewriting_it(
    ui_env: SimpleNamespace,
) -> None:
    """Regression: article rules must not rewrite or relabel a previously published news section."""
    digest = source_digest(ui_env)
    with ui_env.app.state.session_factory.begin() as db:
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR')
        row = db.get(DigestEdition, edition.id)
        assert row is not None
        row.snapshot = digest.model_dump_json()
        before = row.snapshot
    visitor = User(ui_env.client)
    await visitor.open(f'/?edition={edition.id}')
    await visitor.should_see(marker='digest-news-context')
    with visitor.scope(marker='digest-news-context'):
        await visitor.should_see('Saved news context from an earlier edition.')
        await visitor.should_see('A reported business impact')
        await visitor.should_see('The news report describes a claimed outage.')
    await visitor.should_not_see(marker='digest-threat-updates')
    with ui_env.app.state.session_factory() as db:
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        assert saved.snapshot == before
