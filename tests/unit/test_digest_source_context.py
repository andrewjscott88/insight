"""Source roles, news-only windows and public archive contributors through the real service boundary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.digest_types import Cadence
from insight.models import AuditEvent, DigestEdition, Document
from insight.schemas import DocumentInput
from insight.services import digest_editions

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)


def _report(
    db: Session,
    title: str,
    source: str,
    *,
    age: float = 0.1,
    tlp: str = 'CLEAR',
    url: str = '',
    summary: str = 'Researchers observed attackers deploying Example malware in a targeted campaign.',
) -> Document:
    row, _ = services.ingest(
        db,
        DocumentInput(
            title=title,
            source_name=source,
            body=title + '\n\n' + summary,
            tlp=tlp,
            source_url=url
            or ('https://blog.talosintelligence.com/' + title.replace(' ', '-') if source == 'talos' else ''),
        ),
        ref=services.SourceRef(source, title),
    )
    row.created_at = services.stamp(NOW - timedelta(days=age))
    db.flush()
    return row


def test_news_only_cannot_create_a_priority_or_theme(session_factory: sessionmaker[Session]) -> None:
    """Regression: news volume must not turn reported claims into a technical priority or trend."""
    with session_factory.begin() as db:
        reports = [_report(db, f'Reported ransomware campaign {i}', 'the-record') for i in range(6)]
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        digest = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert digest.evidence_policy == 'technical-stories-v1'
        assert digest.report_count == 6
        assert digest.primary_report_count == 0
        assert digest.stories == ()
        assert digest.themes == ()
        assert digest.headline == 'Daily review: build the evidence base'
        assert digest.context_stories == digest.threat_updates == ()
        assert set(digest.source_ids) == {r.id for r in reports}
        assert digest.source_mix[0].share == 1
        assert digest.source_mix[0].publisher_family == 'Recorded Future'
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


def test_news_only_day_keeps_technical_watch_dated(session_factory: sessionmaker[Session]) -> None:
    """Regression: new journalism must not suppress dated technical watch or relabel it as new research."""
    with session_factory.begin() as db:
        news = _report(db, 'Reported ransomware incident', 'the-record')
        research = _report(db, 'Earlier malware research', 'talos', age=2)
        digest = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert digest.report_count == 1
        assert digest.primary_report_count == 0
        assert digest.continuing_report_count == 1
        assert digest.headline.startswith('Continuing watch:')
        assert digest.stories[0].timing == 'continuing'
        assert digest.stories[0].evidence[0].document_id == research.id
        assert digest.context_stories == digest.threat_updates == ()
        assert news.id in digest.source_ids  # Raw reporting counts still have a visibility dependency.
        assert digest.source_mix[0].reports == 1
        assert 'No new priority-eligible reporting' in digest.summary[0]


def test_source_mix_and_context_obey_tlp_before_counting(session_factory: sessionmaker[Session]) -> None:
    """Regression: hidden news and its source metadata must not leak through mix shares or context."""
    with session_factory.begin() as db:
        news = _report(db, 'Public news item', 'the-record')
        research = _report(db, 'Public technical report', 'talos')
        hidden = _report(db, 'Hidden news headline', 'the-record', tlp='AMBER')
        public = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert public.report_count == 2
        assert public.primary_report_count == 1
        assert {r.publisher_family: r.share for r in public.source_mix} == {
            'Cisco': 0.5,
            'Recorded Future': 0.5,
        }
        assert set(public.source_ids) == {news.id, research.id}
        assert hidden.id not in public.model_dump_json()
        assert hidden.title not in public.model_dump_json()
        restricted = services.digest_preview(db, cadence='daily', max_tlp='AMBER', now=NOW)
        assert restricted.report_count == 3
        assert restricted.tlp == 'AMBER'


def test_imported_record_url_stays_news_context(session_factory: sessionmaker[Session]) -> None:
    """Regression: an imported news link cannot bypass the context-only role through a different feed key."""
    with session_factory.begin() as db:
        row = _report(
            db, 'Imported ransomware claim', 'operator-example', url='https://therecord.media/example-story'
        )
        digest = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert digest.primary_report_count == 0
        assert digest.stories == ()
        assert digest.context_stories == digest.threat_updates == ()
        assert row.id in digest.source_ids
        assert digest.source_mix[0].publisher_family == 'Recorded Future'


@pytest.mark.parametrize('changed_role', ['news', 'research'])
def test_new_context_snapshot_remains_immutable_and_fail_closed(
    session_factory: sessionmaker[Session], changed_role: str
) -> None:
    """Regression: news counts and context references remain contributors to archive visibility checks."""
    with session_factory.begin() as db:
        news = _report(db, 'Public contextual article', 'the-record')
        research = _report(db, 'Public technical analysis', 'talos')
        edition = digest_editions._publish_window(
            db,
            DigestCalendar('daily'),
            max_tlp='CLEAR',
            now=NOW,
            start=NOW - timedelta(days=1),
            end=NOW,
            scheduled_for=NOW,
        )
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        snapshot = saved.snapshot
        assert edition.digest.context_stories == ()
        assert edition.digest.stories
        (news if changed_role == 'news' else research).tlp = 'GREEN'
        db.flush()
        with pytest.raises(LookupError, match='No such digest edition'):
            services.get_digest_edition(db, edition.id, max_tlp='CLEAR')
        assert saved.snapshot == snapshot


def test_news_volume_does_not_change_technical_theme_comparison(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: journalism cannot inflate either the current technical theme or its earlier baseline."""
    with session_factory.begin() as db:
        _report(db, 'Current phishing evidence', 'talos')
        _report(db, 'Earlier phishing evidence', 'talos', age=3)
        before = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        for i in range(8):
            _report(db, f'Phishing news article {i}', 'the-record', age=0.2 if i % 2 else 30)
        after = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert after.themes == before.themes
        assert after.stories == before.stories
        assert after.report_count > before.report_count


def test_unused_older_news_is_not_an_archive_dependency(session_factory: sessionmaker[Session]) -> None:
    """Regression: excluded baseline news must not change the digest label or revoke an unrelated edition."""
    with session_factory.begin() as db:
        research = _report(db, 'Current technical findings', 'talos')
        _report(db, 'Earlier technical findings', 'talos', age=4)
        news = _report(db, 'Old news outside this edition', 'the-record', age=3, tlp='AMBER')
        preview = services.digest_preview(db, cadence='daily', max_tlp='AMBER', now=NOW)
        assert preview.tlp == 'CLEAR'
        assert news.id not in preview.source_ids
        assert research.id in preview.source_ids
        news.tlp = 'CLEAR'
        db.flush()
        edition = digest_editions._publish_window(
            db,
            DigestCalendar('daily'),
            max_tlp='CLEAR',
            now=NOW,
            start=NOW - timedelta(days=1),
            end=NOW,
            scheduled_for=NOW,
        )
        assert news.id not in edition.digest.source_ids
        news.tlp = 'AMBER'
        db.flush()
        assert services.get_digest_edition(db, edition.id, max_tlp='CLEAR').id == edition.id


@pytest.mark.parametrize('cadence', ['daily', 'weekly'])
def test_stories_are_current_technical_reports_without_priority_copies(
    session_factory: sessionmaker[Session], cadence: Cadence
) -> None:
    """Regression: richer stories must add distinct technical findings, not duplicate report evidence."""
    with session_factory.begin() as db:
        reports = [
            _report(db, f'Technical finding on product {i}', 'talos', age=0.1 + i / 100) for i in range(8)
        ]
        copied = _report(db, 'Repeated technical item with a new title', 'talos', url=reports[0].source_url)
        opinion = _report(db, 'Opinion: the malware industry', 'talos')
        ambiguous = _report(db, 'A new direction', 'talos', summary='We discuss a career in cyber security.')
        missing = _report(db, 'Observed malware in a headline only', 'talos', summary='')
        news = _report(db, 'Reported incident at an organisation', 'the-record')
        digest = services.digest_preview(db, cadence=cadence, max_tlp='CLEAR', now=NOW)
        assert digest.report_count == 13
        assert digest.primary_report_count == 9
        assert len(digest.stories) == 5
        assert digest.threat_updates == ()
        priority_ids = {e.document_id for story in digest.stories for e in story.evidence}
        assert len({reports[0].id, copied.id} & priority_ids) == 1
        assert not {opinion.id, ambiguous.id, missing.id, news.id} & priority_ids
        assert all(story.timing == 'current' for story in digest.stories)
        assert all(e.published_on is None for story in digest.stories for e in story.evidence)
        assert digest.context_stories == ()
        assert 'Researchers observed' not in digest.model_dump_json()  # Summary is selection input only.


def test_commentary_cannot_change_the_technical_baseline_or_quiet_watch(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: vendor commentary must be excluded from comparison history as well as the current lead."""
    with session_factory.begin() as db:
        _report(db, 'Observed phishing findings', 'talos', age=2)
        before = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        _report(db, 'Opinion: phishing next year', 'talos', age=30)
        _report(db, 'Newsletter: current phishing discussion', 'talos', age=3, tlp='AMBER')
        after = services.digest_preview(db, cadence='daily', max_tlp='AMBER', now=NOW)
        assert after.themes == before.themes
        assert after.stories == before.stories
        assert after.tlp == before.tlp == 'CLEAR'
        assert after.continuing_report_count == before.continuing_report_count == 1
        assert after.threat_updates == ()


def test_story_visibility_is_rechecked_without_rewriting_the_edition(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a later story hidden after publication must revoke access to its saved edition."""
    with session_factory.begin() as db:
        for i in range(7):
            _report(db, f'Observed technical finding on product {i}', 'talos', age=0.1 + i / 100)
        edition = digest_editions._publish_window(
            db,
            DigestCalendar('daily'),
            max_tlp='CLEAR',
            now=NOW,
            start=NOW - timedelta(days=1),
            end=NOW,
            scheduled_for=NOW,
        )
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        snapshot = saved.snapshot
        update_id = edition.digest.stories[-1].evidence[0].document_id
        report = db.get(Document, update_id)
        assert report is not None
        report.tlp = 'GREEN'
        db.flush()
        with pytest.raises(LookupError, match='No such digest edition'):
            services.get_digest_edition(db, edition.id, max_tlp='CLEAR')
        assert saved.snapshot == snapshot


def test_private_technical_summary_cannot_supply_a_public_story_angle(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: richer prose must take its behavior only from evidence inside the reader's ceiling."""
    with session_factory.begin() as db:
        public = _report(db, 'Public malware finding', 'talos')
        hidden = _report(
            db,
            'Private access pattern',
            'talos',
            tlp='AMBER',
            summary='Researchers observed attackers guessing SSH passwords for service accounts.',
        )
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        digest = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert digest.source_ids == (public.id,)
        assert 'SSH' not in digest.model_dump_json()
        assert hidden.title not in digest.model_dump_json()
        restricted = services.digest_preview(db, cadence='daily', max_tlp='AMBER', now=NOW)
        assert restricted.tlp == 'AMBER'
        assert any(story.topic == 'Remote sign-in attacks' for story in restricted.stories)
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
