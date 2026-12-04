"""Full-period digest inputs preserve date meaning, continuing context and archive visibility."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.models import DigestEdition, Document, Enrichment, KEVRecord
from insight.schemas import DocumentInput
from insight.services import digest_editions, digests

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)
CVE = 'CVE-2026-19999'


def _report(
    db: Session,
    title: str,
    age: int,
    *,
    body: str = 'Phishing.',
    tlp: str = 'CLEAR',
    source: str = 'talos',
    external: str | None = None,
) -> Document:
    row, _ = services.ingest(
        db,
        DocumentInput(
            title=title,
            body=(body + '\nResearchers observed phishing and credential theft in this campaign.')
            if source == 'talos'
            else body,
            source_name='Synthetic publisher',
            source_url='https://blog.talosintelligence.com/' + title.lower().replace(' ', '-')
            if source == 'talos'
            else '',
            tlp=tlp,
        ),
        ref=services.SourceRef(source, external or title),
    )
    row.created_at = services.stamp(NOW - timedelta(days=age))
    db.flush()
    return row


def _publish(db: Session, end: datetime) -> digest_editions.DigestEditionView:
    return digest_editions._publish_window(
        db,
        DigestCalendar('daily'),
        max_tlp='CLEAR',
        now=end,
        start=end - timedelta(days=1),
        end=end,
        scheduled_for=end,
    )


@pytest.mark.parametrize('change', ['restricted', 'withdrawn', 'corrupt'])
def test_hidden_previous_edition_cannot_leak_a_change_count_or_cutoff(
    session_factory: sessionmaker[Session], change: str
) -> None:
    """Regression: a hidden prior edition must not disclose its timing through a public delta."""
    with session_factory.begin() as db:
        prior = _report(db, 'Prior phishing report', 1)
        edition = _publish(db, NOW - timedelta(hours=2))
        saved = db.get(DigestEdition, edition.id)
        assert saved is not None
        original = saved.snapshot
        if change == 'restricted':
            prior.tlp = 'GREEN'
        elif change == 'withdrawn':
            services.withdraw_digest_edition(db, edition.id, max_tlp='CLEAR', reason='Synthetic correction')
        else:
            saved.snapshot = '{}'
        current = _report(db, 'New public phishing report', 0)
        current.created_at = services.stamp(NOW - timedelta(minutes=30))
        result = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert result.since_last_at is None
        assert result.since_last_count is None
        if change != 'corrupt':
            assert saved.snapshot == original


def test_since_last_count_covers_the_whole_visible_interval_and_keeps_contributors(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a ten-day publication gap must not silently turn the delta into a one-day count."""
    with session_factory.begin() as db:
        previous = _publish(db, NOW - timedelta(days=10))
        older = _report(db, 'Older newly collected phishing', 9)
        recent = _report(db, 'Recent phishing', 0)
        recent.created_at = services.stamp(NOW - timedelta(hours=1))
        result = _publish(db, NOW)
        assert result.digest.report_count == 1
        assert result.digest.since_last_at == previous.window_end
        assert result.digest.since_last_count == 2
        assert older.id in result.digest.source_ids
        older.tlp = 'AMBER'
        with pytest.raises(LookupError):
            services.get_digest_edition(db, result.id, max_tlp='CLEAR')


def test_daily_watch_gathers_seven_days_and_rechecks_context_visibility(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a quiet day dropped the six-day-old CVE and its current cached score."""
    with session_factory.begin() as db:
        continuing = _report(db, 'Continuing phishing evidence', 6, body='Phishing ' + CVE)
        _report(db, 'Hidden CVE context', 5, body='CVE-2026-18888', tlp='AMBER')
        db.add(
            Enrichment(
                cve=CVE,
                provider='epss',
                payload=json.dumps(
                    {
                        'data': [
                            {'cve': CVE, 'epss': '0.11', 'percentile': '0.9', 'date': NOW.date().isoformat()}
                        ]
                    }
                ),
                fetched_at=services.stamp(NOW - timedelta(hours=1)),
            )
        )
        data = digests._gather(db, NOW - timedelta(days=1), NOW, 'CLEAR')
        assert data.mentions == {CVE: {continuing.id}}
        assert CVE in data.scores
        edition = _publish(db, NOW)
        assert edition.digest.report_count == 0
        assert edition.digest.continuing_report_count == 1
        assert continuing.id in edition.digest.source_ids
        assert edition.digest.vulnerabilities.current_scores == 1
        continuing.tlp = 'GREEN'
        with pytest.raises(LookupError):
            services.get_digest_edition(db, edition.id, max_tlp='CLEAR')


def test_known_date_candidates_include_older_receipts_and_reject_future_catalog_changes(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a trusted date entering the period must not be lost behind the receipt-time floor."""
    with session_factory.begin() as db:
        csaf = _report(
            db, 'Dated old receipt', 50, body='Released 2026-12-03.\nPhishing.', source='cisa-csaf'
        )
        kev = _report(db, 'Catalog old receipt', 50, source='cisa-kev', external=CVE)
        hidden = _report(
            db, 'Hidden dated receipt', 50, body='Released 2026-12-03.', source='cisa-csaf', tlp='AMBER'
        )
        db.add(
            KEVRecord(
                cve=CVE,
                vendor='Synthetic',
                product='Gateway',
                date_added='2026-12-03',
                due_date='',
                required_action='',
                changed_at=services.stamp(NOW - timedelta(hours=1)),
            )
        )
        data = digests._gather(db, NOW - timedelta(days=1), NOW, 'CLEAR')
        assert {doc.id for doc in data.documents} == {csaf.id, kev.id}
        assert hidden.id not in data.labels
        result = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert result.report_count == 2
        record = db.scalars(select(KEVRecord)).one()
        record.changed_at = services.stamp(NOW + timedelta(seconds=1))
        data = digests._gather(db, NOW - timedelta(days=1), NOW, 'CLEAR')
        assert {doc.id for doc in data.documents} == {csaf.id}
        assert not data.kev


def test_generic_date_text_is_unknown_and_truncated_delta_is_not_presented_as_complete(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    with session_factory.begin() as db:
        _publish(db, NOW - timedelta(days=2))
        for i in range(4):
            doc = _report(db, f'Unknown date {i}', 0, body='Released 2020-01-01.\nPhishing.')
            doc.created_at = services.stamp(NOW - timedelta(hours=1, minutes=i))
        data = digests._gather(db, NOW - timedelta(days=1), NOW, 'CLEAR')
        assert all(not doc.published and not doc.body for doc in data.documents)
        monkeypatch.setattr(digests, '_REPORT_CAP', 3)
        result = services.digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert result.truncated
        assert result.since_last_count is None
