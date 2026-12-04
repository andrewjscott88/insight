"""Public digest publication, immutable archives, and source visibility after publication."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.models import AuditEvent, DigestEdition, Document
from insight.schemas import DocumentInput
from insight.services import digest_editions

T0 = datetime(2026, 12, 2, tzinfo=UTC)


def _report(db: Session, title: str, *, tlp: str = 'CLEAR', age: int = 6) -> Document:
    row, _ = services.ingest(
        db,
        DocumentInput(
            title=title,
            body=(
                'The private body must not appear in a public edition. '
                'Researchers observed phishing and credential theft in this campaign.'
            ),
            source_name='Fixture publisher',
            source_url='https://blog.talosintelligence.com/' + title.lower().replace(' ', '-'),
            tlp=tlp,
        ),
        ref=services.SourceRef('talos', title),
    )
    row.created_at = services.stamp(T0 - timedelta(hours=age))
    db.flush()
    return row


def test_preview_reads_without_writes_and_publishing_is_clear_only(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        public = _report(db, 'Public phishing report')
        _report(db, 'Restricted secret report', tlp='AMBER')
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        digest = services.preview_digest_edition(db, 'daily', max_tlp='RED', now=T0)
        assert digest.tlp == 'CLEAR'
        assert digest.source_ids == (public.id,)
        assert digest.report_count == 1
        assert 'Restricted secret' not in digest.model_dump_json()
        assert 'private body' not in digest.model_dump_json()
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert not db.new
        assert not db.dirty
        services.set_actor(db, 'user:publisher')
        edition = services.publish_digest_edition(db, 'daily', max_tlp='RED', now=T0)
        assert edition.digest == digest
        assert edition.window_end == services.stamp(T0)
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == 'digest.publish'))
        assert event is not None
        assert event.actor == 'user:publisher'
        assert event.object_id == edition.id


def test_same_window_keeps_original_snapshot_and_id(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        _report(db, 'First phishing report')
        first = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        _report(db, 'Late imported report', age=2)
        second = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0 + timedelta(hours=3))
        assert second == first
        assert services.get_digest_edition(db, first.id, max_tlp='CLEAR') == first
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 1
        assert (
            db.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(
                    AuditEvent.action == 'digest.publish',
                )
            )
            == 1
        )


def _enable_midnight_collection(db: Session) -> None:
    before = T0 - timedelta(seconds=1)
    services.set_schedule(db, 'cisa-kev', 1440, at=before, starts_at=T0)
    services.set_digest_schedule(db, 'daily', enabled=True, at=before)


def test_manual_publish_cannot_race_the_due_calendar_before_its_first_tick(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a manual click at midnight must not publish before the collector has even queued."""
    with session_factory.begin() as db:
        _enable_midnight_collection(db)
        with pytest.raises(services.DigestPublicationBlocked, match='still in progress'):
            services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


@pytest.mark.parametrize('state', ['waiting', 'failed', 'cancelled'])
def test_manual_publish_cannot_bypass_unfinished_collection(
    session_factory: sessionmaker[Session],
    state: str,
) -> None:
    """Regression: the manual publish button must preserve the collection dependency and its failures."""
    with session_factory.begin() as db:
        _enable_midnight_collection(db)
        services.prepare_digest_collections(db, at=T0)
        services.enqueue_due_schedules(db, at=T0)
        assert services.enqueue_due_digest_schedules(db, at=T0) == []
        if state == 'failed':
            job = services.claim_job(db, at=T0, kinds=(services.SOURCE_SYNC,))
            assert job is not None
            job.max_attempts = 1
            services.finish_job(
                db, job.id, ok=False, message='Fixture failure', at=T0 + timedelta(seconds=30)
            )
            services.enqueue_due_digest_schedules(db, at=T0 + timedelta(seconds=31))
        elif state == 'cancelled':
            services.set_digest_schedule(db, 'daily', enabled=False, at=T0 + timedelta(seconds=30))
        with pytest.raises(services.DigestPublicationBlocked):
            services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0 + timedelta(minutes=1))
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0


def test_manual_retry_returns_the_completed_collection_snapshot_without_backdating(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: post-midnight collected reports belong in the edition, whose manual retry is immutable."""
    with session_factory.begin() as db:
        _enable_midnight_collection(db)
        services.prepare_digest_collections(db, at=T0)
        services.enqueue_due_schedules(db, at=T0)
        services.enqueue_due_digest_schedules(db, at=T0)
        job = services.claim_job(db, at=T0, kinds=(services.SOURCE_SYNC,))
        assert job is not None
        report = _report(db, 'Phishing collected after midnight')
        collected_at = services.stamp(T0 + timedelta(seconds=10))
        report.created_at = collected_at
        services.finish_job(db, job.id, ok=True, message='Collected', at=T0 + timedelta(seconds=30))
        finished = T0 + timedelta(seconds=31)
        queued = services.enqueue_due_digest_schedules(db, at=finished)
        assert len(queued) == 1
        with pytest.raises(services.DigestPublicationBlocked):
            services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=finished)
        services.execute_digest_job(db, queued[0].key, at=finished)
        original = services.list_digest_editions(db, cadence='daily', max_tlp='CLEAR')[0]
        assert original.digest.report_count == 1
        assert original.window_end == services.stamp(finished)
        assert report.created_at == collected_at
        again = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0 + timedelta(hours=1))
        assert again == original
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 1


@pytest.mark.parametrize('change', ['restricted', 'deleted'])
def test_archive_hides_when_a_baseline_reference_is_no_longer_visible(
    session_factory: sessionmaker[Session],
    change: str,
) -> None:
    """Regression: archived totals and trends must not retain a newly private or deleted source."""
    with session_factory.begin() as db:
        _report(db, 'Current phishing report')
        baseline = _report(db, 'Previous phishing report', age=48)
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        assert baseline.id in edition.digest.source_ids
        snapshot = db.get(DigestEdition, edition.id)
        assert snapshot is not None
        original = snapshot.snapshot
        if change == 'restricted':
            baseline.tlp = 'GREEN'
        else:
            db.execute(delete(Document).where(Document.id == baseline.id))
        db.flush()
        for reader in ('CLEAR', 'RED', None):
            with pytest.raises(LookupError, match='No such digest edition'):
                services.get_digest_edition(db, edition.id, max_tlp=reader)
            assert services.list_digest_editions(db, max_tlp=reader) == []
        assert snapshot.snapshot == original
        assert snapshot.status == 'published'


def test_restricted_current_revision_hides_an_old_public_snapshot(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: an old CLEAR revision must not bypass the current source item's stricter label."""
    with session_factory.begin() as db:
        old, _ = services.ingest(
            db,
            DocumentInput(
                title='First phishing report',
                body='First revision.',
                source_name='Fixture',
                tlp='CLEAR',
            ),
            ref=services.SourceRef('cisa-kev', 'fixture-item'),
        )
        old.created_at = services.stamp(T0 - timedelta(hours=2))
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        services.ingest(
            db,
            DocumentInput(
                title='Second phishing report',
                body='New revision.',
                source_name='Fixture',
                tlp='GREEN',
            ),
            ref=services.SourceRef('cisa-kev', 'fixture-item'),
        )
        with pytest.raises(LookupError):
            services.get_digest_edition(db, edition.id, max_tlp='RED')


def test_withdrawal_is_audited_and_never_replaces_snapshot(session_factory: sessionmaker[Session]) -> None:
    with session_factory.begin() as db:
        edition = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        row = db.get(DigestEdition, edition.id)
        assert row is not None
        original = row.snapshot
        services.set_actor(db, 'user:editor')
        with pytest.raises(ValueError, match='withdrawal reason'):
            services.withdraw_digest_edition(db, edition.id, max_tlp='CLEAR', reason=' ')
        services.withdraw_digest_edition(db, edition.id, max_tlp='CLEAR', reason='Source correction needed')
        assert row.status == 'withdrawn'
        assert row.snapshot == original
        assert services.list_digest_editions(db, max_tlp='CLEAR') == []
        with pytest.raises(LookupError):
            services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == 'digest.withdraw'))
        assert event is not None
        assert event.actor == 'user:editor'


def test_archive_order_pagination_and_corrupt_snapshot_fail_closed(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        daily = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        latest = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0 + timedelta(days=1))
        services.publish_digest_edition(db, 'weekly', max_tlp='CLEAR', now=T0)
        assert [v.id for v in services.list_digest_editions(db, max_tlp='CLEAR', cadence='daily')] == [
            latest.id,
            daily.id,
        ]
        assert services.list_digest_editions(db, max_tlp='CLEAR', cadence='daily', limit=1, offset=1) == [
            daily
        ]
        row = db.get(DigestEdition, latest.id)
        assert row is not None
        row.snapshot = '{}'
        db.flush()
        page = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily', limit=1)
        assert page.items == ()
        assert page.next_offset == 1
        assert services.digest_archive_page(
            db,
            max_tlp='CLEAR',
            cadence='daily',
            limit=1,
            offset=page.next_offset,
        ).items == (daily,)
        with pytest.raises(LookupError):
            services.get_digest_edition(db, 'missing', max_tlp='CLEAR')
        for limit, offset in [(0, 0), (101, 0), (1, -1), (1, 10001)]:
            with pytest.raises(ValueError, match='page size'):
                services.list_digest_editions(db, max_tlp='CLEAR', limit=limit, offset=offset)


def test_archive_pages_bound_hidden_candidates_and_can_continue(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: a long run of hidden editions must not make a public page scan the whole archive."""
    with session_factory.begin() as db:
        oldest = services.publish_digest_edition(db, 'daily', max_tlp='CLEAR', now=T0)
        public = db.get(DigestEdition, oldest.id)
        assert public is not None
        for number in range(1, 201):
            end = T0 + timedelta(days=number)
            # Corrupt/hidden snapshots exercise the same fail-closed page path as changed source labels.
            db.add(
                DigestEdition(
                    cadence='daily',
                    window_start=services.stamp(end - timedelta(days=1)),
                    window_end=services.stamp(end),
                    published_at=services.stamp(end),
                    timezone='America/New_York',
                    local_time='07:00',
                    status='published',
                    snapshot='{}',
                    actor='fixture',
                )
            )
        db.flush()
        seen: list[str] = []
        original = digest_editions._view

        def counted(db: Session, row: DigestEdition, max_tlp: str | None) -> services.DigestEditionView:
            seen.append(row.id)
            return original(db, row, max_tlp)

        monkeypatch.setattr(digest_editions, '_view', counted)
        first = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily', limit=20)
        assert first.items == ()
        assert first.next_offset == 20
        assert len(seen) == 20
        mixed = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily', limit=20, offset=190)
        assert mixed.items == (oldest,)
        assert mixed.next_offset is None
        assert len(seen) == 31


def test_archive_stops_at_its_supported_offset_boundary(session_factory: sessionmaker[Session]) -> None:
    """Regression: the final supported page must not return a continuation offset that it rejects."""
    with session_factory.begin() as db:
        db.execute(
            insert(DigestEdition),
            [
                {
                    'cadence': 'daily',
                    'window_start': services.stamp(T0 - timedelta(days=1)),
                    'window_end': services.stamp(T0 + timedelta(seconds=number)),
                    'published_at': services.stamp(T0),
                    'timezone': 'UTC',
                    'local_time': '07:00',
                    'status': 'published',
                    'snapshot': '{}',
                    'actor': 'fixture',
                }
                for number in range(10003)
            ],
        )
        page = services.digest_archive_page(db, max_tlp='CLEAR', limit=2, offset=10000)
        assert page.items == ()
        assert page.next_offset is None
