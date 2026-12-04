"""Digest insertion, audit and caller work form one transaction on both supported databases."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_calendar import DigestCalendar
from insight.digest_types import Digest
from insight.models import AuditEvent, DigestEdition, database
from insight.services import digest_editions

NOW = datetime(2026, 12, 4, 16, tzinfo=UTC)


def _publish(db: Session, cadence: str) -> services.DigestEditionView:
    return services.publish_digest_edition(db, cadence, max_tlp='CLEAR', now=NOW, refresh_minutes=120)


def _counts(db: Session) -> tuple[int, int]:
    return (
        db.scalar(select(func.count()).select_from(DigestEdition)) or 0,
        db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == 'digest.publish'))
        or 0,
    )


@pytest.mark.parametrize('count', [1, 2])
def test_outer_failure_rolls_back_editions_and_publication_audits(
    session_factory: sessionmaker[Session], count: int
) -> None:
    """Regression: releasing SQLite's first savepoint committed an edition before its caller committed."""

    def publish_then_fail() -> None:
        with session_factory.begin() as db:
            for cadence in ('daily', 'weekly')[:count]:
                _publish(db, cadence)
            raise RuntimeError('Synthetic caller failure')

    with pytest.raises(RuntimeError, match='Synthetic caller failure'):
        publish_then_fail()
    with session_factory() as db:
        assert _counts(db) == (0, 0)


def test_second_composition_failure_rolls_back_the_first_edition(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a failed weekly composition must not leave its paired daily publication behind."""
    preview = services.digest_preview

    def fail_weekly(*args: Any, **kwargs: Any) -> Digest:
        if kwargs['cadence'] == 'weekly':
            raise ValueError('Synthetic weekly failure')
        return preview(*args, **kwargs)

    monkeypatch.setattr(digest_editions, 'digest_preview', fail_weekly)

    def publish_pair() -> None:
        with session_factory.begin() as db:
            _publish(db, 'daily')
            _publish(db, 'weekly')

    with pytest.raises(ValueError, match='Synthetic weekly failure'):
        publish_pair()
    with session_factory() as db:
        assert _counts(db) == (0, 0)


def test_success_commits_exactly_one_audit_per_edition_and_retry_keeps_snapshots(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        services.set_actor(db, 'user:publisher')
        editions = [_publish(db, cadence) for cadence in ('daily', 'weekly')]
    with session_factory.begin() as db:
        for edition in editions:
            assert _publish(db, edition.cadence) == edition
        assert _counts(db) == (2, 2)
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'digest.publish')))
        assert {event.object_id for event in events} == {edition.id for edition in editions}
        assert {event.actor for event in events} == {'user:publisher'}


def test_different_logical_slot_cannot_reuse_an_identical_actual_window(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: the slot conflict handler must not suppress the distinct actual-window constraint."""
    calendar = DigestCalendar('daily', refresh_minutes=120)
    end = NOW + timedelta(seconds=5)
    with session_factory.begin() as db:
        original = digest_editions._publish_window(
            db, calendar, max_tlp='CLEAR', now=end, start=end - timedelta(days=1), end=end, scheduled_for=NOW
        )
    with pytest.raises(IntegrityError), session_factory.begin() as db:
        digest_editions._publish_window(
            db,
            calendar,
            max_tlp='CLEAR',
            now=NOW + timedelta(hours=2),
            start=end - timedelta(days=1),
            end=end,
            scheduled_for=NOW + timedelta(hours=2),
        )
    with session_factory() as db:
        assert _counts(db) == (1, 1)
        assert services.get_digest_edition(db, original.id, max_tlp='CLEAR') == original


def test_parallel_same_slot_publishers_share_one_snapshot_and_audit(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: two sessions which both miss the first lookup must not duplicate or fail publication."""
    engine, sessions = database(database_url, migrate=False)
    both_composed = Barrier(2)
    preview = services.digest_preview

    def pause_before_insert(*args: Any, **kwargs: Any) -> Digest:
        digest = preview(*args, **kwargs)
        both_composed.wait(timeout=10)
        return digest

    def publish() -> services.DigestEditionView:
        with sessions.begin() as db:
            return _publish(db, 'daily')

    monkeypatch.setattr(digest_editions, 'digest_preview', pause_before_insert)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.submit(publish), pool.submit(publish)
            assert first.result(timeout=15) == second.result(timeout=15)
        with sessions() as db:
            assert _counts(db) == (1, 1)
    finally:
        engine.dispose()
