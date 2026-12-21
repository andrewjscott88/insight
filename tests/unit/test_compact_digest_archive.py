"""Compact archive pages group visible editions without replacing the underlying snapshots."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from insight import services
from insight.models import DigestEdition
from insight.schemas import DocumentInput
from insight.services import digest_editions

NEW_YEAR = datetime(2027, 1, 1, tzinfo=UTC)


def _publish(db: Session, cadence: str, hours: int) -> services.DigestEditionView:
    return services.publish_digest_edition(
        db, cadence, max_tlp='CLEAR', now=NEW_YEAR + timedelta(hours=hours), refresh_minutes=120
    )


def test_daily_pages_use_the_scheduled_day_and_skip_its_remaining_refreshes(db: Session) -> None:
    """Regression: the next page must not repeat the last day of the previous page."""
    oldest = _publish(db, 'daily', -26)
    earlier = _publish(db, 'daily', -4)
    delayed = _publish(db, 'daily', 0)
    legacy = _publish(db, 'daily', 2)
    _publish(db, 'weekly', 4)
    # The December 31 collection finished after midnight. Older installations lack slot metadata.
    delayed_row = db.get(DigestEdition, delayed.id)
    legacy_row = db.get(DigestEdition, legacy.id)
    assert delayed_row is not None
    assert legacy_row is not None
    delayed_row.scheduled_for = services.stamp(NEW_YEAR - timedelta(hours=2))
    legacy_row.scheduled_for = None
    db.flush()

    first = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily', compact=True, limit=2)
    assert [item.id for item in first.items] == [legacy.id, delayed.id]
    assert first.next_offset == 3
    last = services.digest_archive_page(
        db, max_tlp='CLEAR', cadence='daily', compact=True, limit=2, offset=first.next_offset
    )
    assert last.items == (oldest,)
    assert last.next_offset is None
    raw = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily')
    assert [item.id for item in raw.items] == [legacy.id, delayed.id, earlier.id, oldest.id]
    assert services.get_digest_edition(db, earlier.id, max_tlp='CLEAR') == earlier


def test_weekly_groups_start_on_monday_even_across_new_year(db: Session) -> None:
    previous = _publish(db, 'weekly', -98)  # Sunday, December 27 at 22:00 UTC
    _publish(db, 'weekly', -96)  # Monday, December 28
    sunday = _publish(db, 'weekly', 70)  # Sunday, January 3 at 22:00 UTC
    monday = _publish(db, 'weekly', 72)
    page = services.digest_archive_page(db, max_tlp='CLEAR', cadence='weekly', compact=True)
    assert page.items == (monday, sunday, previous)
    assert page.next_offset is None


def test_hidden_and_corrupt_editions_consume_checks_without_claiming_the_day(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    fallback = _publish(db, 'daily', 0)
    report, _ = services.ingest(
        db, DocumentInput(title='Public', source_name='Fixture', body='Technical update.', tlp='CLEAR')
    )
    report.created_at = services.stamp(NEW_YEAR + timedelta(hours=1))
    hidden = _publish(db, 'daily', 2)
    assert report.id in hidden.digest.source_ids
    corrupt = _publish(db, 'daily', 4)
    withdrawn = _publish(db, 'daily', 6)
    services.withdraw_digest_edition(db, withdrawn.id, max_tlp='CLEAR', reason='Correction')
    row = db.get(DigestEdition, corrupt.id)
    assert row is not None
    row.snapshot = '{}'
    report.tlp = 'AMBER'
    db.flush()

    checked: list[str] = []
    original = digest_editions._view

    def counted(db: Session, row: DigestEdition, max_tlp: str | None) -> services.DigestEditionView:
        checked.append(row.id)
        return original(db, row, max_tlp)

    monkeypatch.setattr(digest_editions, '_view', counted)
    first = services.digest_archive_page(db, max_tlp='CLEAR', cadence='daily', compact=True, limit=2)
    assert first.items == ()
    assert first.next_offset == 2
    assert checked == [corrupt.id, hidden.id]
    last = services.digest_archive_page(
        db, max_tlp='CLEAR', cadence='daily', compact=True, limit=2, offset=first.next_offset
    )
    assert last.items == (fallback,)
    assert last.next_offset is None
    assert checked == [corrupt.id, hidden.id, fallback.id]
    with pytest.raises(LookupError):
        services.get_digest_edition(db, hidden.id, max_tlp='CLEAR')


def test_damaged_slot_does_not_break_the_calendar(db: Session) -> None:
    """Regression: malformed legacy timestamp text must not break a public archive page."""
    if db.get_bind().dialect.name != 'sqlite':
        pytest.skip('PostgreSQL enforces timestamp types on write.')
    previous = _publish(db, 'daily', -24)
    broken = _publish(db, 'daily', -2)
    latest = _publish(db, 'daily', 0)
    row = db.get(DigestEdition, broken.id)
    assert row is not None
    row.scheduled_for = '2026-12-31Tbroken'
    db.flush()
    assert services.list_digest_editions(db, max_tlp='CLEAR', cadence='daily', compact=True) == [
        latest,
        previous,
    ]
