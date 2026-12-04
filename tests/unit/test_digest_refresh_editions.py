"""Two-hour preview and manual publication retain the full daily or weekly evidence window."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.models import AuditEvent, DigestEdition
from insight.schemas import DocumentInput

NOW = datetime(2026, 12, 4, 11, 20, tzinfo=UTC)
SLOT = NOW.replace(hour=10, minute=0)


@pytest.mark.parametrize(('cadence', 'days', 'reports'), [('daily', 1, 1), ('weekly', 7, 2)])
def test_two_hour_preview_and_manual_publish_keep_full_rolling_windows(
    session_factory: sessionmaker[Session],
    cadence: str,
    days: int,
    reports: int,
) -> None:
    """Regression: refreshes keep full reporting windows, including weekly views between Mondays."""
    with session_factory.begin() as db:
        for age in (0.5, 4):
            row, _ = services.ingest(
                db,
                DocumentInput(
                    title=f'Synthetic saved report {age}',
                    body='Observed technical finding.',
                    source_name='Synthetic source',
                    tlp='CLEAR',
                ),
            )
            row.created_at = services.stamp(SLOT - timedelta(days=age))
        db.flush()
        audits = db.scalar(select(func.count()).select_from(AuditEvent))
        preview = services.preview_digest_edition(db, cadence, max_tlp='CLEAR', now=NOW, refresh_minutes=120)
        assert preview.window_end == services.stamp(SLOT)
        assert preview.window_start == services.stamp(SLOT - timedelta(days=days))
        assert preview.report_count == reports
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == audits
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        edition = services.publish_digest_edition(db, cadence, max_tlp='CLEAR', now=NOW, refresh_minutes=120)
        assert edition.digest == preview
        assert (
            services.publish_digest_edition(
                db,
                cadence,
                max_tlp='CLEAR',
                now=NOW + timedelta(minutes=1),
                refresh_minutes=120,
            ).id
            == edition.id
        )


def test_two_hour_manual_publication_cannot_skip_due_collection(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: adding a refresh option must preserve the collection barrier on manual publication."""
    with session_factory.begin() as db:
        services.set_schedule(db, 'cisa-kev', 120, at=SLOT - timedelta(seconds=1), starts_at=SLOT)
        services.set_digest_schedule(
            db, 'weekly', enabled=True, at=SLOT - timedelta(seconds=1), refresh_minutes=120
        )
        with pytest.raises(services.DigestPublicationBlocked):
            services.publish_digest_edition(db, 'weekly', max_tlp='CLEAR', now=NOW, refresh_minutes=120)
        assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
