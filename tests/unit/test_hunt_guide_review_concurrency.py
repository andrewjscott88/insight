"""Guide review writers serialize on the package; the expected snapshot remains an optimistic precondition."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_changes import GuideDependency
from insight.models import AuditEvent, Document, HuntGuideSnapshot, database
from insight.services import hunt_guide_changes
from insight.services.hunt_packages import HuntPackageConflict
from insight.services.hunt_snapshot_access import _authorize_dependencies

from .test_hunt_guide_changes import count, review_payload, saved_actor


def test_two_real_sessions_cannot_review_the_same_previous_capture(database_url: str) -> None:
    """Regression: equal hashes do not make concurrent acknowledgements of a revision interchangeable."""
    engine, sessions = database(database_url)
    try:
        with sessions.begin() as db:
            package_id, _ = saved_actor(db)
            payload = review_payload(db, package_id)
        barrier = Barrier(2)

        def review() -> str:
            barrier.wait(timeout=10)
            try:
                with sessions.begin() as db:
                    services.review_hunt_guide(db, package_id, payload, max_tlp='GREEN')
                return 'saved'
            except HuntPackageConflict:
                return 'conflict'

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(review) for _ in range(2)]
            assert sorted(future.result(timeout=30) for future in futures) == ['conflict', 'saved']
        with sessions() as db:
            assert sorted(db.scalars(select(HuntGuideSnapshot.revision))) == [1, 2]
            events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.guide.review')))
            assert len(events) == 2
    finally:
        engine.dispose()


def test_a_late_source_raise_cannot_commit_a_lower_capture_label(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the final source check used to discard its raised TLP for an unrestricted writer."""
    package_id, doc_id = saved_actor(db)
    before = count(db, HuntGuideSnapshot)
    payload = review_payload(db, package_id)
    original = _authorize_dependencies

    def raising_check(
        session: Session, dependencies: tuple[GuideDependency, ...], max_tlp: str | None
    ) -> str:
        # The actual row exists before this last authorization check; change real database state,
        # rather than mocking an insert result or an authorization result.
        if count(session, HuntGuideSnapshot) > before:
            session.execute(update(Document).where(Document.id == doc_id).values(tlp='AMBER'))
        return original(session, dependencies, max_tlp)

    monkeypatch.setattr(hunt_guide_changes, '_authorize_dependencies', raising_check)
    with pytest.raises(HuntPackageConflict, match='source label changed'):
        services.review_hunt_guide(db, package_id, payload, now=datetime.now(UTC))
    assert count(db, HuntGuideSnapshot) == before
