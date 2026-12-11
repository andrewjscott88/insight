"""Fresh capture readers share writes without owning or invalidating the caller's Session."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import inspect, select

from insight import services
from insight.models import Campaign, Document, database
from insight.schemas import CampaignInput
from insight.services import hunt_snapshot_build

from .test_hunt_guide_changes import saved_actor


def test_capture_preserves_unrelated_loaded_objects_and_reads_pending_edits(database_url: str) -> None:
    """Regression: expiring the owner made unrelated retained objects unusable after its Session closed."""
    engine, sessions = database(database_url)
    try:
        with sessions.begin() as db:
            campaign_id = services.create_campaign(
                db, CampaignInput(name='Unrelated retained campaign', tlp='GREEN')
            ).id
            package_id, document_id = saved_actor(db)
        with sessions() as db:
            campaign = db.get(Campaign, campaign_id)
            document = db.get(Document, document_id)
            assert campaign is not None
            assert document is not None
            owner = db.get_transaction()
            with db.begin_nested() as savepoint:
                document.title = 'Caller pending source title'
                changes = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
                assert changes.content_changed
                sources = next(delta for delta in changes.deltas if delta.kind == 'sources')
                assert 'Caller pending source title' in {member.label for member in sources.added}
                assert db.get_transaction() is owner
                assert owner is not None
                assert owner.is_active
                assert db.get_nested_transaction() is savepoint
                assert savepoint.is_active
                assert not inspect(campaign).expired_attributes
                assert db.get(Campaign, campaign_id) is campaign
            db.commit()
        # The factory promises expire_on_commit=False; capture must preserve that caller contract.
        assert campaign.id == campaign_id
        assert campaign.name == 'Unrelated retained campaign'
        assert document.title == 'Caller pending source title'
        with sessions() as db:
            assert db.scalar(select(Document.title).where(Document.id == document_id)) == document.title
    finally:
        engine.dispose()


def test_capture_reader_exception_does_not_rollback_or_commit_owner_writes(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: closing a fresh child Session must not own the caller's transaction, even on failure."""
    engine, sessions = database(database_url)
    try:
        with sessions.begin() as db:
            _, document_id = saved_actor(db)

        def fail_members(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError('Synthetic capture failure')

        monkeypatch.setattr(hunt_snapshot_build, '_members', fail_members)
        with sessions() as db:
            document = db.get(Document, document_id)
            assert document is not None
            original_title = document.title
            document.title = 'Caller owns this uncommitted edit'
            owner = db.get_transaction()
            with pytest.raises(RuntimeError, match='Synthetic capture failure'):
                hunt_snapshot_build._build_capture(
                    db, 'actor', 'G1017', max_tlp='GREEN', when=datetime.now(UTC)
                )
            assert db.get_transaction() is owner
            assert owner is not None
            assert owner.is_active
            assert db.scalar(select(Document.title).where(Document.id == document_id)) == document.title
            db.rollback()
        with sessions() as db:
            assert db.scalar(select(Document.title).where(Document.id == document_id)) == original_title
    finally:
        engine.dispose()
