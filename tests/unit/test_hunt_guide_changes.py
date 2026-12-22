"""Explicit package-attached guide reviews, historical membership, and immutable provenance."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_changes import decode_snapshot
from insight.models import AuditEvent, Document, HuntGuideSnapshot, HuntPackage, Observation
from insight.schemas import TLP, ActorLinkInput, HuntGuideReviewInput, HuntPackageInput, HuntPackageUpdate
from insight.services.hunt_packages import HuntPackageConflict

from .test_threat_guides import accept_all, report


def saved_actor(db: Session, *, tlp: TLP = 'GREEN', now: datetime | None = None) -> tuple[str, str]:
    doc = report(db, 'Guide source', 'T1566.001. former-guide-fixture.net.', tlp=tlp)
    accept_all(db, doc)
    services.link_report(db, 'G1017', ActorLinkInput(document_id=doc.id, tlp=tlp))
    package = services.create_hunt_package_from_guide(db, 'actor', 'G1017', max_tlp='AMBER', now=now)
    return package.id, doc.id


def count(db: Session, model: type[HuntGuideSnapshot] | type[HuntPackage] | type[AuditEvent]) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def review_payload(db: Session, package_id: str, *, now: datetime | None = None) -> HuntGuideReviewInput:
    changes = services.get_hunt_guide_changes(db, package_id, max_tlp='AMBER', now=now)
    assert changes.before is not None
    assert changes.after is not None
    assert changes.before.snapshot_id is not None
    return HuntGuideReviewInput(
        previous_snapshot_id=changes.before.snapshot_id, expected_hash=changes.after.content_hash
    )


def test_only_explicit_writes_capture_and_legacy_packages_have_no_invented_history(db: Session) -> None:
    """Regression: visiting a guide or package must not mint a reviewed historical preimage."""
    services.hunt_guide(db, 'theme', 'ransomware', max_tlp='GREEN')
    legacy = services.create_hunt_package(
        db, HuntPackageInput(title='Legacy', hypothesis='Old plan', tlp='GREEN')
    )
    unavailable = services.get_hunt_guide_changes(db, legacy.id, max_tlp='GREEN')
    assert not unavailable.available
    assert unavailable.before is None
    assert unavailable.item_changes is None
    assert services.get_hunt_package(db, legacy.id, max_tlp='GREEN').guide_items is None
    assert 'cannot be reconstructed' in unavailable.notice
    assert count(db, HuntGuideSnapshot) == 0
    services.set_actor(db, 'analyst')
    package_id, _ = saved_actor(db)
    initial = db.scalars(select(HuntGuideSnapshot)).one()
    assert initial.actor == 'analyst'
    assert initial.revision == 1
    saved_payload = initial.payload
    baseline = (count(db, HuntGuideSnapshot), count(db, AuditEvent))
    changes = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
    assert changes.available
    assert not changes.content_changed
    assert changes.before is not None
    assert changes.after is not None
    comparison = services.compare_hunt_guide_hashes(
        db, package_id, changes.before.content_hash, changes.after.content_hash, max_tlp='GREEN'
    )
    assert comparison.before == comparison.after
    assert (count(db, HuntGuideSnapshot), count(db, AuditEvent)) == baseline
    assert db.get(HuntGuideSnapshot, initial.id).payload == saved_payload  # type: ignore[union-attr]
    assert db.scalar(select(AuditEvent.actor).where(AuditEvent.action == 'hunt.guide.review')) == 'analyst'


def test_visible_rejection_and_supersession_are_historical_removals(db: Session) -> None:
    """Regression: ADR 0034 retained evidence can stop being eligible without becoming inaccessible."""
    package_id, doc_id = saved_actor(db)
    initial = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
    assert initial.before is not None
    observation = db.scalars(select(Observation).where(Observation.document_id == doc_id)).one()
    services.set_observation_status(db, observation.id, 'rejected', max_tlp='GREEN')
    changes = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
    indicators = next(delta for delta in changes.deltas if delta.kind == 'indicators')
    assert len(indicators.removed) == 1
    assert not indicators.added
    assert 'former-guide' in indicators.removed[0].label
    assert 'not active IOC recommendations' in changes.notice
    fresh = report(db, 'New guide source', 'T1059.001. next-guide-fixture.net.', tlp='GREEN')
    accept_all(db, fresh)
    services.link_report(db, 'G1017', ActorLinkInput(document_id=fresh.id, tlp='GREEN'))
    old = db.get(Document, doc_id)
    assert old is not None
    old.is_current = False
    db.flush()
    moved = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
    sources = next(delta for delta in moved.deltas if delta.kind == 'sources')
    assert f'report:{doc_id}' in {item.id for item in sources.removed}
    assert f'report:{fresh.id}' in {item.id for item in sources.added}
    reviewed = services.review_hunt_guide(db, package_id, review_payload(db, package_id), max_tlp='GREEN')
    assert reviewed.revision == 2
    history = services.compare_hunt_guide_hashes(
        db, package_id, initial.before.content_hash, reviewed.content_hash, max_tlp='GREEN'
    )
    assert history.before is not None
    assert history.before.revision == 1
    assert history.after is not None
    assert history.after.revision == 2
    assert any(delta.removed for delta in history.deltas)


def test_same_hash_can_be_reviewed_again_after_expiry_with_newest_hash_selection(db: Session) -> None:
    """Regression: clocks are excluded from R15 hashes, so equal hashes must not collapse explicit reviews."""
    # Keep this review-clock test within one UTC day; R22 age guidance legitimately changes next day.
    when = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    package_id, _ = saved_actor(db, now=when)
    first = db.scalars(select(HuntGuideSnapshot)).one()
    original = first.payload
    later = datetime.fromisoformat(first.valid_until) + timedelta(seconds=1)
    changes = services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN', now=later)
    assert changes.expired
    assert not changes.content_changed
    saved = services.review_hunt_guide(
        db, package_id, review_payload(db, package_id, now=later), max_tlp='GREEN', now=later
    )
    assert saved.revision == 2
    assert saved.content_hash == first.content_hash
    assert saved.created_at != first.created_at
    newest = services.compare_hunt_guide_hashes(
        db, package_id, saved.content_hash, saved.content_hash, max_tlp='GREEN', now=later
    )
    assert newest.before is not None
    assert newest.before.snapshot_id == saved.snapshot_id
    assert newest.after == newest.before
    assert not newest.expired
    assert first.payload == original


def test_stale_hash_and_stale_revision_writes_are_atomic(db: Session) -> None:
    """Regression: evidence movement must not silently become a review the analyst never saw."""
    preview = services.hunt_guide(db, 'theme', 'ransomware', max_tlp='GREEN')
    report(db, 'New ransomware report', 'Ransomware T1486.', tlp='GREEN')
    baseline = (count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent))
    with pytest.raises(HuntPackageConflict, match='changed'):
        services.create_hunt_package_from_guide(
            db, 'theme', 'ransomware', max_tlp='GREEN', expected_hash=preview.content_hash
        )
    assert (count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent)) == baseline
    package_id, _ = saved_actor(db)
    stale = review_payload(db, package_id)
    services.review_hunt_guide(db, package_id, stale, max_tlp='GREEN')
    baseline = (count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent))
    with pytest.raises(HuntPackageConflict, match='Another guide review'):
        services.review_hunt_guide(db, package_id, stale, max_tlp='GREEN')
    assert (count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent)) == baseline


def test_capture_labels_survive_item_removal_and_package_lowering(db: Session) -> None:
    """Regression: lowering a package must not expose immutable old review facts at a lower ceiling."""
    package_id, _ = saved_actor(db, tlp='AMBER')
    view = services.get_hunt_package(db, package_id, max_tlp='AMBER')
    for item in view.items:
        services.remove_hunt_package_item(db, package_id, item.id, max_tlp='AMBER')
    lowered = services.update_hunt_package(
        db,
        package_id,
        HuntPackageUpdate(tlp='GREEN', hypothesis='No label in this new text'),
        max_tlp='AMBER',
    )
    assert lowered.tlp == 'AMBER'
    with pytest.raises(LookupError, match='Saved guide comparison is unavailable'):
        services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')
    services.delete_hunt_package(db, package_id, max_tlp='AMBER')
    assert count(db, HuntGuideSnapshot) == 0


def test_complete_payloads_and_history_cap_are_enforced_before_any_partial_commit(db: Session) -> None:
    package_id, _ = saved_actor(db)
    first = db.scalars(select(HuntGuideSnapshot)).one()
    manifest = decode_snapshot(first.payload, first.payload_sha256)
    assert {'document', 'actor_link', 'observation', 'entity'} <= {d.kind for d in manifest.dependencies}
    for revision in range(2, 33):
        db.add(
            HuntGuideSnapshot(
                package_id=package_id,
                revision=revision,
                content_hash=first.content_hash,
                schema_version=first.schema_version,
                tlp=first.tlp,
                created_at=first.created_at,
                valid_until=first.valid_until,
                payload=first.payload,
                payload_sha256=first.payload_sha256,
                actor='synthetic retained review',
            )
        )
    db.flush()
    payload = review_payload(db, package_id)
    before = count(db, AuditEvent)
    with pytest.raises(HuntPackageConflict, match='32 guide reviews'):
        services.review_hunt_guide(db, package_id, payload, max_tlp='GREEN')
    assert count(db, HuntGuideSnapshot) == 32
    assert count(db, AuditEvent) == before
