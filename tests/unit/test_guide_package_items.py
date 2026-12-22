"""Saved plan items retain the reviewed facts even when templates and package notes change."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_changes import decode_snapshot, guide_item_changes
from insight.hunt_guide_identity import identify
from insight.models import AuditEvent, HuntGuideSnapshot, HuntPackage, HuntPackageItem
from insight.schemas import HuntGuideReviewInput, HuntPackageUpdate
from insight.services import hunt_guide_packages, hunt_snapshot_build
from insight.services.hunt_packages import HuntPackageConflict

from .test_hunt_guide_changes import count

NOW = datetime(2026, 12, 21, 12, tzinfo=UTC)


def test_original_typed_guides_without_stored_items_are_never_reconstructed(db: Session) -> None:
    """Regression: before R39 even a version 2 guide kept only member digests in its version 1 snapshot."""
    saved = services.create_hunt_package_from_guide(db, 'actor', 'G0046', max_tlp='CLEAR', now=NOW)
    row = db.scalars(select(HuntGuideSnapshot)).one()
    # Model the prior storage format without changing the actual guide version, hash or review facts.
    previous = json.loads(row.payload)
    del previous['guide_items']
    previous['format'] = 'insight-guide-snapshot-1'
    payload = json.dumps(previous, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    row.payload = payload
    row.payload_sha256 = hashlib.sha256(payload.encode()).hexdigest()
    db.flush()
    assert row.schema_version == 'insight-hunt-guide-2'
    assert services.get_hunt_package(db, saved.id, max_tlp='CLEAR').guide_items is None
    live = services.get_hunt_guide_changes(db, saved.id, max_tlp='CLEAR', now=NOW)
    assert not live.content_changed
    assert live.item_changes is None
    reviewed = services.review_hunt_guide(
        db,
        saved.id,
        HuntGuideReviewInput(previous_snapshot_id=row.id, expected_hash=row.content_hash),
        max_tlp='CLEAR',
        now=NOW,
    )
    assert reviewed.revision == 2
    assert reviewed.content_hash == row.content_hash
    assert services.get_hunt_guide_changes(db, saved.id, max_tlp='CLEAR', now=NOW).item_changes == ()
    assert services.get_hunt_package(db, saved.id, max_tlp='CLEAR').guide_items is None
    db.refresh(row)
    assert row.payload == payload


def test_saved_queries_are_private_to_the_plan_and_not_exported_in_stix_or_audits(db: Session) -> None:
    saved = services.create_hunt_package_from_guide(db, 'actor', 'G0046', max_tlp='CLEAR', now=NOW)
    view = services.get_hunt_package(db, saved.id, max_tlp='CLEAR')
    assert view.guide_items is not None
    event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt_package.from_guide')).one()
    details = json.loads(event.detail)
    assert details['guide_hash'] == view.guide_items.guide_hash
    assert details['hunts'] == len(view.guide_items.hunts)
    assert details['items'] == len(view.items)
    bundle = services.export_hunt_package(db, saved.id, max_tlp='CLEAR')
    grouping = next(obj for obj in bundle['objects'] if obj['type'] == 'grouping')
    assert grouping['description'] == view.hypothesis
    queries = [query.text for item in view.guide_items.hunts for query in item.queries]
    assert queries
    audit_details = ' '.join(db.scalars(select(AuditEvent.detail)))
    exported = json.dumps(bundle)
    for query in queries:
        assert json.dumps(query) not in exported
        assert json.dumps(query) not in audit_details


def test_review_replays_complete_item_changes_without_replacing_the_original_plan(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a changed query or data requirement used to produce only an opaque member digest."""
    guide = services.hunt_guide(db, 'actor', 'G0046', max_tlp='CLEAR', now=NOW)
    package = services.create_hunt_package_from_guide(
        db, 'actor', 'G0046', max_tlp='CLEAR', expected_hash=guide.content_hash, now=NOW
    )
    initial = services.get_hunt_package(db, package.id, max_tlp='CLEAR')
    original = initial.guide_items
    assert original is not None
    assert original.guide_hash == guide.content_hash
    first, second, *remaining = guide.hunts
    query = replace(first.detections[0], text='Synthetic revision\n  with preserved spacing')
    requirement = replace(second.data_requirements[0], description='Review the revised synthetic data.')
    revision = identify(
        replace(
            guide,
            hunts=(
                replace(first, detections=(query, *first.detections[1:])),
                replace(second, data_requirements=(requirement, *second.data_requirements[1:])),
                *remaining,
            ),
        ),
        attack_release=guide.attack_release,
        build_commit=guide.build_commit,
    )
    assert revision.content_hash != guide.content_hash
    with monkeypatch.context() as patch:
        patch.setattr(hunt_snapshot_build, 'hunt_guide', lambda *args, **kwargs: revision)
        current = services.get_hunt_guide_changes(db, package.id, max_tlp='CLEAR', now=NOW)
        assert current.before is not None
        assert current.before.snapshot_id is not None
        assert current.item_changes is not None
        by_id = {change.hunt_id: change for change in current.item_changes}
        assert set(by_id) == {first.id, second.id}
        changed_query, changed_requirement = by_id[first.id], by_id[second.id]
        assert changed_query.fields == ('queries',)
        assert changed_query.before == original.hunts[0]
        assert changed_query.after is not None
        assert changed_query.after.queries == revision.hunts[0].detections
        assert changed_requirement.fields == ('requirements',)
        assert changed_requirement.before == original.hunts[1]
        assert changed_requirement.after is not None
        assert changed_requirement.after.requirements == revision.hunts[1].data_requirements
        payload = HuntGuideReviewInput(
            previous_snapshot_id=current.before.snapshot_id, expected_hash=revision.content_hash
        )
        saved = services.review_hunt_guide(db, package.id, payload, max_tlp='CLEAR', now=NOW)
        assert saved.revision == 2
        assert services.get_hunt_guide_changes(db, package.id, max_tlp='CLEAR', now=NOW).item_changes == ()
        with pytest.raises(HuntPackageConflict):
            services.review_hunt_guide(db, package.id, payload, max_tlp='CLEAR', now=NOW)

    # The live guide no longer has the revised facts. Historical comparison must replay the saved values.
    services.update_hunt_package(
        db, package.id, HuntPackageUpdate(hypothesis='Analyst notes only.'), max_tlp='CLEAR'
    )
    db.flush()
    db.expire_all()
    reread = services.get_hunt_package(db, package.id, max_tlp='CLEAR')
    assert reread.guide_items == original
    assert reread.items == initial.items
    assert reread.hypothesis == 'Analyst notes only.'
    assert count(db, HuntGuideSnapshot) == 2
    history = services.compare_hunt_guide_hashes(
        db, package.id, guide.content_hash, revision.content_hash, max_tlp='CLEAR', now=NOW
    )
    assert history.item_changes == current.item_changes
    reverse = services.compare_hunt_guide_hashes(
        db, package.id, revision.content_hash, guide.content_hash, max_tlp='CLEAR', now=NOW
    )
    assert reverse.item_changes is not None
    assert {change.hunt_id for change in reverse.item_changes} == set(by_id)
    for change in reverse.item_changes:
        forward = by_id[change.hunt_id]
        assert (change.fields, change.before, change.after) == (forward.fields, forward.after, forward.before)


def test_item_diffs_use_stable_hunt_ids_for_reordering_additions_and_removals(db: Session) -> None:
    saved = services.create_hunt_package_from_guide(db, 'actor', 'G0046', max_tlp='CLEAR', now=NOW)
    original = services.get_hunt_package(db, saved.id, max_tlp='CLEAR').guide_items
    assert original is not None
    first, second, *others = original.hunts
    reordered = replace(original, hunts=(second, first, *others))
    assert guide_item_changes(original, reordered) == ()
    different = replace(second, title='Revised title', template_id='synthetic-template')
    added = replace(first, id='synthetic-addition')
    changes = guide_item_changes(original, replace(original, hunts=(different, added, *others)))
    assert changes is not None
    assert [change.hunt_id for change in changes] == sorted([first.id, second.id, added.id])
    by_id = {change.hunt_id: change for change in changes}
    assert by_id[first.id].before == first
    assert by_id[first.id].after is None
    assert by_id[added.id].before is None
    assert by_id[added.id].after == added
    assert set(by_id[second.id].fields) == {'title', 'template_id'}


def test_late_failure_rolls_back_the_original_plan_evidence_and_audits(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: failure after the capture must leave no partial package or saved query."""
    audits = count(db, AuditEvent)

    def fail_after_capture(*args: Any, **kwargs: Any) -> None:
        row = db.scalars(select(HuntGuideSnapshot)).one()
        saved = decode_snapshot(row.payload, row.payload_sha256).guide_items
        assert saved is not None
        assert any(item.queries for item in saved.hunts)
        assert db.scalar(select(func.count()).select_from(HuntPackageItem))
        raise RuntimeError('Synthetic package audit failure')

    monkeypatch.setattr(hunt_guide_packages, 'audit', fail_after_capture)
    with pytest.raises(RuntimeError, match='Synthetic package audit failure'):
        services.create_hunt_package_from_guide(db, 'actor', 'G0046', max_tlp='CLEAR', now=NOW)
    assert count(db, HuntPackage) == count(db, HuntGuideSnapshot) == 0
    assert db.scalar(select(func.count()).select_from(HuntPackageItem)) == 0
    assert count(db, AuditEvent) == audits
