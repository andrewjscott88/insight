"""R39 package items inherit historical access, integrity and publication boundaries."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import HuntGuide
from insight.hunt_guide_identity import identify
from insight.models import ActorDocument, AuditEvent, Document, HuntGuideSnapshot, HuntPackage
from insight.schemas import HuntPackageUpdate, McpIdInput
from insight.services import hunt_snapshot_build
from insight.services.hunt_guides import hunt_guide

from .test_hunt_guide_changes import count, review_payload, saved_actor
from .test_sightings import report, sighting


def test_saved_items_use_the_current_package_label_with_a_cached_parent(db: Session) -> None:
    """Regression: the identity map can predate a stricter package label."""
    cached = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='CLEAR')
    db.execute(
        update(HuntPackage)
        .where(HuntPackage.id == cached.id)
        .values(tlp='AMBER')
        .execution_options(synchronize_session=False)
    )
    assert cached.tlp == 'CLEAR'
    with pytest.raises(LookupError, match=r'^No such hunt package$'):
        services.get_hunt_package(db, cached.id, max_tlp='GREEN')
    allowed = services.get_hunt_package(db, cached.id, max_tlp='AMBER')
    assert allowed.guide_items is not None
    assert allowed.tlp == 'AMBER'


def test_original_package_items_recheck_sources_after_a_later_review(db: Session) -> None:
    """Regression: a newer review must never grant access to the first review's saved items."""
    package_id, doc_id = saved_actor(db)
    original = services.get_hunt_package(db, package_id, max_tlp='GREEN')
    assert original.guide_items is not None
    db.execute(update(Document).where(Document.id == doc_id).values(is_current=False))
    services.review_hunt_guide(db, package_id, review_payload(db, package_id), max_tlp='GREEN')
    before = count(db, AuditEvent)
    db.execute(update(Document).where(Document.id == doc_id).values(tlp='AMBER'))
    with pytest.raises(LookupError, match=r'^No such hunt package$'):
        services.get_hunt_package(db, package_id, max_tlp='GREEN')
    allowed = services.get_hunt_package(db, package_id, max_tlp='AMBER')
    assert allowed.tlp == 'AMBER'
    assert allowed.guide_items == original.guide_items
    db.execute(delete(ActorDocument).where(ActorDocument.document_id == doc_id))
    with pytest.raises(LookupError, match=r'^No such hunt package$'):
        services.get_hunt_package(db, package_id, max_tlp='AMBER')
    assert count(db, AuditEvent) == before


def test_package_references_follow_current_access_without_relabelling_on_read(db: Session) -> None:
    """Regression: a copied title or a sighting must never inherit an obsolete label."""
    package_id, doc_id = saved_actor(db)
    package = services.publish_hunt_package(db, package_id, max_tlp='GREEN')
    report(db, 'Known indicator 203.0.113.93.')
    db.execute(update(Document).where(Document.id == doc_id).values(tlp='AMBER'))
    now = datetime.now(UTC)
    low = services.actor_timeline(db, 'G1017', max_tlp='GREEN', now=now)
    high = services.actor_timeline(db, 'G1017', max_tlp='AMBER', now=now)
    assert not any(event.source_ref == package_id for event in low.events)
    assert [event.tlp for event in high.events if event.source_ref == package_id] == ['AMBER']
    assert package.tlp == 'GREEN'
    payload = sighting(value='203.0.113.93', hunt_package_id=package_id)
    with pytest.raises(LookupError, match=r'^No such hunt package$'):
        services.record_sighting(db, payload, max_tlp='GREEN')
    assert services.record_sighting(db, payload, max_tlp='AMBER').tlp == 'AMBER'
    assert services.publish_hunt_package(db, package_id, max_tlp='AMBER').tlp == 'AMBER'
    edit = HuntPackageUpdate(tlp='CLEAR', title='Revised title')
    assert services.update_hunt_package(db, package_id, edit, max_tlp='AMBER').tlp == 'AMBER'


@pytest.mark.parametrize('damage', ['digest', 'hash', 'missing', 'duplicate', 'identity', 'query', 'format'])
def test_corrupt_items_never_return_a_partial_package(db: Session, damage: str) -> None:
    """A well-formed digest does not excuse a malformed plan or a mismatched guide hash."""
    package = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='GREEN')
    row = db.scalars(select(HuntGuideSnapshot)).one()
    data = json.loads(row.payload)
    items = data['guide_items']
    hunt = items['hunts'][0]
    if damage == 'hash':
        items['guide_hash'] = '0' * 64
    elif damage == 'missing':
        del data['guide_items']
    elif damage == 'duplicate':
        items['hunts'].append(hunt)
    elif damage == 'identity':
        hunt['id'] = 'other'
    elif damage == 'query':
        hunt['template_id'] = ''
    elif damage == 'format':
        data['format'] = 'insight-guide-snapshot-1'
    row.payload = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    row.payload_sha256 = '0' * 64 if damage == 'digest' else hashlib.sha256(row.payload.encode()).hexdigest()
    db.flush()
    with pytest.raises(LookupError, match=r'^No such hunt package$'):
        services.get_hunt_package(db, package.id, max_tlp='GREEN')
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.get_hunt_guide_changes(db, package.id, max_tlp='GREEN')


def test_structured_items_do_not_expand_the_mcp_package_tool(db: Session) -> None:
    package = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='GREEN')
    view = services.get_hunt_package(db, package.id, max_tlp='GREEN')
    assert view.guide_items is not None
    query = view.guide_items.hunts[0].queries[0]
    result = services.mcp_read(db, 'get_hunt_package', McpIdInput(id=package.id), max_tlp='GREEN')
    assert 'guide_items' not in result
    assert result['items']
    assert json.dumps(query.text) not in json.dumps(result)


def test_item_text_markings_raise_the_save_floor_and_restrict_comparisons(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: moving guidance out of the hypothesis must preserve the text marking check."""
    original = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='GREEN')
    before = count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent)

    def marked(*args: Any, **kwargs: Any) -> HuntGuide:
        guide = hunt_guide(*args, **kwargs)
        first, *others = guide.hunts
        requirement = replace(first.data_requirements[0], description='TLP:AMBER synthetic requirement')
        changed = replace(first, data_requirements=(requirement,))
        return identify(
            replace(guide, hunts=(changed, *others)),
            attack_release=guide.attack_release,
            build_commit=guide.build_commit,
        )

    monkeypatch.setattr(hunt_snapshot_build, 'hunt_guide', marked)
    with pytest.raises(services.TlpNotPermitted):
        services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='GREEN')
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.get_hunt_guide_changes(db, original.id, max_tlp='GREEN')
    assert (count(db, HuntPackage), count(db, HuntGuideSnapshot), count(db, AuditEvent)) == before
    allowed = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='AMBER')
    assert allowed.tlp == 'AMBER'
    assert 'synthetic requirement' not in allowed.hypothesis
    changes = services.get_hunt_guide_changes(db, original.id, max_tlp='AMBER')
    assert changes.tlp == 'AMBER'
    assert changes.item_changes
    assert changes.item_changes[0].fields == ('requirements',)
