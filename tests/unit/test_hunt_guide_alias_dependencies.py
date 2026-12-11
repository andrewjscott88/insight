"""Saved reviews retain every alias approval that contributed to an actor or sector guide."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_changes import decode_snapshot
from insight.models import ActorAliasDecision, HuntGuideSnapshot, HuntPackage
from insight.schemas import ActorAliasDecisionInput, ActorInput, ActorLinkInput, HuntGuideReviewInput
from insight.services import hunt_snapshot_sources
from insight.threat_library import library

from .test_hunt_guide_changes import count
from .test_threat_guides import report

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)


def _approval(db: Session) -> tuple[str, str]:
    candidate_id = next(
        review.candidate.id
        for review in services.actor_alias_candidates(db, 'G1045')
        if review.candidate.name == 'RedMike'
    )
    services.record_actor_alias_decision(
        db,
        'G1045',
        candidate_id,
        ActorAliasDecisionInput(
            decision='approved', expected_revision=0, reason='PRIVATE-ALIAS-REVIEW-TEXT', tlp='GREEN'
        ),
        max_tlp='GREEN',
    )
    row = db.scalars(select(ActorAliasDecision)).one()
    return candidate_id, row.id


def _rank_five_other_groups(db: Session) -> tuple[str, ...]:
    """Keep the approved group outside the display cap using real, current sector evidence."""
    groups = tuple(
        sorted(
            group.id
            for group in library().groups_for('telecommunications')
            if group.id != 'G1045'
            and any(claim.source == 'attack' for claim in group.claims_for('telecommunications'))
        )[:5]
    )
    assert len(groups) == 5
    for group_ref in groups:
        doc = report(
            db, f'Recent linked source for {group_ref}', 'Synthetic source for ranking.', tlp='CLEAR'
        )
        doc.created_at = (NOW - timedelta(days=1)).isoformat()
        services.link_report(db, group_ref, ActorLinkInput(document_id=doc.id, tlp='CLEAR'), max_tlp='CLEAR')
    return groups


@pytest.mark.parametrize('subject', ['catalog', 'local', 'industry'])
@pytest.mark.parametrize('change', ['raise', 'delete'])
def test_lost_alias_review_access_blocks_either_historical_operand(
    db: Session, subject: str, change: str
) -> None:
    """Regression: R16 approvals affected captured labels but R40 omitted their access dependencies."""
    candidate_id, decision_id = _approval(db)
    kind, ref = 'actor', 'G1045'
    competing_groups: tuple[str, ...] = ()
    if subject == 'local':
        ref = services.create_actor(
            db, ActorInput(name='Local source-linked actor', attack_group_id='G1045', tlp='CLEAR')
        ).id
    elif subject == 'industry':
        kind, ref = 'industry', 'telecommunications'
        competing_groups = _rank_five_other_groups(db)
    original = services.hunt_guide(db, kind, ref, max_tlp='GREEN', now=NOW)
    assert original.tlp == 'GREEN'
    if subject == 'industry':
        shown = next(
            section for section in original.sections if section.title == 'Groups known to target this sector'
        )
        assert len(shown.lines) == 6  # Five ranked groups and the complete-candidate count.
        assert all(
            any(f'({group_ref}). Rank ' in line for line in shown.lines[:5]) for group_ref in competing_groups
        )
        assert not any('G1045' in line for line in shown.lines)
    package = services.create_hunt_package_from_guide(db, kind, ref, max_tlp='GREEN', now=NOW)
    first = db.scalars(select(HuntGuideSnapshot)).one()
    retained = first.payload, first.payload_sha256, first.tlp
    capture = decode_snapshot(first.payload, first.payload_sha256)
    assert ('alias_review', decision_id) in {(item.kind, item.id) for item in capture.dependencies}
    assert 'PRIVATE-ALIAS-REVIEW-TEXT' not in first.payload

    # Revocation changes current eligibility without destroying the retained review's historical access.
    services.record_actor_alias_decision(
        db,
        'G1045',
        candidate_id,
        ActorAliasDecisionInput(decision='rejected', expected_revision=1, tlp='CLEAR'),
        max_tlp='GREEN',
    )
    current = services.hunt_guide(db, kind, ref, max_tlp='GREEN', now=NOW)
    assert current.tlp == 'CLEAR'
    second = services.review_hunt_guide(
        db,
        package.id,
        HuntGuideReviewInput(previous_snapshot_id=first.id, expected_hash=current.content_hash),
        max_tlp='GREEN',
        now=NOW,
    )
    pairs = ((first.content_hash, second.content_hash), (second.content_hash, first.content_hash))
    for left, right in pairs:
        assert services.compare_hunt_guide_hashes(
            db, package.id, left, right, max_tlp='GREEN', now=NOW
        ).available
    if change == 'delete':
        db.execute(delete(ActorAliasDecision).where(ActorAliasDecision.id == decision_id))
    else:
        services.record_actor_alias_decision(
            db,
            'G1045',
            candidate_id,
            ActorAliasDecisionInput(decision='rejected', expected_revision=2, tlp='AMBER'),
            max_tlp='AMBER',
        )
    for left, right in pairs:
        with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
            services.compare_hunt_guide_hashes(db, package.id, left, right, max_tlp='GREEN', now=NOW)
    readable = services.compare_hunt_guide_hashes(
        db, package.id, second.content_hash, second.content_hash, max_tlp='GREEN', now=NOW
    )
    assert readable.available
    if change == 'raise':
        allowed = services.compare_hunt_guide_hashes(
            db, package.id, first.content_hash, second.content_hash, max_tlp='AMBER', now=NOW
        )
        assert allowed.tlp == 'AMBER'
        assert allowed.before is not None
        assert allowed.before.captured_tlp == 'GREEN'
    db.refresh(first)
    assert (first.payload, first.payload_sha256, first.tlp) == retained


def test_alias_dependency_overflow_refuses_the_complete_capture(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: an alias contributor must not be dropped merely to fit a capture source limit."""
    _approval(db)
    monkeypatch.setattr(hunt_snapshot_sources, 'MAX_GUIDE_DEPENDENCIES', 0)
    with pytest.raises(ValueError, match='too many source dependencies'):
        services.create_hunt_package_from_guide(db, 'actor', 'G1045', max_tlp='GREEN', now=NOW)
    assert count(db, HuntGuideSnapshot) == count(db, HuntPackage) == 0
