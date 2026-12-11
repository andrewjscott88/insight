"""Approval, revocation, source identity, concurrency and TLP govern candidate matching."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from threading import Barrier

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import services, threat_library
from insight.models import ActorAliasDecision, ActorDocument, AuditEvent, database
from insight.schemas import ActorAliasDecisionInput, ActorInput, DocumentInput
from insight.threat_guide import compose, guide_json
from insight.threat_guide_markdown import to_markdown


def _candidate(db: Session, ref: str = 'G1045', name: str = 'RedMike') -> str:
    return next(
        row.candidate.id for row in services.actor_alias_candidates(db, ref) if row.candidate.name == name
    )


def test_pending_approval_rejection_and_idempotency_keep_group_identities_separate(db: Session) -> None:
    candidate = _candidate(db)
    doc, _ = services.ingest(
        db,
        DocumentInput(
            title='Synthetic name mention',
            body='RedMike was mentioned.',
            source_name='Synthetic alias review fixture',
            tlp='CLEAR',
        ),
    )
    before = services.resolve_group(db, 'G1045')
    assert 'RedMike' not in before.names
    assert services.search_catalog_groups(db, 'RedMike') == []
    assert services.find_mentions(db, {'G1045': before.names})[0]['G1045'] == []
    payload = ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='GREEN')
    first = services.record_actor_alias_decision(db, 'G1045', candidate, payload, max_tlp='GREEN')
    assert first.revision == 1
    subject = services.resolve_group(db, 'G1045', max_tlp='GREEN')
    assert subject.tlp == 'GREEN'
    assert 'RedMike' in subject.names
    assert 'RedMike' not in subject.aliases
    assert subject.alias_relations[0].relation == 'partial-overlap'
    assert [item.ref for item in services.search_catalog_groups(db, 'RedMike', max_tlp='GREEN')] == ['G1045']
    assert services.find_mentions(db, {'G1045': subject.names})[0]['G1045'][0].document_id == doc.id
    assert db.scalar(select(ActorDocument)) is None
    assert not threat_library.library().search('RedMike')
    again = services.record_actor_alias_decision(
        db, 'G1045', candidate, payload.model_copy(update={'expected_revision': 1}), max_tlp='GREEN'
    )
    assert again == first
    rejected = services.record_actor_alias_decision(
        db,
        'G1045',
        candidate,
        ActorAliasDecisionInput(decision='rejected', expected_revision=1, tlp='CLEAR'),
    )
    assert rejected.revision == 2
    assert rejected.tlp == 'GREEN'
    assert 'RedMike' not in services.resolve_group(db, 'G1045').names
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'actor.alias.review')))
    assert len(events) == 2


def test_partial_overlap_keeps_both_existing_groups_and_labels_every_derived_profile(db: Session) -> None:
    candidate = _candidate(db, 'G1042', 'APT41')
    services.record_actor_alias_decision(
        db, 'G1042', candidate, ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='AMBER')
    )
    matched = services.search_catalog_groups(db, 'APT41')
    assert {'G1042', 'G0096'} <= {subject.ref for subject in matched}
    assert 'G1042' not in {
        subject.ref for subject in services.search_catalog_groups(db, 'APT41', max_tlp='GREEN')
    }
    assert 'APT41' not in services.resolve_group(db, 'G1042').aliases
    assert len(threat_library.library().groups) == 178
    services.record_actor_alias_decision(
        db,
        'G1045',
        _candidate(db),
        ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='AMBER'),
    )
    industry = 'telecommunications'
    now = datetime.now(UTC)
    assert services.industry_profile(db, industry, now=now).tlp == 'AMBER'
    assert services.industry_profile(db, industry, now=now, max_tlp='GREEN').tlp == 'CLEAR'


def test_hidden_review_is_indistinguishable_from_pending_and_cannot_be_replaced(db: Session) -> None:
    candidate = _candidate(db)
    before = services.actor_alias_candidates(db, 'G1045', max_tlp='GREEN')
    services.record_actor_alias_decision(
        db,
        'G1045',
        candidate,
        ActorAliasDecisionInput(decision='approved', expected_revision=0, reason='PRIVATE NOTE', tlp='AMBER'),
    )
    assert services.actor_alias_candidates(db, 'G1045', max_tlp='GREEN') == before
    assert 'RedMike' not in services.resolve_group(db, 'G1045', max_tlp='GREEN').names
    with pytest.raises(LookupError, match='not found'):
        services.record_actor_alias_decision(
            db,
            'G1045',
            candidate,
            ActorAliasDecisionInput(decision='rejected', expected_revision=0, tlp='GREEN'),
            max_tlp='GREEN',
        )
    fresh = _candidate(db, 'G1051', 'Spearwing')
    with pytest.raises(services.TlpNotPermitted):
        services.record_actor_alias_decision(
            db,
            'G1051',
            fresh,
            ActorAliasDecisionInput(decision='approved', expected_revision=0, reason='TLP:RED', tlp='CLEAR'),
            max_tlp='GREEN',
        )


def test_stale_decisions_and_source_candidates_do_not_transfer_approval(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = _candidate(db)
    payload = ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='CLEAR')
    services.record_actor_alias_decision(db, 'G1045', candidate, payload)
    with pytest.raises(services.AliasDecisionConflict):
        services.record_actor_alias_decision(db, 'G1045', candidate, payload)
    lib = threat_library.library()
    group = lib.groups['G1045']
    replacement = replace(group, alias_candidates=())
    monkeypatch.setitem(lib.groups, group.id, replacement)
    assert services.approved_actor_aliases(db, group.id) == ()
    assert 'RedMike' not in services.resolve_group(db, group.id).names
    with pytest.raises(LookupError):
        services.record_actor_alias_decision(db, group.id, candidate, payload)
    assert db.scalar(select(ActorAliasDecision)) is not None


def test_same_cluster_aliases_and_overlap_provenance_reach_the_actor_guide(db: Session) -> None:
    candidate = _candidate(db, 'G1051', 'Spearwing')
    services.record_actor_alias_decision(
        db, 'G1051', candidate, ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='GREEN')
    )
    actor = services.create_actor(db, ActorInput(name='Own Medusa', attack_group_id='G1051', tlp='CLEAR'))
    assert 'Spearwing' in services.resolve_group(db, actor.id, max_tlp='GREEN').names
    guide = compose(
        services.guide_data(db, 'G1051', max_tlp='GREEN', now=datetime.now(UTC)), threat_library.library()
    )
    assert 'Spearwing' in guide_json(guide)['group']['aliases']
    assert guide_json(guide)['group']['alias_relations'][0]['relation'] == 'same-cluster'
    assert guide.tlp == 'GREEN'
    assert 'Approved name match: Spearwing (same cluster; TLP:GREEN)' in to_markdown(guide)


@pytest.mark.parametrize('existing', [False, True])
def test_concurrent_reviews_have_one_winner_and_never_overwrite_an_unseen_revision(
    database_url: str, existing: bool
) -> None:
    engine, sessions = database(database_url)
    try:
        with sessions.begin() as db:
            candidate = _candidate(db)
            if existing:
                services.record_actor_alias_decision(
                    db,
                    'G1045',
                    candidate,
                    ActorAliasDecisionInput(decision='approved', expected_revision=0, tlp='CLEAR'),
                )
        start = Barrier(2)

        def write(choice: str) -> str:
            start.wait(timeout=10)
            try:
                with sessions.begin() as db:
                    services.record_actor_alias_decision(
                        db,
                        'G1045',
                        candidate,
                        ActorAliasDecisionInput.model_validate(
                            {
                                'decision': choice,
                                'expected_revision': int(existing),
                                'reason': choice,
                                'tlp': 'CLEAR',
                            }
                        ),
                    )
                return 'saved'
            except services.AliasDecisionConflict:
                return 'conflict'

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(write, choice) for choice in ('approved', 'rejected')]
            assert sorted(future.result(timeout=30) for future in futures) == ['conflict', 'saved']
        with sessions() as db:
            rows = list(db.scalars(select(ActorAliasDecision)))
            assert len(rows) == 1
            assert rows[0].revision == 1 + int(existing)
            events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == 'actor.alias.review')))
            assert len(events) == 1 + int(existing)
    finally:
        engine.dispose()
