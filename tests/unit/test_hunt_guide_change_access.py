"""Current scalar access, complete source dependencies, and fresh ORM reads for saved guides."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_changes import decode_snapshot
from insight.models import (
    ActorDocument,
    Document,
    DocumentTechnique,
    Entity,
    EntityAssessment,
    ExploitSignal,
    HuntGuideSnapshot,
    Observation,
    ThreatActor,
    database,
)
from insight.schemas import ActorInput, ActorLinkInput, AssessmentInput, CampaignInput, ThreatLinkInput
from insight.services import hunt_snapshot_build, hunt_snapshot_sources
from insight.services.hunt_guides import hunt_guide
from insight.services.hunt_packages import HuntPackageConflict

from .test_hunt_guide_changes import count, saved_actor
from .test_threat_guides import accept_all, report


@pytest.mark.parametrize('source', ['document', 'actor_link', 'observation'])
@pytest.mark.parametrize('change', ['raise', 'delete'])
def test_lost_source_access_is_uniform_missing_even_for_equal_hashes(
    db: Session, source: str, change: str
) -> None:
    """Regression: an authorized package and a known content hash must not authorize old private evidence."""
    package_id, doc_id = saved_actor(db)
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    content_hash = snapshot.content_hash
    table: Any = {'document': Document, 'actor_link': ActorDocument, 'observation': Observation}[source]
    column = table.id if source == 'document' else table.document_id
    if change == 'delete':
        if source == 'document':
            services.delete_document(db, doc_id, 'Synthetic retention removal')
        else:
            db.execute(delete(table).where(column == doc_id))
    else:
        # An observation has no independent label: its retained document is its access dependency.
        if source == 'actor_link':
            statement = update(ActorDocument).where(ActorDocument.document_id == doc_id)
        else:
            statement = update(Document).where(Document.id == doc_id)
        db.execute(statement.values(tlp='AMBER'))
    db.flush()
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.compare_hunt_guide_hashes(db, package_id, content_hash, content_hash, max_tlp='GREEN')
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.compare_hunt_guide_hashes(db, 'missing', content_hash, content_hash, max_tlp='GREEN')


def test_sources_beyond_rendered_indicator_and_report_caps_still_authorize(db: Session) -> None:
    """Regression: a late accepted value or report can affect a limit/label without being rendered."""
    doc = report(
        db, 'Many indicators', ' '.join(f'guide-{n:03}-fixture.net' for n in range(101)), tlp='GREEN'
    )
    accept_all(db, doc)
    services.link_report(db, 'G1017', ActorLinkInput(document_id=doc.id, tlp='GREEN'))
    extra_entity = db.scalars(select(Entity).where(Entity.value == 'guide-100-fixture.net')).one()
    services.assess_entity(
        db, extra_entity.id, AssessmentInput(verdict='malicious', reason='Reviewed', tlp='GREEN')
    )
    for number in range(21):
        extra = report(db, f'Extra source {number:02}', f'Context item {number}.', tlp='GREEN')
        services.link_report(db, 'G1017', ActorLinkInput(document_id=extra.id, tlp='GREEN'))
    package = services.create_hunt_package_from_guide(db, 'actor', 'G1017', max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    shown = {member.id.removeprefix('report:') for member in data.members if member.kind == 'sources'}
    retained = {dep.id for dep in data.dependencies if dep.kind == 'document'}
    # The twenty-first report still determines the truncation statement and sharing floor.
    unseen = retained - shown
    assert unseen
    victim = sorted(unseen)[0]
    db.execute(update(Document).where(Document.id == victim).values(tlp='AMBER'))
    with pytest.raises(LookupError):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
        )


@pytest.mark.parametrize('verdict', ['benign', 'malicious'])
def test_excluded_and_unrendered_indicator_verdicts_remain_dependencies(
    db: Session, verdict: Literal['benign', 'malicious']
) -> None:
    """Regression: an exclusion or the hundred-item cap must not discard its label contributor."""
    doc = report(db, 'Many indicators', ' '.join(f'cap-{n:03}-fixture.net' for n in range(101)), tlp='GREEN')
    accept_all(db, doc)
    services.link_report(db, 'G1017', ActorLinkInput(document_id=doc.id, tlp='GREEN'))
    # Equal report times sort these values descending: cap-000 is last when all 101 are eligible.
    entity = db.scalars(select(Entity).where(Entity.value == 'cap-000-fixture.net')).one()
    assessment = services.assess_entity(
        db, entity.id, AssessmentInput(verdict=verdict, reason='Reviewed candidate', tlp='GREEN')
    )
    assert assessment is not None
    package = services.create_hunt_package_from_guide(db, 'actor', 'G1017', max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    assert ('assessment', entity.id) in {(dep.kind, dep.id) for dep in data.dependencies}
    shown_indicators = {member.id for member in data.members if member.kind == 'indicators'}
    assert len(shown_indicators) == 100
    assert entity.id not in shown_indicators
    db.execute(update(EntityAssessment).where(EntityAssessment.entity_id == entity.id).values(tlp='AMBER'))
    with pytest.raises(LookupError):
        services.get_hunt_guide_changes(db, package.id, max_tlp='GREEN')


@pytest.mark.parametrize(
    'field', ['payload', 'payload_sha256', 'content_hash', 'schema_version', 'created_at']
)
def test_corrupt_storage_never_exposes_partial_members(db: Session, field: str) -> None:
    """Regression: malformed or mismatched capture metadata must have the same sanitized result as missing."""
    package_id, _ = saved_actor(db)
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    setattr(snapshot, field, 'invalid' if field != 'created_at' else '2020-01-01T00:00:00+00:00')
    db.flush()
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.get_hunt_guide_changes(db, package_id, max_tlp='GREEN')


def test_complete_dependency_overflow_fails_the_whole_capture(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: source bounds must fail the write rather than silently omit authorization contributors."""
    doc = report(db, 'Several values', 'one.example.net two.example.net three.example.net.', tlp='GREEN')
    accept_all(db, doc)
    monkeypatch.setattr(hunt_snapshot_sources, 'MAX_GUIDE_DEPENDENCIES', 3)
    with pytest.raises(ValueError, match='too many source dependencies'):
        services.create_hunt_package_from_guide(db, 'document', doc.id, max_tlp='GREEN')
    assert count(db, HuntGuideSnapshot) == 0


@pytest.mark.parametrize('change', ['title', 'description', 'tlp'])
def test_second_session_changes_cannot_hide_behind_cached_orm_sources(
    database_url: str, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Regression: scalar TLP checks did not refresh Session.get() titles/descriptions during capture."""
    engine, sessions = database(database_url)
    try:
        with sessions.begin() as db:
            actor = services.create_actor(db, ActorInput(name='Local guide actor', tlp='GREEN'))
            doc = report(db, 'Original guide title', 'T1059.001.', tlp='GREEN')
            services.link_report(db, actor.id, ActorLinkInput(document_id=doc.id, tlp='GREEN'))
            actor_id, doc_id = actor.id, doc.id
        original = hunt_guide
        injected = False

        def guide(db: Session, *args: Any, **kwargs: Any) -> Any:
            nonlocal injected
            result = original(db, *args, **kwargs)
            if not injected:
                injected = True
                # Commit through another real Session after the first materialized its ORM objects.
                with sessions.begin() as writer:
                    if change == 'description':
                        writer.execute(
                            update(ThreatActor)
                            .where(ThreatActor.id == actor_id)
                            .values(description='A concurrent analyst edit changes this guide.')
                        )
                    else:
                        writer.execute(
                            update(Document)
                            .where(Document.id == doc_id)
                            .values(
                                **(
                                    {'title': 'Changed guide title'}
                                    if change == 'title'
                                    else {'tlp': 'AMBER'}
                                )
                            )
                        )
            return result

        monkeypatch.setattr(hunt_snapshot_build, 'hunt_guide', guide)
        with sessions() as db:
            # Strong references keep both identity-map entries alive for the whole capture.
            cached_doc, cached_actor = db.get(Document, doc_id), db.get(ThreatActor, actor_id)
            assert cached_doc is not None
            assert cached_actor is not None
            expected = (LookupError, HuntPackageConflict) if change == 'tlp' else HuntPackageConflict
            with pytest.raises(expected):
                hunt_snapshot_build._build_capture(
                    db, 'actor', actor_id, max_tlp='GREEN', when=datetime.now(UTC)
                )
            assert injected
            assert count(db, HuntGuideSnapshot) == 0
    finally:
        engine.dispose()


@pytest.mark.parametrize('kind', ['cve', 'document', 'indicator'])
def test_non_sweep_subject_mentions_are_retained_without_exploit_signals(db: Session, kind: str) -> None:
    """Regression: a candidate CVE had no source observation without a sweep IOC or exploit signal."""
    doc = report(db, 'A flaw to review', 'CVE-2026-12345 affects a product.', tlp='GREEN')
    entity = db.scalars(select(Entity).where(Entity.value == 'CVE-2026-12345')).one()
    observation = db.scalars(select(Observation).where(Observation.entity_id == entity.id)).one()
    ref = {'cve': entity.value, 'document': doc.id, 'indicator': entity.id}[kind]
    package = services.create_hunt_package_from_guide(db, kind, ref, max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    assert {('entity', entity.id), ('observation', observation.id)} <= {
        (dependency.kind, dependency.id) for dependency in data.dependencies
    }
    services.set_observation_status(db, observation.id, 'rejected', max_tlp='GREEN')
    # A retained visible rejection is historical membership even if the live subject becomes ineligible.
    compared = services.compare_hunt_guide_hashes(
        db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
    )
    assert compared.available
    db.delete(observation)
    db.flush()
    with pytest.raises(LookupError, match=r'^Saved guide comparison is unavailable$'):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
        )


@pytest.mark.parametrize('state', ['rejected', 'superseded'])
def test_campaign_indicator_links_capture_their_historical_label_contributors(
    db: Session, state: str
) -> None:
    """Regression: campaign links accept retained observations that current-only source collection omitted."""
    doc = report(db, 'Retained campaign source', 'historical-campaign.example.net.', tlp='AMBER')
    observation = db.scalars(select(Observation).where(Observation.document_id == doc.id)).one()
    if state == 'rejected':
        services.set_observation_status(db, observation.id, 'rejected', max_tlp='AMBER')
    else:
        doc.is_current = False
    campaign = services.create_campaign(db, CampaignInput(name='Campaign history', tlp='GREEN'))
    services.link_threat(
        db,
        'campaign',
        campaign.id,
        ThreatLinkInput(target_kind='indicator', target_id=observation.entity_id, tlp='GREEN'),
        max_tlp='AMBER',
    )
    package = services.create_hunt_package_from_guide(db, 'campaign', campaign.id, max_tlp='AMBER')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    assert ('document', doc.id) in {(dependency.kind, dependency.id) for dependency in data.dependencies}
    db.execute(update(Document).where(Document.id == doc.id).values(tlp='RED'))
    with pytest.raises(LookupError):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='AMBER'
        )
    result = services.compare_hunt_guide_hashes(db, package.id, data.content_hash, data.content_hash)
    assert result.tlp == 'RED'
    assert result.before is not None
    assert result.before.captured_tlp == 'AMBER'


def test_join_multiplication_cannot_silently_truncate_exploit_dependencies(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a bounded join could omit relation IDs while unique dependencies stayed under cap."""
    cve = 'CVE-2026-12345'
    doc = report(db, 'Repeated flaw mentions', ' '.join([cve] * 6), tlp='GREEN')
    entity = db.scalars(select(Entity).where(Entity.value == cve)).one()
    db.execute(delete(Observation).where(Observation.document_id == doc.id))
    for number in range(6):
        db.add(
            Observation(
                document_id=doc.id,
                entity_id=entity.id,
                evidence=cve,
                start_offset=number * 20,
                end_offset=number * 20 + len(cve),
            )
        )
    for signal in ('poc', 'metasploit', 'exploit-db'):
        db.add(ExploitSignal(document_id=doc.id, cve=cve, signal=signal))
    db.flush()
    monkeypatch.setattr(hunt_snapshot_sources, 'MAX_GUIDE_DEPENDENCIES', 11)
    with pytest.raises(ValueError, match='too many source dependencies'):
        services.create_hunt_package_from_guide(db, 'cve', cve, max_tlp='GREEN')
    assert count(db, HuntGuideSnapshot) == 0


def test_theme_overflow_selector_tag_removal_is_historical_but_deletion_denies(db: Session) -> None:
    """Regression: the twenty-first tag-only report still contributes the theme truncation statement."""
    old = report(db, 'Other report', 'An analyst chose its technique.', tlp='GREEN')
    old.created_at = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    services.tag_technique(db, old.id, 'T1486', max_tlp='GREEN')
    for number in range(20):
        report(db, f'Recent ransomware {number}', f'Ransomware context {number}.', tlp='GREEN')
    package = services.create_hunt_package_from_guide(db, 'theme', 'ransomware', max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    tag = db.scalars(select(DocumentTechnique).where(DocumentTechnique.document_id == old.id)).one()
    assert f'report:{old.id}' not in {member.id for member in data.members}
    assert ('technique_tag', tag.id) in {(dependency.kind, dependency.id) for dependency in data.dependencies}
    services.untag_technique(db, old.id, 'T1486', max_tlp='GREEN')
    assert services.compare_hunt_guide_hashes(
        db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
    ).available
    db.delete(tag)
    db.flush()
    with pytest.raises(LookupError):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
        )


def test_exploit_signal_deletion_is_not_reconstructed_from_a_readable_report(db: Session) -> None:
    """Regression: a report surviving did not establish that a captured exploit relation still existed."""
    doc = report(db, 'Flaw advisory', 'CVE-2026-12345 has a public proof of concept.', tlp='GREEN')
    package = services.create_hunt_package_from_guide(db, 'cve', 'CVE-2026-12345', max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    signals = list(db.scalars(select(ExploitSignal).where(ExploitSignal.document_id == doc.id)))
    assert signals
    assert {('exploit_signal', row.id) for row in signals} <= {
        (dependency.kind, dependency.id) for dependency in data.dependencies
    }
    db.execute(delete(ExploitSignal).where(ExploitSignal.document_id == doc.id))
    with pytest.raises(LookupError):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
        )


def test_sector_match_beyond_the_hundred_retained_reports_is_still_authorized(db: Session) -> None:
    """Regression: sector count/label contributors beyond retained report display cannot become untracked."""
    older = report(db, 'Older hospital source', 'Healthcare sector context.', tlp='GREEN')
    older.created_at = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    for number in range(100):
        report(db, f'Hospital context {number}', f'Healthcare report {number}.', tlp='GREEN')
    package = services.create_hunt_package_from_guide(db, 'industry', 'healthcare', max_tlp='GREEN')
    snapshot = db.scalars(select(HuntGuideSnapshot)).one()
    data = decode_snapshot(snapshot.payload, snapshot.payload_sha256)
    assert f'report:{older.id}' not in {member.id for member in data.members}
    assert ('document', older.id) in {(dependency.kind, dependency.id) for dependency in data.dependencies}
    db.execute(update(Document).where(Document.id == older.id).values(tlp='AMBER'))
    with pytest.raises(LookupError):
        services.compare_hunt_guide_hashes(
            db, package.id, data.content_hash, data.content_hash, max_tlp='GREEN'
        )
