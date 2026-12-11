"""Retain all authorization contributors, including evidence beyond display caps."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import or_, select, tuple_
from sqlalchemy.orm import Session

from ..hunt_guide import HuntGuide
from ..hunt_guide_changes import MAX_GUIDE_DEPENDENCIES, GuideDependency, SourceKind
from ..models import (
    ActorAliasDecision,
    ActorDocument,
    Document,
    DocumentTechnique,
    Entity,
    EntityAssessment,
    ExploitSignal,
    Observation,
    SoftwareDocument,
    ThreatActor,
    ThreatLink,
)
from .actor_reports import ReportRef
from .actors import GroupSubject, analyst_claims, resolve_group
from .campaigns import list_threat_links
from .industry_briefs import _sector_reports
from .techniques import TAGGED
from .threat_guides import SWEEP_KINDS
from .threat_profiles import _candidates
from .tlp import _visible, visible_levels

_Requirement = Literal['visible', 'current', 'accepted', 'not_rejected']


class _Sources:
    def __init__(self) -> None:
        self.items: dict[tuple[SourceKind, str], GuideDependency] = {}

    def add(self, kind: SourceKind, identifier: str, requirement: _Requirement = 'visible') -> None:
        key = kind, identifier
        previous = self.items.get(key)
        priorities = {'visible': 0, 'not_rejected': 1, 'current': 2, 'accepted': 3}
        if previous is None or priorities[requirement] > priorities[previous.requirement]:
            self.items[key] = GuideDependency(kind=kind, id=identifier, requirement=requirement)
        if len(self.items) > MAX_GUIDE_DEPENDENCIES:
            raise ValueError('The guide has too many source dependencies to save a comparison')

    def documents(self, identifiers: Iterable[str], *, current: bool = False) -> None:
        for identifier in identifiers:
            self.add('document', identifier, 'current' if current else 'visible')

    def finish(self) -> tuple[GuideDependency, ...]:
        return tuple(self.items[key] for key in sorted(self.items))


def _claims(db: Session, source: _Sources, guide: HuntGuide, max_tlp: str | None) -> set[str]:
    claims = analyst_claims(
        db,
        max_tlp=max_tlp,
        group_ref=guide.ref if guide.kind == 'actor' else None,
        industry=guide.ref if guide.kind == 'industry' else None,
    )
    groups = {claim.group_ref for claim in claims}
    for claim in claims:
        source.add('claim', claim.id)
        if claim.document_id:
            source.add('document', claim.document_id)
    local = db.scalars(select(ThreatActor.id).where(ThreatActor.id.in_(groups)))
    for identifier in local:
        source.add('actor', identifier)
    return groups


def _aliases(db: Session, source: _Sources, subjects: Iterable[GroupSubject], max_tlp: str | None) -> None:
    # Every approved name contributes its subject's label, including groups beyond the display cap.
    expected: set[tuple[str, str]] = set()
    for subject in subjects:
        if subject.catalog is not None:
            expected.update((subject.catalog.id, alias.candidate_id) for alias in subject.alias_relations)
        if len(expected) > MAX_GUIDE_DEPENDENCIES:
            raise ValueError('The guide has too many source dependencies to save a comparison')
    if not expected:
        return
    rows = db.execute(
        select(ActorAliasDecision.id, ActorAliasDecision.group_ref, ActorAliasDecision.candidate_id).where(
            tuple_(ActorAliasDecision.group_ref, ActorAliasDecision.candidate_id).in_(expected),
            ActorAliasDecision.decision == 'approved',
            ActorAliasDecision.tlp.in_(visible_levels(max_tlp)),
        )
    ).all()
    if {(group, candidate) for _, group, candidate in rows} != expected:
        raise LookupError('Saved guide comparison is unavailable')
    for identifier, _, _ in rows:
        source.add('alias_review', identifier)


def _catalog_links(
    db: Session, source: _Sources, guide: HuntGuide, reports: list[ReportRef], max_tlp: str | None
) -> None:
    link: Any = ActorDocument if guide.kind == 'actor' else SoftwareDocument
    owner = link.group_ref if guide.kind == 'actor' else link.software_id
    kind: SourceKind = 'actor_link' if guide.kind == 'actor' else 'software_link'
    # Catalog link-state includes every matching current association, even beyond the report cap.
    rows = db.execute(
        select(link.id, Document.id)
        .join(Document, Document.id == link.document_id)
        .where(
            owner == guide.ref,
            link.tlp.in_(visible_levels(max_tlp)),
            Document.is_current.is_(True),
            *_visible(max_tlp),
            or_(
                Document.id.in_([report.document_id for report in reports]),
                Document.source_url.in_([item.url for item in guide.catalog_sources]),
            ),
        )
        .limit(MAX_GUIDE_DEPENDENCIES + 1)
    )
    for link_id, document_id in rows:
        source.add(kind, link_id)
        source.add('document', document_id, 'current')


def _industry(db: Session, source: _Sources, guide: HuntGuide, max_tlp: str | None, when: datetime) -> None:
    _claims(db, source, guide, max_tlp)
    candidates, _ = _candidates(db, guide.ref, max_tlp)
    _aliases(db, source, (subject for subject, _, _ in candidates.values()), max_tlp)
    for identifier in db.scalars(select(ThreatActor.id).where(ThreatActor.id.in_(candidates))):
        source.add('actor', identifier)
    selection = _sector_reports(db, guide.ref, tuple(sorted(candidates)), days=30, max_tlp=max_tlp, now=when)
    source.documents(selection.authorization_reports, current=True)
    for identifier in selection.authorization_links:
        source.add('actor_link', identifier)


def _campaign(db: Session, source: _Sources, guide: HuntGuide, max_tlp: str | None) -> None:
    source.add('campaign', guide.ref)
    visible = list_threat_links(db, 'campaign', guide.ref, max_tlp=max_tlp, limit=200)
    columns = {
        'document': ThreatLink.document_id,
        'indicator': ThreatLink.entity_id,
        'technique': ThreatLink.technique_id,
        'software': ThreatLink.software_id,
    }
    for link in visible:
        identifier = db.scalar(
            select(ThreatLink.id).where(
                ThreatLink.campaign_id == guide.ref,
                columns[link.target_kind] == link.target_id,
                ThreatLink.tlp.in_(visible_levels(max_tlp)),
            )
        )
        if identifier is None:
            raise LookupError('Saved guide comparison is unavailable')
        source.add('threat_link', identifier)
        if link.target_kind == 'document':
            source.add('document', link.target_id)
        elif link.target_kind == 'indicator':
            source.add('entity', link.target_id)
            _linked_entity_sources(db, source, link.target_id, max_tlp)


def _linked_entity_sources(db: Session, source: _Sources, entity_id: str, max_tlp: str | None) -> None:
    rows = db.execute(
        select(Observation.id, Document.id)
        .join(Document, Document.id == Observation.document_id)
        .where(
            Observation.entity_id == entity_id,
            *_visible(max_tlp),
        )
        .limit(MAX_GUIDE_DEPENDENCIES + 1)
    )
    for observation_id, document_id in rows:
        source.add('observation', observation_id)
        source.add('document', document_id)


def _flaw_sources(db: Session, source: _Sources, cves: list[str], max_tlp: str | None) -> None:
    if not cves:
        return
    # The CVE context can use exploit signals outside the twenty reports in the rendered guide.
    rows = db.execute(
        select(Document.id, Observation.id, Entity.id, ExploitSignal.id)
        .join(ExploitSignal, ExploitSignal.document_id == Document.id)
        .join(Observation, Observation.document_id == Document.id)
        .join(Entity, Entity.id == Observation.entity_id)
        .where(
            ExploitSignal.cve.in_(cves),
            Entity.value == ExploitSignal.cve,
            Entity.kind == 'cve',
            Observation.review_status != 'rejected',
            Document.is_current.is_(True),
            *_visible(max_tlp),
        )
        .distinct()
        .limit(MAX_GUIDE_DEPENDENCIES + 1)
    ).all()
    if len(rows) > MAX_GUIDE_DEPENDENCIES:
        raise ValueError('The guide has too many source dependencies to save a comparison')
    for document_id, observation_id, entity_id, signal_id in rows:
        source.add('document', document_id, 'current')
        source.add('observation', observation_id, 'not_rejected')
        source.add('entity', entity_id)
        source.add('exploit_signal', signal_id)


def _subject(
    db: Session, source: _Sources, guide: HuntGuide, reports: list[ReportRef], max_tlp: str | None
) -> None:
    cves: list[str] = []
    origins: list[str] = []
    if guide.kind in ('cve', 'exploit'):
        cves = [guide.ref]
        origins = list(db.scalars(select(Entity.id).where(Entity.kind == 'cve', Entity.value == guide.ref)))
    elif guide.kind == 'document':
        cves = list(
            db.scalars(
                select(Entity.value)
                .join(Observation, Observation.entity_id == Entity.id)
                .where(
                    Observation.document_id == guide.ref,
                    Observation.review_status != 'rejected',
                    Entity.kind == 'cve',
                )
                .distinct()
                .order_by(Entity.value)
                .limit(13)
            )
        )
        origins = list(db.scalars(select(Entity.id).where(Entity.kind == 'cve', Entity.value.in_(cves))))
    elif guide.kind == 'indicator':
        origins = [guide.ref]
        source.add('entity', guide.ref)
        value = db.scalar(select(Entity.value).where(Entity.id == guide.ref, Entity.kind == 'cve'))
        cves = [value] if value else []
    # The source observation authorizes origin and report membership even without an exploit signal
    # or an accepted sweep value. The thirteenth document CVE contributes its truncation statement.
    if origins:
        rows = db.execute(
            select(Observation.id, Observation.entity_id)
            .where(
                Observation.entity_id.in_(origins),
                Observation.document_id.in_([report.document_id for report in reports]),
                Observation.review_status != 'rejected',
            )
            .limit(MAX_GUIDE_DEPENDENCIES + 1)
        )
        for observation_id, entity_id in rows:
            source.add('observation', observation_id, 'not_rejected')
            source.add('entity', entity_id)
    _flaw_sources(db, source, cves[:12] if guide.kind == 'document' else cves, max_tlp)


def _observations(db: Session, source: _Sources, reports: list[ReportRef], max_tlp: str | None) -> None:
    # Every accepted candidate is relevant: a verdict can exclude it or affect the 100-item cap.
    rows = db.execute(
        select(Observation.id, Observation.entity_id)
        .join(Entity, Entity.id == Observation.entity_id)
        .join(Document, Document.id == Observation.document_id)
        .where(
            Document.id.in_([item.document_id for item in reports[:20]]),
            Document.is_current.is_(True),
            Observation.review_status == 'accepted',
            Entity.kind.in_(SWEEP_KINDS),
            *_visible(max_tlp),
        )
        .limit(MAX_GUIDE_DEPENDENCIES + 1)
    )
    entities = set()
    for observation_id, entity_id in rows:
        source.add('observation', observation_id, 'accepted')
        source.add('entity', entity_id)
        entities.add(entity_id)
    for identifier in db.scalars(
        select(EntityAssessment.entity_id).where(
            EntityAssessment.entity_id.in_(entities), EntityAssessment.tlp.in_(visible_levels(max_tlp))
        )
    ):
        source.add('assessment', identifier)


def _guide_dependencies(
    db: Session, guide: HuntGuide, reports: list[ReportRef], max_tlp: str | None, when: datetime
) -> tuple[GuideDependency, ...]:
    source = _Sources()
    source.documents((item.document_id for item in reports), current=True)
    if guide.kind in ('actor', 'software'):
        _catalog_links(db, source, guide, reports, max_tlp)
    if guide.kind == 'actor':
        _aliases(db, source, (resolve_group(db, guide.ref, max_tlp=max_tlp),), max_tlp)
        if db.scalar(select(ThreatActor.id).where(ThreatActor.id == guide.ref)):
            source.add('actor', guide.ref)
        _claims(db, source, guide, max_tlp)
    elif guide.kind == 'industry':
        _industry(db, source, guide, max_tlp, when)
    elif guide.kind == 'campaign':
        _campaign(db, source, guide, max_tlp)
    else:
        _subject(db, source, guide, reports, max_tlp)
    tag_reports = reports if guide.kind == 'theme' else reports[:20]
    tags = db.scalars(
        select(DocumentTechnique.id)
        .where(
            DocumentTechnique.document_id.in_([report.document_id for report in tag_reports]),
            DocumentTechnique.status == TAGGED,
        )
        .limit(MAX_GUIDE_DEPENDENCIES + 1)
    )
    for identifier in tags:
        source.add('technique_tag', identifier)
    _observations(db, source, reports, max_tlp)
    return source.finish()
