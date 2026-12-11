"""Explicit, source-bound and TLP-filtered alias review decisions (ADR 0076)."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..actor_alias_candidates import AliasCandidate, AliasCitation, AliasRelation
from ..models import ActorAliasDecision, now, uid
from ..schemas import ActorAliasDecisionInput, most_restrictive, tlp_markings
from ..threat_library import Group, library
from .audit import DEFAULT_ACTOR, audit
from .tlp import TlpNotPermitted, tlp_permitted, visible_levels


class AliasDecisionConflict(ValueError):
    """The analyst reviewed an earlier decision; refresh before writing again."""


@dataclass(frozen=True, slots=True)
class AliasCandidateReview:
    candidate: AliasCandidate
    decision: str = 'pending'
    revision: int = 0
    tlp: str = 'CLEAR'
    reason: str = ''
    reviewed_by: str = ''
    reviewed_at: str = ''


@dataclass(frozen=True, slots=True)
class AliasApproval:
    candidate_id: str
    name: str
    relation: AliasRelation
    evidence: str
    sources: tuple[AliasCitation, ...]
    tlp: str
    reviewed_by: str
    reviewed_at: str


def _group(ref: str) -> Group:
    group = library().group(ref)
    if group is None:
        raise LookupError('Catalog group not found')
    return group


def _review(candidate: AliasCandidate, row: ActorAliasDecision | None) -> AliasCandidateReview:
    if row is None:
        return AliasCandidateReview(candidate)
    return AliasCandidateReview(
        candidate, row.decision, row.revision, row.tlp, row.reason, row.actor, row.created_at
    )


def actor_alias_candidates(
    db: Session, ref: str, *, max_tlp: str | None = None
) -> tuple[AliasCandidateReview, ...]:
    """Public candidates with only the caller-visible reviews. Hidden reviews look like no review."""
    group = _group(ref)
    if not group.alias_candidates:
        return ()
    rows = db.scalars(
        select(ActorAliasDecision)
        .where(
            ActorAliasDecision.group_ref == group.id,
            ActorAliasDecision.tlp.in_(visible_levels(max_tlp)),
        )
        .execution_options(populate_existing=True)
    )
    by_candidate = {row.candidate_id: row for row in rows}
    return tuple(_review(candidate, by_candidate.get(candidate.id)) for candidate in group.alias_candidates)


def approved_actor_aliases(db: Session, ref: str, *, max_tlp: str | None = None) -> tuple[AliasApproval, ...]:
    """Only current candidates with an explicit visible approval may participate in name matching."""
    return tuple(
        AliasApproval(
            row.candidate.id,
            row.candidate.name,
            row.candidate.relation,
            row.candidate.evidence,
            row.candidate.sources,
            row.tlp,
            row.reviewed_by,
            row.reviewed_at,
        )
        for row in actor_alias_candidates(db, ref, max_tlp=max_tlp)
        if row.decision == 'approved'
    )


def record_actor_alias_decision(
    db: Session,
    ref: str,
    candidate_id: str,
    payload: ActorAliasDecisionInput,
    *,
    max_tlp: str | None = None,
) -> AliasCandidateReview:
    """Approve or reject one exact sourced candidate, with sticky labels and optimistic concurrency."""
    group = _group(ref)
    candidate = next((item for item in group.alias_candidates if item.id == candidate_id), None)
    if candidate is None:
        raise LookupError('Alias candidate not found')
    row = db.scalar(
        select(ActorAliasDecision)
        .where(ActorAliasDecision.group_ref == group.id, ActorAliasDecision.candidate_id == candidate_id)
        .execution_options(populate_existing=True)
    )
    if row is not None and max_tlp is not None and not tlp_permitted(row.tlp, max_tlp):
        raise LookupError('Alias candidate not found')
    revision = row.revision if row is not None else 0
    if payload.expected_revision != revision:
        raise AliasDecisionConflict('This review changed. Refresh it before saving.')
    label = most_restrictive(payload.tlp, row.tlp if row else 'CLEAR', *tlp_markings(payload.reason))
    if max_tlp is not None and not tlp_permitted(label, max_tlp):
        raise TlpNotPermitted('The alias review is above your sharing limit.')
    reason = payload.reason.strip()
    if row is not None and (row.decision, row.reason, row.tlp) == (payload.decision, reason, label):
        return _review(candidate, row)
    values = {
        'decision': payload.decision,
        'reason': reason,
        'tlp': label,
        'created_at': now(),
        'actor': str(db.info.get('actor', DEFAULT_ACTOR)),
        'revision': revision + 1,
    }
    if row is None:
        insert = sqlite_insert if db.get_bind().dialect.name == 'sqlite' else pg_insert
        statement = (
            insert(ActorAliasDecision)
            .values(id=uid(), group_ref=group.id, candidate_id=candidate_id, **values)
            .on_conflict_do_nothing()
            .returning(ActorAliasDecision.id)
        )
        saved_id = db.scalar(statement)
    else:
        saved_id = db.scalar(
            update(ActorAliasDecision)
            .where(ActorAliasDecision.id == row.id, ActorAliasDecision.revision == revision)
            .values(**values)
            .returning(ActorAliasDecision.id)
        )
    if saved_id is None:
        # A concurrent winner may have raised the label since our first read.
        visible_id = db.scalar(
            select(ActorAliasDecision.id).where(
                ActorAliasDecision.group_ref == group.id,
                ActorAliasDecision.candidate_id == candidate_id,
                ActorAliasDecision.tlp.in_(visible_levels(max_tlp)),
            )
        )
        if visible_id is None:
            raise LookupError('Alias candidate not found')
        raise AliasDecisionConflict('This review changed. Refresh it before saving.')
    saved = db.get(ActorAliasDecision, saved_id, populate_existing=True)
    if saved is None:
        raise RuntimeError('Alias review was not stored')
    audit(
        db,
        'actor.alias.review',
        group.id,
        f'{candidate_id} {payload.decision} {candidate.relation} (TLP:{label})',
    )
    return _review(candidate, saved)
