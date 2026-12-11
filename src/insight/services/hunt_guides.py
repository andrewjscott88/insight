"""Read-only hunt plans from catalog facts and reader-visible, explicit evidence (ADR 0041)."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..hunt_guide import GuideSection, HuntGuide, bounded, query_languages
from ..hunt_guide_context import SectorDecision, actor_context, software_context
from ..hunt_guide_identity import identify
from ..hunt_guide_limits import evidence_sections
from ..hunt_guide_plan import planning_sections
from ..hunt_guide_ranking import rank_techniques
from ..hunt_guide_software import EMPTY_CATALOG, SOFTWARE_LIMIT, fallback_software, software_ranking
from ..hunt_guide_sources import sources_section
from ..hunt_guide_structured import structured_hunts
from ..hunt_playbooks import ActorPlan, actor_plan
from ..industry_brief import industry_choices
from ..models import Document, DocumentTechnique, Entity, Observation, SoftwareDocument, ThreatActor
from ..schemas import most_restrictive
from ..themes import HUNT_THEME_TECHNIQUES, THEMES, THEMES_BY_KEY, Theme
from ..threat_library import Group, library
from .actor_reports import ReportRef
from .actors import actor_aliases, analyst_claims, linked_reports, resolve_group, search_catalog_groups
from .assessments import visible_assessments
from .common import fold, like_pattern
from .hunt_guide_ranking import _report_techniques
from .hunt_guide_sources import _catalog_sources
from .techniques import TAGGED
from .threat_guides import SWEEP_KINDS, SweepEntry, sweep_list
from .tlp import _visible, visible_levels

_KINDS = ('theme', 'actor', 'software', 'cve', 'document', 'exploit', 'indicator', 'campaign', 'industry')
_MAX_REPORTS = 20
_MAX_INDICATORS = 100
_MAX_TEXT = 1_200


def _text(value: str) -> str:
    clean = ' '.join(value.split())
    return clean if len(clean) <= _MAX_TEXT else clean[: _MAX_TEXT - 16] + ' [text shortened]'


def _label(name: str, ref: str, aliases: tuple[str, ...] = ()) -> str:
    other = ', '.join(aliases[:5])
    return _text(f'{name} ({ref})' + (f' — {other}' if other else ''))


def _choices(db: Session, kind: str, q: str, max_tlp: str | None) -> list[tuple[str, str]]:
    lib, query = library(), q.casefold()
    if kind == 'industry':
        return industry_choices(q)
    if kind == 'theme':
        return [(t.key, t.name) for t in THEMES if query in f'{t.name} {t.key}'.casefold()]
    if kind == 'software':
        items = sorted(lib.software.values(), key=lambda s: (s.name.casefold(), s.id))
        return [
            (s.id, _label(s.name, s.id, s.aliases))
            for s in items
            if any(query in name.casefold() for name in (s.id, *s.names))
        ][:50]
    if kind == 'actor':
        groups = [
            (group.ref, _label(group.name, group.ref, group.aliases))
            for group in search_catalog_groups(db, q, max_tlp=max_tlp, limit=50)
        ]
        pattern = like_pattern(q)
        stmt = (
            select(ThreatActor)
            .where(
                ThreatActor.tlp.in_(visible_levels(max_tlp)),
                or_(
                    ThreatActor.name.ilike(pattern, escape='\\'),
                    ThreatActor.aliases.ilike(pattern, escape='\\'),
                    ThreatActor.id.ilike(pattern, escape='\\'),
                ),
            )
            .order_by(ThreatActor.name, ThreatActor.id)
            .limit(50)
        )
        groups += [(a.id, _label(a.name, a.id, actor_aliases(a))) for a in db.scalars(stmt)]
        return sorted(groups, key=lambda pair: (pair[1].casefold(), pair[0]))[:50]
    from .hunt_guide_subjects import hunt_guide_subject_choices

    return hunt_guide_subject_choices(db, kind=kind, q=q, max_tlp=max_tlp)


def hunt_guide_choices(
    db: Session, *, max_tlp: str | None = None, kind: str | None = None, q: str = ''
) -> dict[str, list[tuple[str, str]]]:
    """Up to 50 matches per kind. Search again to reach choices beyond that first page."""
    if kind is not None and kind not in _KINDS:
        raise LookupError('Hunt guide choice not found')
    return {k: _choices(db, k, q.strip()[:120], max_tlp) for k in ((kind,) if kind else _KINDS)}


def _theme_reports(db: Session, theme: Theme, max_tlp: str | None) -> list[ReportRef]:
    matches = [Document.search_text.like(like_pattern(fold(w)), escape='\\') for w in theme.words]
    if theme.techniques:
        tagged = select(DocumentTechnique.document_id).where(
            DocumentTechnique.status == TAGGED,
            or_(
                *(DocumentTechnique.technique_id == tid for tid in theme.techniques),
                *(DocumentTechnique.technique_id.like(f'{tid}.%') for tid in theme.techniques),
            ),
        )
        matches.append(Document.id.in_(tagged))
    rows = db.execute(
        select(Document.id, Document.title, Document.tlp, Document.created_at, Document.source_name)
        .where(Document.is_current.is_(True), *_visible(max_tlp), or_(*matches))
        .order_by(Document.created_at.desc(), Document.id)
        .limit(_MAX_REPORTS + 1)
    )
    return [ReportRef(*row, 'theme', '') for row in rows]


def _software_reports(db: Session, ref: str, max_tlp: str | None) -> list[ReportRef]:
    rows = db.execute(
        select(
            Document.id,
            Document.title,
            Document.tlp,
            Document.created_at,
            Document.source_name,
            SoftwareDocument.tlp,
        )
        .join(SoftwareDocument, SoftwareDocument.document_id == Document.id)
        .where(
            SoftwareDocument.software_id == ref,
            SoftwareDocument.tlp.in_(visible_levels(max_tlp)),
            Document.is_current.is_(True),
            *_visible(max_tlp),
        )
        .order_by(Document.created_at.desc(), Document.id)
        .limit(_MAX_REPORTS + 1)
    )
    return [
        ReportRef(i, title, most_restrictive(tlp, link), created, source, 'linked', '')
        for i, title, tlp, created, source, link in rows
    ]


def _evidence(
    db: Session, reports: list[ReportRef], max_tlp: str | None, now: datetime
) -> tuple[tuple[GuideSection, ...], str, tuple[SweepEntry, ...]]:
    shown = reports[:_MAX_REPORTS]
    sweep, truncated = sweep_list(db, shown, max_tlp=max_tlp, now=now, apply_default_lifetimes=True)
    # A verdict can remove an indicator (benign or expired), affecting the list and its cap notice.
    # Its sharing label still contributes even when the indicator is absent from the returned sweep.
    considered = db.scalars(
        select(Entity.id)
        .join(Observation, Observation.entity_id == Entity.id)
        .join(Document, Document.id == Observation.document_id)
        .where(
            Document.id.in_([r.document_id for r in shown]),
            Document.is_current.is_(True),
            Observation.review_status == 'accepted',
            Entity.kind.in_(SWEEP_KINDS),
            *_visible(max_tlp),
        )
        .distinct()
    )
    assessments = visible_assessments(db, considered, max_tlp=max_tlp)
    indicators = [
        f'{e.kind}: {_text(e.value)}. Review: accepted; verdict: {e.verdict}. '
        f'First report: {e.first_seen[:10]}; last report: {e.last_seen[:10]}. '
        f'Reports: {", ".join(e.reports[:5])}.'
        for e in sweep[:_MAX_INDICATORS]
    ]
    if truncated or len(sweep) > _MAX_INDICATORS:
        indicators.append(
            f'Shows the first {_MAX_INDICATORS} eligible indicators. Use report pages for more.'
        )
    urls = dict(
        db.execute(
            select(Document.id, Document.source_url).where(
                Document.id.in_([r.document_id for r in shown]), *_visible(max_tlp)
            )
        ).all()
    )
    sources = [
        f'{_text(r.title)}. Source: {_text(r.source_name)}. Added: {r.created_at[:10]}. '
        f'TLP:{r.tlp}. Report: {r.document_id}.'
        + (f' Source URL: {_text(urls[r.document_id])}' if urls.get(r.document_id) else '')
        for r in shown
    ]
    if len(reports) > _MAX_REPORTS:
        sources.append(
            f'Shows the latest {_MAX_REPORTS} matching reports. Other reports are not in this plan.'
        )
    return (
        (
            GuideSection(
                'Reviewed indicators to check',
                tuple(indicators) or ('No eligible reviewed indicators are in these reports yet.',),
            ),
            GuideSection(
                'Reports used', tuple(sources) or ('No current, linked or matching reports are available.',)
            ),
        ),
        most_restrictive(
            'CLEAR',
            *(r.tlp for r in reports),
            *(e.tlp for e in sweep),
            *(a.tlp for a in assessments.values()),
        ),
        tuple(sweep[:_MAX_INDICATORS]),
    )


def _actor(
    db: Session, ref: str, max_tlp: str | None
) -> tuple[str, str, str, list[str], list[ReportRef], ActorPlan, Group | None]:
    # Compose the established actor plan with only current, explicit links. Named reports and unrelated
    # trends do not become attribution, evidence or labels in this focused product.
    subject = resolve_group(db, ref, max_tlp=max_tlp)
    reports = [
        ReportRef(d.id, d.title, most_restrictive(d.tlp, link.tlp), d.created_at, d.source_name, 'linked', '')
        for d, link in linked_reports(db, subject.ref, max_tlp=max_tlp, current_only=True)
    ][: _MAX_REPORTS + 1]
    techniques = _report_techniques(db, (r.document_id for r in reports[:_MAX_REPORTS]), max_tlp=max_tlp)
    group = subject.catalog
    claims = analyst_claims(db, group_ref=subject.ref, max_tlp=max_tlp)
    context = actor_context(
        library(),
        ref=subject.ref,
        description=subject.description,
        group=group,
        decisions=tuple(
            SectorDecision(
                claim.id,
                claim.industry,
                claim.decision,
                claim.citation_url or (f'report:{claim.document_id}' if claim.document_id else ''),
            )
            for claim in claims
        ),
    )
    plan = actor_plan(
        group.techniques if group else (),
        techniques,
        attack_version=library().attack_version,
        catalog_url=group.url if group else '',
        catalog_modified=group.modified if group else '',
        report_count=min(len(reports), _MAX_REPORTS),
        reports_capped=len(reports) > _MAX_REPORTS,
        software=fallback_software(group, library()),
        empty_catalog=bool(group is not None and not group.techniques),
    )
    return (
        subject.ref,
        subject.name,
        most_restrictive(subject.tlp, *(claim.effective_tlp for claim in claims)),
        list(context),
        reports,
        plan,
        group,
    )


def _guide_parts(
    db: Session, kind: str, ref: str, *, max_tlp: str | None = None, now: datetime | None = None
) -> tuple[HuntGuide, list[ReportRef], tuple[str, ...], tuple[SweepEntry, ...]]:
    """Build the display and its structured evidence together; callers never parse guide text."""
    when = now or datetime.now(UTC)
    summary = 'A plan to check your own logs, review leads and record what needs a closer look.'
    if kind == 'industry':
        from .hunt_guide_industries import _industry_parts

        guide, reports, techniques, sweep = _industry_parts(db, ref, max_tlp=max_tlp, now=when)
        guide = structured_hunts(
            bounded(guide), library(), report_ids=tuple(r.document_id for r in reports[:_MAX_REPORTS])
        )
        return guide, reports, techniques, sweep
    if kind == 'actor':
        ref, name, label, why, reports, plan, group = _actor(db, ref, max_tlp)
        techniques = plan.techniques
        planning = plan.sections
        if plan.empty_catalog:
            summary = f'{EMPTY_CATALOG} {SOFTWARE_LIMIT}'
    elif kind == 'theme':
        theme = THEMES_BY_KEY.get(ref)
        if theme is None:
            raise LookupError('Hunt guide choice not found')
        name, label = theme.name, 'CLEAR'
        why = [theme.what, theme.impact, theme.check]
        why.append('Reports match the words or techniques used by this threat type in Intel Brief.')
        if theme.key in HUNT_THEME_TECHNIQUES:
            why.append(
                'The fixed technique list gives broad planning ideas, not proof of this threat type '
                'in a report. Use source evidence to confirm each lead.'
            )
        reports, techniques = _theme_reports(db, theme, max_tlp), theme.hunt_techniques
    elif kind == 'software':
        item = library().software.get(ref.strip().upper())
        if item is None:
            raise LookupError('Hunt guide choice not found')
        ref, name, label = item.id, item.name, 'CLEAR'
        why = list(software_context(item, library()))
        reports, techniques = _software_reports(db, ref, max_tlp), item.techniques
    elif kind in _KINDS:
        from .hunt_guide_subjects import _subject_parts

        guide, reports, techniques, sweep = _subject_parts(db, kind, ref, max_tlp=max_tlp, now=when)
        guide = structured_hunts(
            bounded(guide), library(), report_ids=tuple(r.document_id for r in reports[:_MAX_REPORTS])
        )
        return guide, reports, techniques, sweep
    else:
        raise LookupError('Hunt guide choice not found')
    ranking = rank_techniques(
        techniques,
        _report_techniques(db, (r.document_id for r in reports[:_MAX_REPORTS]), max_tlp=max_tlp),
        evidence_kind='matching report' if kind == 'theme' else 'linked report',
    )
    if kind == 'actor':
        ranking = software_ranking(ranking, plan.software)
    techniques = tuple(item.id for item in ranking)
    shared = planning_sections(techniques, ranking=ranking)
    planning = (*planning, *shared[1:]) if kind == 'actor' else shared
    evidence, evidence_label, sweep = _evidence(db, reports, max_tlp, when)
    sources, sources_label, omitted = _catalog_sources(db, kind, ref, max_tlp=max_tlp)
    limits, selection = evidence_sections(
        kind, attack_version=library().attack_version, has_queries=bool(query_languages(planning))
    )
    sections = (
        GuideSection('Why this hunt matters', tuple(_text(line) for line in why)),
        limits,
        *planning,
        *evidence,
        *sources_section(sources, omitted),
        selection,
    )
    guide = bounded(
        HuntGuide(
            kind,
            ref,
            _text(f'Threat hunt guide: {name}'),
            summary,
            most_restrictive(label, evidence_label, sources_label),
            when.isoformat(),
            sections,
            ranking,
            catalog_sources=sources,
        )
    )
    guide = structured_hunts(
        guide,
        library(),
        plan=plan if kind == 'actor' else None,
        catalog_group=group if kind == 'actor' else None,
        report_ids=tuple(r.document_id for r in reports[:_MAX_REPORTS]),
    )
    return guide, reports, techniques, sweep


def hunt_guide(
    db: Session, kind: str, ref: str, *, max_tlp: str | None = None, now: datetime | None = None
) -> HuntGuide:
    """Build a bounded plan, without saving a hunt, product, finding or attribution."""
    guide = _guide_parts(db, kind, ref, max_tlp=max_tlp, now=now)[0]
    return identify(guide, attack_release=library().attack_version)
