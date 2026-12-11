"""Sector hunt plans from cited group context and distinct report-relevance signals."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..hunt_guide import GuideSection, HuntGuide
from ..hunt_guide_limits import evidence_sections
from ..hunt_guide_plan import planning_sections
from ..hunt_guide_ranking import rank_techniques
from ..industries import BY_KEY, plain
from ..schemas import most_restrictive
from ..threat_library import Claim, library
from .actor_reports import ReportRef
from .actors import GroupSubject
from .hunt_guide_ranking import _report_techniques
from .industry_briefs import _sector_reports
from .threat_guides import SweepEntry
from .threat_profiles import _candidates

_DAYS = 30
_GROUP_CAP = 5
_REPORT_CAP = 20


def _text(value: str, limit: int = 600) -> str:
    return plain(value)[:limit]


def _source_order(claims: list[Claim]) -> int:
    sources = {claim.source for claim in claims}
    return 2 if 'attack' in sources else 1 if 'misp-galaxy' in sources else 0


def _when(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        return datetime.min.replace(tzinfo=UTC)


def _date_text(value: str) -> str:
    parsed = _when(value)
    return 'unknown' if parsed == datetime.min.replace(tzinfo=UTC) else parsed.date().isoformat()


def _group_order(
    candidates: dict[str, tuple[GroupSubject, list[Claim], str]],
    latest: dict[str, str],
) -> list[str]:
    def evidence(key: str) -> tuple[int, datetime, datetime]:
        subject, claims, _ = candidates[key]
        return (
            _source_order(claims),
            _when(latest.get(key, '')),
            _when(subject.catalog.modified if subject.catalog else ''),
        )

    # Stable IDs break exact evidence ties; display names and report counts do not influence order.
    return sorted(sorted(candidates), key=evidence, reverse=True)


def _sector_methods(
    candidates: dict[str, tuple[GroupSubject, list[Claim], str]],
) -> tuple[tuple[str, ...], ...]:
    groups: dict[str, set[str]] = {}
    for subject, _, _ in candidates.values():
        key = subject.catalog.id if subject.catalog else subject.ref
        methods = groups.setdefault(key, set())
        if subject.catalog:
            methods.update(subject.catalog.techniques)
    return tuple(tuple(sorted(groups[key])) for key in sorted(groups))


def _industry_parts(
    db: Session,
    ref: str,
    *,
    max_tlp: str | None,
    now: datetime,
) -> tuple[HuntGuide, list[ReportRef], tuple[str, ...], tuple[SweepEntry, ...]]:
    from .hunt_guides import _evidence

    if ref not in BY_KEY:
        raise LookupError('Hunt guide choice not found')
    when = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
    industry = BY_KEY[ref]
    candidates, removed = _candidates(db, ref, max_tlp)
    labels = ['CLEAR', *(value[2] for value in candidates.values())]
    labels.extend(row.effective_tlp for row in removed)
    selection = _sector_reports(
        db,
        ref,
        tuple(sorted(candidates)),
        days=_DAYS,
        max_tlp=max_tlp,
        now=when,
    )
    labels.extend(selection.labels)
    ordered = _group_order(candidates, selection.group_last_report)
    group_lines: list[str] = []
    sector_techniques = _sector_methods(candidates)
    for rank, key in enumerate(ordered[:_GROUP_CAP], 1):
        subject, claims, _ = candidates[key]
        citations = list(dict.fromkeys(f'{claim.source_name}: {claim.url}' for claim in claims if claim.url))
        modified = subject.catalog.modified if subject.catalog else ''
        group_lines.append(
            f'{_text(subject.name, 100)} ({subject.ref}). Rank {rank}. Target mapping: '
            + (
                '; '.join(_text(citation, 250) for citation in citations[:3])
                or ', '.join(dict.fromkeys(claim.source_name for claim in claims))
            )
            + f'. Latest linked report added: {_date_text(selection.group_last_report.get(key, ""))}. '
            + f'Catalog updated: {_date_text(modified)}.'
        )
    group_lines.append(
        f'Shows {min(_GROUP_CAP, len(candidates))} of {len(candidates)} cited groups. '
        'ATT&CK target mappings come first, then MISP galaxy and other cited mappings. '
        'Linked-report dates, catalog update dates and group IDs break ties. '
        'Reports may link to any group in the full cited sector profile, including groups not shown here.'
    )
    reports = [
        ReportRef(
            item.document_id,
            item.title,
            selection.report_labels[item.document_id],
            item.created_at,
            item.source_name,
            'sector',
            '',
        )
        for item in selection.items[: _REPORT_CAP + 1]
    ]
    used = reports[:_REPORT_CAP]
    ranking = rank_techniques(
        (tid for group in sector_techniques for tid in group),
        _report_techniques(db, (item.document_id for item in used), max_tlp=max_tlp),
        evidence_kind='matching report',
        group_techniques=sector_techniques,
        sector_prevalence=True,
    )
    techniques = tuple(item.id for item in ranking)
    evidence, evidence_label, sweep = _evidence(db, reports, max_tlp, when)
    labels.append(evidence_label)
    sector_lines = tuple(
        f'{_text(item.title, 180)}. Report: {item.document_id}.'
        for item in used
        if item.document_id in selection.mention_ids
    )
    linked_lines = tuple(
        f'{_text(item.title, 180)}. Report: {item.document_id}.'
        for item in used
        if item.document_id in selection.linked_ids
    )
    selection_lines = [
        f'Report selection covers the last {_DAYS} days by date added to Insight, not attack date. '
        'Future-dated and superseded reports are left out.',
        f'At most the latest {_REPORT_CAP} matching reports are used. A report can match both relevance '
        'routes; it is attached once.',
        'Linked groups may target other sectors too. '
        'Reports retain their saved links; this guide creates no actor assignments.',
        'Report tags come first, then methods shared by more cited sector groups, starter examples '
        'and tactic spread. Every cited group contributes, including groups outside the first five.',
        'Catalog update dates show a catalog edit, not a new attack. '
        'Methods recorded for a group do not prove their use against this sector.',
    ]
    if selection.scan_capped:
        selection_lines.append(
            'Only the latest 500 current reports were scanned. Matching reports may be missing.'
        )
    if selection.capped:
        selection_lines.append(
            'The sector scan retained the first 100 matches before this plan selected its reports.'
        )
    limits, evidence_selection = evidence_sections(
        'industry', attack_version=library().attack_version, selection=tuple(selection_lines)
    )
    guide = HuntGuide(
        'industry',
        ref,
        f'Threat hunt guide: {industry.name}',
        'A sector-focused plan to adapt to your systems, using saved evidence and cited background.',
        most_restrictive(*labels),
        when.isoformat(),
        (
            GuideSection(
                'Why this hunt matters',
                (
                    industry.covers,
                    'Use the cited groups and recent reports to choose a small set of behaviours to check. '
                    'Start with systems that support your most important services.',
                    'Keep sector mentions separate from explicit group links.',
                ),
            ),
            limits,
            GuideSection('Groups known to target this sector', tuple(group_lines)),
            *planning_sections(techniques, ranking=ranking),
            GuideSection(
                'Reports mentioning this sector',
                sector_lines or ('No included report directly mentions a reviewed sector term.',),
            ),
            GuideSection(
                'Reports linked to sector-targeting groups',
                linked_lines
                or ('No included report has an explicit link to a cited sector-targeting group.',),
            ),
            *evidence,
            evidence_selection,
        ),
        ranking,
    )
    return guide, reports, techniques, sweep
