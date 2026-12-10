"""Sector hunt plans from cited group context and distinct report-relevance signals."""

from __future__ import annotations

import re
from collections.abc import Iterable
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
from .industry_briefs import _date_order, _sector_reports
from .threat_guides import SweepEntry
from .threat_profiles import _candidates

_DAYS = 30
_GROUP_CAP = 5
_REPORT_CAP = 20


def _text(value: str, limit: int = 600) -> str:
    return plain(value)[:limit]


def _mapping_reference(url: str) -> str:
    """Keep the whole URL in one field; shared bounds mark any clipping before export exemptions."""
    return 'Target mapping reference: ' + ' '.join(url.split())


def _source_strength(claims: Iterable[Claim]) -> int:
    return max(({'attack': 2, 'misp-galaxy': 1}.get(claim.source, 0) for claim in claims), default=0)


def _catalog_date_order(value: str) -> int:
    return _date_order(value) if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', value) else 0


def _catalog_modified(subject: GroupSubject) -> str:
    return subject.catalog.modified if subject.catalog is not None else ''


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
    ordered = sorted(
        candidates,
        key=lambda key: (
            -_source_strength(candidates[key][1]),
            -_date_order(selection.last_linked.get(key, '')),
            -_catalog_date_order(_catalog_modified(candidates[key][0])),
            key,
        ),
    )
    group_lines: list[str] = []
    catalog_groups = {
        subject.catalog.id: subject.catalog
        for subject, _, _ in candidates.values()
        if subject.catalog is not None
    }
    catalog_techniques = tuple(tid for group in catalog_groups.values() for tid in group.techniques)
    for position, key in enumerate(ordered[:_GROUP_CAP], start=1):
        subject, claims, _ = candidates[key]
        citations = list(dict.fromkeys((claim.source_name, claim.url) for claim in claims if claim.url))[:3]
        source = ('Other saved mapping', 'MISP galaxy', 'MITRE ATT&CK')[_source_strength(claims)]
        last_linked = selection.last_linked.get(key, '')
        modified = _catalog_modified(subject)
        group_lines.append(
            f'Rank {position}: {_text(subject.name, 100)} ({subject.ref}). Target mapping: '
            + (
                '; '.join(_text(source_name, 250) for source_name, _ in citations)
                or ', '.join(dict.fromkeys(claim.source_name for claim in claims))
            )
            + f'. Mapping priority: {source}. Latest current linked report added: '
            + (last_linked[:10] if _date_order(last_linked) else 'not recorded')
            + '. Catalog updated: '
            + (modified if _catalog_date_order(modified) else 'not recorded')
            + '.'
        )
        group_lines.extend(_mapping_reference(url) for _, url in citations)
    group_lines.append(
        f'Shows {min(_GROUP_CAP, len(candidates))} of {len(candidates)} cited groups. '
        'Target sources put MITRE ATT&CK first, then MISP galaxy, then other saved mappings. '
        'Ties use the latest linked report, catalog update and exact group ID. '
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
        catalog_techniques,
        _report_techniques(db, (item.document_id for item in used), max_tlp=max_tlp),
        evidence_kind='matching report',
        sector_techniques=(group.techniques for group in catalog_groups.values()),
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
        f'Technique counts use all {len(catalog_groups)} distinct catalog groups in this sector profile, '
        'including those not shown in the first five. Multiple actor links to one catalog ID count once. '
        'A saved actor with no catalog mapping supplies no inferred methods.',
        'Report tags come first, then methods shared by more sector groups, starter examples, '
        'rare catalog methods and tactic spread. Catalog methods are not proof of use against this sector.',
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
