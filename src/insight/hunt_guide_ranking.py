"""Evidence-first exact technique ordering shared by every guide kind (ADR 0063)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping

from .attack import all_techniques, catalog
from .hunt_guide import GuideTechnique
from .hunt_playbooks import software_basis
from .hunt_queries import TEMPLATES
from .threat_library import Software, library


def rank_techniques(
    ids: Iterable[str],
    report_techniques: Mapping[str, Iterable[str]],
    *,
    evidence_kind: str = 'selected report',
    group_techniques: Iterable[Iterable[str]] | None = None,
    playbook_ids: Iterable[str] | None = None,
    software_sources: Mapping[str, tuple[Software, ...]] | None = None,
    sector_techniques: Iterable[Iterable[str]] | None = None,
) -> tuple[GuideTechnique, ...]:
    """Use explicit tags, starter availability, inverse frequency, then tactic spread.

    Report IDs must already be current, reader-visible and inside the guide's report selection. No
    name, prose or parent technique creates an additional technique mapping. Supplied software sources
    label existing candidates; they neither add candidates nor change catalog-group frequency.
    For sector guides, prevalence across every distinct cited catalog group follows report evidence.
    Stable IDs break an otherwise exact tie; display names never enter the ordering.
    """
    known = all_techniques()
    reports = {tid: tuple(sorted(set(refs))) for tid, refs in report_techniques.items() if tid in known}
    pending = {tid for tid in ids if tid in known} | {tid for tid, refs in reports.items() if refs}
    groups = tuple(
        group_techniques
        if group_techniques is not None
        else (g.techniques for g in library().groups.values())
    )
    frequency = Counter(tid for group in groups for tid in set(group))
    sector_groups = tuple(sector_techniques) if sector_techniques is not None else None
    sector_frequency = Counter(tid for group in sector_groups or () for tid in set(group))
    available = set(
        playbook_ids if playbook_ids is not None else (tid for t in TEMPLATES for tid in t.technique_ids)
    )
    spread: Counter[str] = Counter()
    result = []
    while pending:
        tid = min(
            pending,
            key=lambda key: (
                not bool(reports.get(key)),
                -sector_frequency[key] if sector_groups is not None else 0,
                key not in available,
                frequency[key],
                sum(spread[tactic] for tactic in known[key].tactics),
                key,
            ),
        )
        pending.remove(tid)
        item = known[tid]
        tactic_names = catalog(item.domain).tactic_names(item)
        refs = reports.get(tid, ())
        basis = (
            f'Tagged on {len(refs)} current {evidence_kind}{"s" if len(refs) != 1 else ""}.'
            if refs
            else 'No tag on a selected report.'
        )
        starter = (
            'A starter example is available.' if tid in available else 'No starter example is available.'
        )
        software = (software_sources or {}).get(tid, ())
        reason = f'{basis} {starter} Listed for {frequency[tid]} of {len(groups)} catalog groups.'
        if sector_groups is not None:
            reason += (
                f' Listed for {sector_frequency[tid]} of {len(sector_groups)} cited sector catalog groups.'
            )
        if software:
            reason += ' ' + software_basis(software)
        result.append(
            GuideTechnique(
                tid,
                item.full_name,
                tactic_names,
                refs,
                evidence_kind if refs else '',
                tid in available,
                frequency[tid],
                len(groups),
                reason,
                item.url,
                sector_frequency[tid] if sector_groups is not None else None,
                len(sector_groups) if sector_groups is not None else None,
            )
        )
        spread.update(item.tactics)
    return tuple(result)
