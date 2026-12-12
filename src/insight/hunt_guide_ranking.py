"""Evidence-first exact technique ordering shared by every guide kind (ADR 0063)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping

from .attack import all_techniques, catalog
from .hunt_guide import GuideTechnique
from .hunt_queries import TEMPLATES
from .hunt_template_matching import template_matches
from .threat_library import library


def rank_techniques(
    ids: Iterable[str],
    report_techniques: Mapping[str, Iterable[str]],
    *,
    evidence_kind: str = 'selected report',
    group_techniques: Iterable[Iterable[str]] | None = None,
    playbook_ids: Iterable[str] | None = None,
    sector_prevalence: bool = False,
) -> tuple[GuideTechnique, ...]:
    """Use explicit tags, starter availability, inverse frequency, then tactic spread.

    Report IDs must already be current, reader-visible and inside the guide's report selection. No
    name, prose, software relationship or parent technique creates an additional technique mapping.
    Stable IDs break an otherwise exact tie; display names never enter the ordering.
    Industry guides use all eligible sector groups and place their exact-method prevalence after
    report evidence, before starter availability. Other guides retain their inverse-frequency order.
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
    available = (
        set(playbook_ids)
        if playbook_ids is not None
        else {match.technique_id for template in TEMPLATES for match in template_matches(template, pending)}
    )
    spread: Counter[str] = Counter()
    result = []
    while pending:
        tid = min(
            pending,
            key=lambda key: (
                not bool(reports.get(key)),
                -frequency[key] if sector_prevalence else 0,
                key not in available,
                0 if sector_prevalence else frequency[key],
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
        scope = 'cited sector groups' if sector_prevalence else 'catalog groups'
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
                f'{basis} {starter} Listed for {frequency[tid]} of {len(groups)} {scope}.',
                item.url,
            )
        )
        spread.update(item.tactics)
    return tuple(result)
