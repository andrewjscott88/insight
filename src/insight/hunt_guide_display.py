"""Derive display sections from a self-contained typed document; never recover facts from prose."""

from __future__ import annotations

from dataclasses import dataclass

from .hunt_effort import effort_lines
from .hunt_guide import GuideCatalogSource, GuideQuery, GuideSection, GuideTechnique, HuntGuide, bounded
from .hunt_guide_hunts import PlannedHunt, ReportReferenceEvidence, ReportTagEvidence
from .hunt_guide_schema import HuntGuideV2, NarrativeSection
from .hunt_queries import FIELD_IDENTIFIERS


@dataclass(frozen=True, slots=True)
class RenderedHuntSection(GuideSection):
    """Display-only identity retained through final bounds; never part of a guide payload."""

    hunt_id: str = ''


def _context(section: NarrativeSection) -> GuideSection:
    return GuideSection(
        section.title,
        section.lines,
        tuple(GuideQuery(query.title, query.language, query.text) for query in section.queries),
        section.reference_urls,
        section.code_identifiers,
    )


def hunt_section(hunt: PlannedHunt, number: int) -> RenderedHuntSection:
    """Render one typed hunt for the workspace and file exports without rereading any source."""
    lines = [
        *effort_lines(hunt.effort),
        *(f'Hypothesis: {item.statement}' for item in hunt.hypotheses),
        *hunt.selection_notes,
    ]
    lines.extend(f'Requires: {item.description}' for item in hunt.data_requirements)
    lines.extend(f'Step {i}. {item}' for i, item in enumerate(hunt.steps, 1))
    lines.extend(
        f'Other possible cause: {item.statement}'
        for item in hunt.guardrails
        if item.category == 'false_positive'
    )
    lines.extend(f'Review a match: {item.description}' for item in hunt.pivots)
    lines.extend(f'Limits: {item.statement}' for item in hunt.guardrails if item.category == 'query_limit')
    lines.extend(f'Supporting result: {item.statement}' for item in hunt.success_criteria)
    lines.extend(f'No matching results: {item.statement}' for item in hunt.null_criteria)
    lines.extend(
        item.statement for item in hunt.guardrails if item.category not in ('false_positive', 'query_limit')
    )
    references = tuple(
        dict.fromkeys(
            item.source_url
            for item in hunt.evidence
            if not isinstance(item, (ReportReferenceEvidence, ReportTagEvidence))
        )
    )
    lines.extend(f'Source: {url}' for url in references)
    return RenderedHuntSection(
        f'Playbook {number}: {hunt.title}' if hunt.template_id else hunt.title,
        tuple(lines),
        tuple(GuideQuery(item.title, item.language, item.text) for item in hunt.detections),
        references,
        FIELD_IDENTIFIERS,
        hunt.id,
    )


def rendering_sections(document: HuntGuideV2) -> tuple[GuideSection, ...]:
    """Derive authoritative v2 display sections before the final rendering bounds are applied."""
    hunts = tuple(hunt_section(hunt, number) for number, hunt in enumerate(document.hunts, 1))
    sections: list[GuideSection] = []
    inserted = False
    for section in document.sections:
        sections.append(_context(section))
        if section.title == 'Start the hunt' and not inserted:
            sections.extend(hunts)
            inserted = True
    if not inserted:
        sections.extend(hunts)
    return tuple(sections)


def rendering_guide(document: HuntGuideV2) -> HuntGuide:
    """Use only supplied v2 values; the final display cap makes any omission visible."""
    return bounded(
        HuntGuide(
            kind=document.kind,
            ref=document.ref,
            title=document.title,
            summary=document.summary,
            tlp=document.tlp,
            created_at=document.created_at,
            sections=rendering_sections(document),
            techniques=tuple(GuideTechnique(**item.model_dump()) for item in document.techniques),
            catalog_sources=tuple(
                GuideCatalogSource(**item.model_dump()) for item in document.catalog_sources
            ),
            id=document.id,
            schema_version=document.schema_version,
            content_hash=document.content_hash,
            build_commit=document.build_commit,
            attack_release=document.attack_release,
            valid_until=document.valid_until,
        )
    )
