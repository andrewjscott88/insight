"""Coverage of the actual bounded guide, separate from verification or environment readiness."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from .hunt_guide import GuideSection, GuideTechnique, HuntGuide, LegacyPlaybookSection, bounded
from .hunt_guide_display import rendering_sections
from .hunt_guide_matches import TemplateMatch
from .hunt_guide_payload import to_document
from .hunt_guide_plan import MAX_TECHNIQUES
from .hunt_playbooks import MAX_PLAYBOOKS, ActorSelection, select_playbooks
from .hunt_queries import TEMPLATES, HuntTemplate
from .hunt_template_matching import template_matches

HuntStatus = Literal[
    'example_shown',
    'family_cap',
    'playbook_cap',
    'render_bound',
    'unknown_provenance',
    'software_only',
    'guide_kind',
    'no_template',
]

_REASONS: dict[HuntStatus, str] = {
    'example_shown': 'The full set of example queries is shown. These queries are unverified.',
    'family_cap': 'Another example for this telemetry family was picked first.',
    'playbook_cap': 'Higher-priority matches filled the six-playbook limit.',
    'render_bound': 'A match was picked, but its full query bundle is not in the bounded guide.',
    'unknown_provenance': 'No exact query bundle proves this template was used.',
    'software_only': 'Only linked software lists this method. It cannot select an actor example.',
    'guide_kind': 'This kind of guide has no query playbooks yet.',
    'no_template': 'No template has a matching technique and the required data components.',
}


@dataclass(frozen=True, slots=True)
class CoverageMatch:
    template_id: str
    match: TemplateMatch


@dataclass(frozen=True, slots=True)
class TechniqueCoverage:
    id: str
    name: str
    rank: int
    source_url: str
    detail_status: Literal['within_cap', 'detail_cap']
    detail_reason: str
    template_ids: tuple[str, ...]
    shown_template_ids: tuple[str, ...]
    hunt_status: HuntStatus
    hunt_reason: str
    template_matches: tuple[CoverageMatch, ...] = ()


@dataclass(frozen=True, slots=True)
class CoverageSummary:
    techniques_in_scope: int
    techniques_with_examples: int
    shown_playbooks: int
    shown_queries: int
    unmapped_queries: int
    detail_cap: int
    outside_detail_cap: int
    playbook_cap: int
    omitted_by_playbook_cap: int
    omitted_by_family_cap: int
    omitted_by_render_bounds: int
    without_exact_bundle: int
    without_exact_template: int
    runnable_here: None = None
    readiness: Literal['not_assessed'] = 'not_assessed'
    readiness_reason: str = 'Query checks and the logs available here have not been assessed.'
    techniques_with_exact_examples: int = 0
    techniques_with_inferred_examples: int = 0


@dataclass(frozen=True, slots=True)
class GuideCoverage:
    guide_id: str
    content_hash: str
    kind: str
    ref: str
    tlp: str
    summary: CoverageSummary
    techniques: tuple[TechniqueCoverage, ...]


@dataclass(frozen=True, slots=True)
class CoveragePage:
    guide_id: str
    content_hash: str
    kind: str
    ref: str
    tlp: str
    summary: CoverageSummary
    total: int
    offset: int
    limit: int
    next_offset: int | None
    items: tuple[TechniqueCoverage, ...]
    format: Literal['insight-guide-coverage-1'] = 'insight-guide-coverage-1'


def _status(
    item: GuideTechnique,
    kind: str,
    matches: tuple[HuntTemplate, ...],
    selection: ActorSelection,
    shown: frozenset[str],
    supplied: frozenset[str],
) -> HuntStatus:
    if any(template.key in shown for template in matches):
        return 'example_shown'
    if kind != 'actor':
        return 'guide_kind'
    if item.software_ids and not item.report_ids:
        return 'software_only'
    if not matches:
        return 'no_template'
    selected = tuple(playbook for playbook in selection.selected if item.id in playbook.technique_ids)
    if selected:
        if any(playbook.template.key in supplied for playbook in selected):
            return 'render_bound'
        return 'unknown_provenance'
    families = {playbook.template.telemetry_family for playbook in selection.selected}
    if all(template.telemetry_family in families for template in matches):
        return 'family_cap'
    return 'playbook_cap'


def guide_coverage(
    guide: HuntGuide,
    *,
    templates: tuple[HuntTemplate, ...] = TEMPLATES,
    rendered_sections: tuple[GuideSection, ...] | None = None,
) -> GuideCoverage:
    """Count supplied structured facts, requiring exact query bundles before crediting an example.

    The guide must already be authorized for its reader. No lookup, prose parsing or inference from
    ``has_playbook`` is performed. Typed hunts supply the same authoritative sections as the v2
    renderer, before its final display bounds. Neither versioned guide contract gains a coverage field.
    """
    if rendered_sections is None and (
        guide.hunts or any(isinstance(section, LegacyPlaybookSection) for section in guide.sections)
    ):
        rendered_sections = rendering_sections(to_document(guide))
    source = guide if rendered_sections is None else replace(guide, sections=rendered_sections)
    supplied = frozenset(
        template.key
        for template in templates
        if template.queries and any(section.queries == template.queries for section in source.sections)
    )
    guide = bounded(source)
    sections = guide.sections
    eligible = tuple(item for item in guide.techniques if not item.software_ids or item.report_ids)
    reports = {item.id: item.report_ids for item in eligible if item.report_ids}
    available = select_playbooks({item.id for item in guide.techniques}, reports, templates)
    selection = (
        select_playbooks({item.id for item in eligible}, reports, templates)
        if guide.kind == 'actor'
        else ActorSelection(available.matches, ())
    )
    shown = frozenset(
        playbook.template.key
        for playbook in selection.selected
        if playbook.template.queries
        and any(section.queries == playbook.template.queries for section in sections)
    )
    shown_matches = {
        item.id: frozenset(
            playbook.template.key
            for playbook in selection.selected
            if playbook.template.key in shown and item.id in playbook.technique_ids
        )
        for item in guide.techniques
    }
    recognized = {
        query
        for playbook in selection.selected
        if playbook.template.key in shown
        for query in playbook.template.queries
    }
    queries = tuple(query for section in sections for query in section.queries)
    rows = []
    for rank, item in enumerate(guide.techniques, 1):
        matches = tuple(
            playbook.template for playbook in available.matches if item.id in playbook.technique_ids
        )
        row_shown = shown_matches[item.id]
        status = _status(item, guide.kind, matches, selection, row_shown, supplied)
        rows.append(
            TechniqueCoverage(
                item.id,
                item.name,
                rank,
                item.source_url,
                'within_cap' if rank <= MAX_TECHNIQUES else 'detail_cap',
                'Within the detailed reference cap.'
                if rank <= MAX_TECHNIQUES
                else f'Rank {rank} is beyond the {MAX_TECHNIQUES}-technique detail cap. '
                'It stays in this list.',
                tuple(template.key for template in matches),
                tuple(template.key for template in matches if template.key in row_shown),
                status,
                _REASONS[status],
                tuple(
                    CoverageMatch(playbook.template.key, match)
                    for playbook in available.matches
                    for match in playbook.matches
                    if match.technique_id == item.id
                ),
            )
        )
    exact = sum(
        any(
            matched.template_id in row.shown_template_ids and matched.match.relation == 'exact'
            for matched in row.template_matches
        )
        for row in rows
    )
    covered = sum(row.hunt_status == 'example_shown' for row in rows)
    exact_templates = {
        match.technique_id
        for template in templates
        for match in template_matches(template, template.technique_ids)
        if match.relation == 'exact'
    }
    summary = CoverageSummary(
        len(rows),
        covered,
        len(shown),
        len(queries),
        sum(query not in recognized for query in queries),
        MAX_TECHNIQUES,
        max(0, len(rows) - MAX_TECHNIQUES),
        MAX_PLAYBOOKS,
        sum(row.hunt_status == 'playbook_cap' for row in rows),
        sum(row.hunt_status == 'family_cap' for row in rows),
        sum(row.hunt_status == 'render_bound' for row in rows),
        sum(row.hunt_status == 'unknown_provenance' for row in rows),
        sum(row.id not in exact_templates for row in rows),
        techniques_with_exact_examples=exact,
        techniques_with_inferred_examples=covered - exact,
    )
    return GuideCoverage(guide.id, guide.content_hash, guide.kind, guide.ref, guide.tlp, summary, tuple(rows))


def coverage_page(coverage: GuideCoverage, *, offset: int = 0, limit: int = 50) -> CoveragePage:
    """Page the complete ranked set; summary counts always cover the same complete guide."""
    if offset < 0 or not 1 <= limit <= 100:
        raise ValueError('Use a nonnegative offset and a page size from 1 to 100')
    total = len(coverage.techniques)
    return CoveragePage(
        coverage.guide_id,
        coverage.content_hash,
        coverage.kind,
        coverage.ref,
        coverage.tlp,
        coverage.summary,
        total,
        offset,
        limit,
        offset + limit if offset + limit < total else None,
        coverage.techniques[offset : offset + limit],
    )
