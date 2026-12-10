"""Joint guide budgets keep evidence limits and source completeness consistent across displays."""

from __future__ import annotations

import re
from dataclasses import replace
from io import BytesIO

import pytest
from pypdf import PdfReader
from scripts.measure_hunt_guides import metrics
from tests.quality.fixture_db import FIXED_NOW, Subject, isolated_catalog

from insight.attack import all_techniques
from insight.hunt_guide import GuideSection, HuntGuide, bounded, query_languages, to_markdown, to_pdf
from insight.hunt_guide_limits import evidence_sections
from insight.hunt_guide_plan import planning_sections
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_render import SHORTENED_LINE
from insight.hunt_guide_sources import catalog_sources, source_line, sources_section
from insight.hunt_playbooks import actor_plan
from insight.ioc_export import defang_text
from insight.threat_library import Citation, Library


def maximal_guide(source_sections: int = 16) -> tuple[HuntGuide, Library, Subject]:
    """Use real plans/ranking and maximal public source/context text; make no network requests."""
    with isolated_catalog() as original:
        group = original.groups['G0016']
        references = tuple(
            Citation(
                f'Synthetic source {number}: '.ljust(160, 'x'),
                f'https://example.org/source/{number}/' + 'x' * (47 if number == 24 else 41),
            )
            for number in range(1, 25)
        )
        group = replace(group, references=references)
        catalog = replace(original, groups={**original.groups, group.id: group})
        sources, omitted = catalog_sources(catalog, 'actor', group.id)
        assert len(sources) == 25
        assert omitted == 0
        assert sum(len(source_line(item)) for item in sources) == 10_000
        ids = tuple(all_techniques())
        reports = dict.fromkeys(ids, ('synthetic-report',))
        ranked = rank_techniques(ids, reports)
        plan = actor_plan(ids, reports, attack_version=catalog.attack_version, report_count=1)
        planning = (*plan.sections, *planning_sections(ids, ranking=ranked)[1:])
        assert sum(len(section.queries) for section in planning) == 16
        limits, selection = evidence_sections(
            'actor', attack_version=catalog.attack_version, has_queries=bool(query_languages(planning))
        )
        context = (
            f'Source id: attack:{group.id}. Catalog description: {group.description}',
            *(f'Source id: attack:{group.id}. Synthetic context {number}.' for number in range(1, 10)),
        )
        why = GuideSection('Why this hunt matters', tuple(line.ljust(1_200, 'x') for line in context))
        assert sum(map(len, why.lines)) == 12_000
        catalog_sections = sources_section(sources, omitted)
        fixed_count = 3 + len(planning) + len(catalog_sections)
        evidence = tuple(
            GuideSection(f'Synthetic report metadata {number}', ('e' * 1_200,) * 150)
            for number in range(source_sections - fixed_count)
        )
        sections = (why, limits, *planning, *evidence, *catalog_sections, selection)
        assert len(sections) == source_sections
        guide = HuntGuide(
            'actor',
            group.id,
            'Synthetic maximum guide',
            'Public fixture metadata only.',
            'CLEAR',
            FIXED_NOW.isoformat(),
            sections,
            techniques=ranked,
            catalog_sources=sources,
        )
        subject = Subject('actor', group.id, group.description, tuple(item.url for item in sources))
        return guide, catalog, subject


@pytest.mark.parametrize('source_sections', [16, 24])
def test_combined_maximum_guide_keeps_protected_content_and_is_idempotent(source_sections: int) -> None:
    """Regression: repeated bounding appended empty size notices after the 40k body budget was spent."""
    original, catalog, subject = maximal_guide(source_sections)
    guide = bounded(original)
    assert guide == bounded(guide) == bounded(bounded(guide))
    assert len(guide.sections) == source_sections + 1  # One generated notice outside the source-section cap.
    notices = [section for section in guide.sections if section.title == 'Guide size limit']
    assert len(notices) == 1
    assert len(notices[0].lines) == 1
    used = sum(
        len(line)
        for section in guide.sections
        if section.title != 'Guide size limit'
        for line in section.lines
    )
    # A fragment too small for original text plus a complete shortening notice is omitted.
    assert 0 <= 40_000 - used <= len(SHORTENED_LINE)
    protected = {
        'Why this hunt matters',
        'Techniques and sources',
        'Additional report techniques',
        'Gaps and limits',
        'Evidence selection',
        'Catalog sources',
    }
    assert [section for section in guide.sections if section.title in protected] == [
        section for section in original.sections if section.title in protected
    ]
    assert guide.techniques == original.techniques
    assert guide.catalog_sources == original.catalog_sources
    assert tuple(query for section in guide.sections for query in section.queries) == tuple(
        query for section in original.sections for query in section.queries
    )
    result = metrics(guide, subject, (item.id for item in guide.techniques), catalog)
    assert result['catalog_references']['available'] == result['catalog_references']['shown'] == 24
    assert result['description']['complete_shown'] is True


@pytest.mark.parametrize('format_name', ['markdown', 'pdf'])
def test_combined_exports_keep_all_tagged_ids_source_rows_and_limits(format_name: str) -> None:
    original, _, _ = maximal_guide()
    guide = bounded(bounded(original))
    text = (
        to_markdown(guide)
        if format_name == 'markdown'
        else '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    )
    assert {item.id for item in guide.techniques} <= set(re.findall(r'T[0-9]{4}(?:\.[0-9]{3})?', text))
    assert all(item.source_id in text for item in guide.catalog_sources)
    assert 'No search, exploit or rule has run.' in text
    assert 'Current means the saved report version, not recent attacker activity.' in text
    assert text.count('Guide size limit') == 1


@pytest.mark.parametrize('change', ['omitted', 'shortened'])
def test_combined_metrics_and_export_do_not_restore_incomplete_source_rows(change: str) -> None:
    original, catalog, subject = maximal_guide()
    guide = bounded(original)
    source = guide.catalog_sources[1]
    lines = next(section.lines for section in guide.sections if section.title == 'Catalog sources')
    changed = tuple(
        line[:80] + ' [text shortened]' if change == 'shortened' and line == source_line(source) else line
        for line in lines
        if change != 'omitted' or line != source_line(source)
    )
    guide = bounded(
        replace(
            guide,
            sections=tuple(
                replace(section, lines=changed) if section.title == 'Catalog sources' else section
                for section in guide.sections
            ),
        )
    )
    assert guide.catalog_sources == original.catalog_sources
    result = metrics(guide, subject, (item.id for item in guide.techniques), catalog)
    assert result['catalog_references']['available'] == 24
    assert result['catalog_references']['shown'] == 23
    assert defang_text(source.url) not in to_markdown(guide)
    assert sum(section.title == 'Guide size limit' for section in guide.sections) == 1


def test_size_notice_matching_does_not_remove_other_section_content() -> None:
    """Regression: only the generated notice may be removed before recalculating the text budget."""
    original, _, _ = maximal_guide()
    notice = bounded(original).sections[-1]
    query = next(query for section in original.sections for query in section.queries)
    content = (
        GuideSection('Guide size limit', ('Different literal text must survive.',)),
        replace(notice, queries=(query,)),
    )
    guide = replace(original, sections=content, techniques=(), catalog_sources=())
    assert bounded(guide) == guide
