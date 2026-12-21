"""Indicator warnings survive the existing joint narrative budget and whole-query bounds."""

from __future__ import annotations

from dataclasses import replace

from insight.guide_indicator_age import ReportAge, indicator_age
from insight.hunt_guide import GuideSection, bounded, to_markdown
from insight.hunt_guide_coverage import guide_coverage
from insight.hunt_guide_display import rendering_guide
from insight.hunt_guide_payload import to_document
from insight.services.hunt_guides import _indicator_line
from insight.services.threat_guides import SweepEntry

from .test_guide_indicator_precision import NOW
from .test_hunt_guide_budget import maximal_guide


def test_near_budget_indicators_keep_whole_warnings_and_unchanged_queries_and_coverage() -> None:
    """Regression: the full-guide cap must not cut off one indicator's required use guidance."""
    original, _, _ = maximal_guide()
    age = indicator_age((ReportAge('source', '2026-10-01T00:00:00+00:00', 30),), NOW)
    entry = SweepEntry(
        'ip', '9.9.9.9', 'unknown', None, '2026-10-01', '2026-10-01', ('source',), 'linked', 'CLEAR', age
    )
    lines = tuple(_indicator_line(replace(entry, value=f'9.9.9.{number}')) for number in range(1, 101))
    # Leave room for some complete indicators in the existing maximal-context fixture.
    sections = list(original.sections)
    sections[0] = replace(sections[0], lines=sections[0].lines[:5])
    index = next(
        i for i, section in enumerate(sections) if section.title.startswith('Synthetic report metadata')
    )
    sections.pop(index)
    sections.insert(6, GuideSection('Reviewed indicators to check', lines))
    guide = bounded(replace(original, sections=tuple(sections)))
    assert bounded(guide) == guide
    shown = next(
        section.lines for section in guide.sections if section.title == 'Reviewed indicators to check'
    )
    assert 0 < len(shown) < len(lines)
    assert set(shown) <= set(lines)
    assert all('Activity window: unknown' in line and 'Retro-hunt only' in line for line in shown)
    rendered = rendering_guide(to_document(guide))
    final = next(
        section.lines for section in rendered.sections if section.title == 'Reviewed indicators to check'
    )
    assert set(final) <= set(lines)
    expected_queries = tuple(query for section in original.sections for query in section.queries)
    assert tuple(query for section in rendered.sections for query in section.queries) == expected_queries
    coverage = guide_coverage(guide)
    assert coverage.summary.shown_queries == guide_coverage(original).summary.shown_queries
    assert coverage.summary.shown_queries == len(expected_queries)
    markdown = to_markdown(guide)
    assert all(query.text in markdown for query in expected_queries)
    assert (
        sum(
            len(line)
            for section in rendered.sections
            if section.title != 'Guide size limit'
            for line in section.lines
        )
        <= 40_000
    )


def test_old_in_memory_indicator_entries_remain_explicitly_unassessed() -> None:
    entry = SweepEntry(
        'ip', '9.9.9.9', 'unknown', None, '2026-10-01', '2026-10-01', ('source',), 'linked', 'CLEAR'
    )
    line = _indicator_line(entry)
    assert 'Activity window: unknown. Age weight: not assessed. Review before use.' in line
    assert 'half-life: none' not in line
