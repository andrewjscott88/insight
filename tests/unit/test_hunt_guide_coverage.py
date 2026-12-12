"""Coverage records count emitted bundles and explain independent selection and display limits."""

from __future__ import annotations

from dataclasses import asdict, replace

import pytest

from insight.attack import all_techniques
from insight.hunt_guide import GuideSection, HuntGuide, bounded
from insight.hunt_guide_coverage import coverage_page, guide_coverage
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES, HuntTemplate
from insight.hunt_template_matching import template_matches

IDS = tuple(dict.fromkeys(tid for template in TEMPLATES for tid in template.technique_ids))


def actor(
    ids: tuple[str, ...] = IDS,
    reports: dict[str, tuple[str, ...]] | None = None,
    *,
    templates: tuple[HuntTemplate, ...] = TEMPLATES,
) -> HuntGuide:
    refs = reports or {}
    plan = actor_plan(ids, refs, attack_version='20.1', templates=templates)
    return HuntGuide(
        'actor',
        'fixture',
        'Coverage fixture',
        'A synthetic plan.',
        'GREEN',
        '2026-12-11T00:00:00+00:00',
        plan.sections,
        rank_techniques(ids, refs),
        id='synthetic-guide',
        content_hash='a' * 64,
    )


def test_catalog_availability_does_not_count_unselected_playbooks() -> None:
    """Regression: has_playbook is availability, not evidence that the bounded guide shows a hunt."""
    guide = actor()
    assert all(item.has_playbook for item in guide.techniques)
    result = guide_coverage(guide)
    assert result.summary.techniques_in_scope == 8
    assert result.summary.techniques_with_examples == 3
    assert result.summary.shown_playbooks == 3
    assert result.summary.shown_queries == 12
    assert result.summary.omitted_by_family_cap == 5
    assert result.summary.omitted_by_playbook_cap == 0
    assert result.summary.unmapped_queries == 0
    rows = {row.id: row for row in result.techniques}
    assert rows['T1556.002'].hunt_status == 'example_shown'
    assert rows['T1053.005'].hunt_status == 'family_cap'
    assert rows['T1547.001'].hunt_status == 'family_cap'
    assert all(not row.shown_template_ids for row in rows.values() if row.hunt_status == 'family_cap')
    assert result.summary.readiness == 'not_assessed'
    assert result.summary.runnable_here is None


def test_current_report_priority_changes_the_family_choice() -> None:
    result = guide_coverage(actor(reports={'T1053.005': ('visible-report',)}))
    rows = {row.id: row for row in result.techniques}
    assert rows['T1053.005'].hunt_status == 'example_shown'
    assert rows['T1556.002'].hunt_status == 'example_shown'
    assert rows['T1059.001'].hunt_status == 'family_cap'
    assert result.summary.techniques_with_examples == 3


def test_playbook_limit_and_detail_limit_have_separate_counts_and_reasons() -> None:
    templates = tuple(replace(template, telemetry_family=template.key) for template in TEMPLATES)
    extra = tuple(
        tid
        for tid in all_techniques()
        if not any(template_matches(template, (tid,)) for template in TEMPLATES)
    )[:8]
    result = guide_coverage(actor((*IDS, *extra), templates=templates), templates=templates)
    assert result.summary.techniques_in_scope == 16
    assert result.summary.outside_detail_cap == 4
    assert result.summary.techniques_with_examples == 6
    assert result.summary.omitted_by_playbook_cap == 2
    assert result.summary.omitted_by_family_cap == 0
    assert result.summary.without_exact_template == 8
    assert all(row.detail_status == 'within_cap' for row in result.techniques[:12])
    assert all(row.detail_status == 'detail_cap' for row in result.techniques[12:])
    assert all('cap' in row.detail_reason for row in result.techniques[12:])
    assert all(row.hunt_reason for row in result.techniques)


def test_a_playbook_beyond_the_reference_cap_still_counts() -> None:
    extra = tuple(
        tid
        for tid in all_techniques()
        if not any(template_matches(template, (tid,)) for template in TEMPLATES)
    )[:12]
    result = guide_coverage(actor(('T1059.001', *extra), dict.fromkeys(extra, ('visible-report',))))
    row = next(row for row in result.techniques if row.id == 'T1059.001')
    assert row.rank == 13
    assert row.detail_status == 'detail_cap'
    assert row.hunt_status == 'example_shown'
    assert result.summary.techniques_with_examples == 1
    assert result.summary.outside_detail_cap == 1


@pytest.mark.parametrize('changed', ['title', 'text', 'partial', 'absent'])
def test_changed_or_partial_query_bundles_receive_no_phantom_coverage(changed: str) -> None:
    """Regression: prose, matching names and partial query bundles cannot establish template provenance."""
    guide = actor(('T1059.001',))
    sections = []
    for section in guide.sections:
        if not section.queries:
            sections.append(section)
            continue
        queries = section.queries
        if changed == 'title':
            queries = (replace(queries[0], title='Other title'), *queries[1:])
        elif changed == 'text':
            queries = (replace(queries[0], text=queries[0].text + ' '), *queries[1:])
        elif changed == 'partial':
            queries = queries[:1]
        else:
            queries = ()
        sections.append(replace(section, queries=queries))
    result = guide_coverage(replace(guide, sections=tuple(sections)))
    assert result.summary.techniques_with_examples == 0
    assert result.summary.shown_playbooks == 0
    assert result.summary.without_exact_bundle == 1
    assert result.summary.omitted_by_render_bounds == 0
    assert result.summary.unmapped_queries == result.summary.shown_queries
    assert result.techniques[0].hunt_status == 'unknown_provenance'


def test_a_query_bundle_cut_by_the_section_cap_is_reported_as_such() -> None:
    """Regression: a selected template earns no coverage if the actual bounded output omits it."""
    guide = actor(('T1059.001',))
    padding = tuple(GuideSection(f'Padding {i}', ('Synthetic text.',)) for i in range(24))
    source = replace(guide, sections=(*padding, *guide.sections))
    result = guide_coverage(source)
    assert result.summary.shown_queries == 0
    assert result.summary.omitted_by_render_bounds == 1
    assert result.summary.without_exact_bundle == 0
    assert result.techniques[0].hunt_status == 'render_bound'
    # A service already returning bounded sections cannot prove why a bundle is absent.
    already_bounded = guide_coverage(bounded(source))
    assert already_bounded.summary.omitted_by_render_bounds == 0
    assert already_bounded.summary.without_exact_bundle == 1
    assert already_bounded.techniques[0].hunt_status == 'unknown_provenance'


def test_an_unselected_bundle_cannot_prove_a_selected_template_was_cut() -> None:
    """Regression: another matching template is not proof of the selected bundle's provenance."""
    selected = TEMPLATES[0]
    other = replace(
        TEMPLATES[1],
        technique_ids=selected.technique_ids,
        family=selected.family,
        priority=selected.priority + 1,
    )
    templates = (selected, other)
    guide = actor(selected.technique_ids, templates=templates)
    sections = tuple(
        replace(section, queries=other.queries) if section.queries else section for section in guide.sections
    )
    result = guide_coverage(replace(guide, sections=sections), templates=templates)
    assert result.summary.techniques_with_examples == 0
    assert result.summary.omitted_by_render_bounds == 0
    assert result.techniques[0].hunt_status == 'unknown_provenance'


def test_invalid_query_sizes_are_not_counted() -> None:
    original = TEMPLATES[0]
    template = replace(original, queries=(replace(original.queries[0], text='x' * 2_501),))
    result = guide_coverage(actor(('T1059.001',), templates=(template,)), templates=(template,))
    assert result.summary.techniques_with_examples == 0
    assert result.summary.omitted_by_render_bounds == 1


@pytest.mark.parametrize(
    'kind', ['theme', 'software', 'cve', 'document', 'exploit', 'indicator', 'campaign', 'industry']
)
def test_other_kinds_show_scope_without_inventing_queries(kind: str) -> None:
    guide = replace(actor(('T1059.001', 'T1059')), kind=kind, sections=())
    result = guide_coverage(guide)
    assert result.summary.techniques_in_scope == 2
    assert result.summary.techniques_with_examples == 0
    assert result.summary.shown_playbooks == 0
    assert result.summary.runnable_here is None
    assert all(row.hunt_status == 'guide_kind' for row in result.techniques)


def test_parent_matches_need_provenance_and_software_only_methods_stay_excluded() -> None:
    guide = actor(('T1059', 'T1059.001'))
    techniques = tuple(
        replace(item, software_ids=('S0001',)) if item.id == 'T1059.001' else item
        for item in guide.techniques
    )
    result = guide_coverage(replace(guide, techniques=techniques, sections=()))
    rows = {row.id: row for row in result.techniques}
    assert rows['T1059'].hunt_status == 'unknown_provenance'
    assert rows['T1059'].template_matches[0].match.relation == 'parent'
    assert rows['T1059.001'].hunt_status == 'software_only'
    assert rows['T1059.001'].template_ids == ('encoded-powershell',)
    assert rows['T1059.001'].template_matches[0].match.relation == 'exact'
    assert rows['T1059.001'].shown_template_ids == ()
    assert result.summary.without_exact_template == 1  # Only the parent lacks an exact template.
    assert result.summary.techniques_with_examples == 0


def test_a_shared_template_does_not_credit_software_only_methods() -> None:
    """Regression: one direct match cannot give an excluded software-only method phantom coverage."""
    template = replace(TEMPLATES[0], technique_ids=('T1059.001', 'T1059.003'))
    guide = actor(('T1059.001', 'T1059.003'), templates=(template,))
    techniques = tuple(
        replace(item, software_ids=('S0001',)) if item.id == 'T1059.003' else item
        for item in guide.techniques
    )
    result = guide_coverage(replace(guide, techniques=techniques), templates=(template,))
    rows = {row.id: row for row in result.techniques}
    assert rows['T1059.001'].hunt_status == 'example_shown'
    assert rows['T1059.003'].hunt_status == 'software_only'
    assert rows['T1059.003'].shown_template_ids == ()
    assert result.summary.techniques_with_examples == 1


def test_coverage_is_deterministic_and_does_not_change_the_guide_contract() -> None:
    guide = actor()
    original = asdict(guide)
    assert guide_coverage(guide) == guide_coverage(guide)
    assert asdict(guide) == original
    assert 'coverage' not in original
    overridden = guide_coverage(guide, rendered_sections=())
    assert overridden.summary.techniques_with_examples == 0
    assert overridden.summary.without_exact_bundle == 3
    assert asdict(guide) == original


def test_pagination_reconciles_exactly_with_the_full_ranked_set() -> None:
    result = guide_coverage(actor())
    first = coverage_page(result, limit=3)
    second = coverage_page(result, offset=3, limit=3)
    third = coverage_page(result, offset=6, limit=3)
    assert (*first.items, *second.items, *third.items) == result.techniques
    assert first.summary == second.summary == third.summary == result.summary
    assert (first.next_offset, second.next_offset, third.next_offset) == (3, 6, None)
    assert first.content_hash == 'a' * 64
    assert first.tlp == 'GREEN'
    empty = coverage_page(result, offset=100)
    assert empty.items == ()
    assert empty.next_offset is None
    assert empty.total == 8


@pytest.mark.parametrize(('offset', 'limit'), [(-1, 50), (0, 0), (0, 101)])
def test_pagination_rejects_invalid_bounds(offset: int, limit: int) -> None:
    with pytest.raises(ValueError, match='page size'):
        coverage_page(guide_coverage(actor()), offset=offset, limit=limit)


def test_empty_scope_keeps_readiness_unknown() -> None:
    result = coverage_page(guide_coverage(actor(())))
    assert result.total == 0
    assert result.items == ()
    assert result.summary.techniques_in_scope == 0
    assert result.summary.runnable_here is None
    assert result.summary.readiness == 'not_assessed'
