"""Coverage and typed rendering share whole-query provenance, final bounds and versioned identity."""

from __future__ import annotations

from dataclasses import asdict, replace

import pytest

from insight.attack import all_techniques
from insight.hunt_guide import GuideSection, HuntGuide, bounded
from insight.hunt_guide_coverage import coverage_page, guide_coverage
from insight.hunt_guide_display import rendering_guide
from insight.hunt_guide_identity import identify
from insight.hunt_guide_payload import legacy_payload, payload_hash, to_document
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_render import to_markdown
from insight.hunt_guide_structured import structured_hunts
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.hunt_template_matching import template_matches
from insight.threat_library import library

IDS = tuple(dict.fromkeys(tid for template in TEMPLATES for tid in template.technique_ids))


def _guide(
    ids: tuple[str, ...] = ('T1059.001',), reports: dict[str, tuple[str, ...]] | None = None
) -> HuntGuide:
    lib = library()
    refs = reports or {}
    plan = actor_plan(ids, refs, attack_version=lib.attack_version)
    raw = bounded(
        HuntGuide(
            'actor',
            'typed-coverage-fixture',
            'Typed coverage fixture',
            'Review the supplied planning facts.',
            'GREEN',
            '2026-12-11T00:00:00+00:00',
            plan.sections,
            rank_techniques(ids, refs),
        )
    )
    return identify(structured_hunts(raw, lib, plan=plan), attack_release=lib.attack_version)


def test_typed_examples_supply_coverage_without_a_legacy_query_copy() -> None:
    """Regression: v2 coverage was counted from compatibility sections instead of displayed typed hunts."""
    guide = _guide(IDS)
    typed_only = replace(guide, sections=tuple(replace(section, queries=()) for section in guide.sections))
    before = asdict(typed_only)
    document = to_document(typed_only)
    rendered = rendering_guide(document)
    result = guide_coverage(typed_only)
    assert not any(section.queries for section in typed_only.sections)
    assert result.summary.shown_queries == sum(len(section.queries) for section in rendered.sections) == 12
    assert result.summary.shown_playbooks == result.summary.techniques_with_examples == 3
    assert result.summary.omitted_by_family_cap == 5
    assert result.summary.unmapped_queries == 0
    assert result.summary.readiness == 'not_assessed'
    assert result.summary.runnable_here is None
    assert result.guide_id == document.id == guide.id
    assert result.content_hash == payload_hash(document.model_dump(mode='json'), version=2)
    assert result.content_hash != legacy_payload(typed_only)['content_hash']
    markdown = to_markdown(document)
    assert markdown.count('```') == 24
    assert all(query.text in markdown for hunt in document.hunts for query in hunt.detections)
    assert asdict(typed_only) == before
    assert coverage_page(result, limit=1).summary == coverage_page(result, offset=7, limit=1).summary


@pytest.mark.parametrize('change', ['title', 'text', 'partial', 'absent'])
def test_stale_legacy_bundles_do_not_credit_changed_typed_queries(change: str) -> None:
    """Regression: an obsolete complete legacy bundle cannot credit an edited or missing typed example."""
    original = _guide()
    hunt = original.hunts[0]
    queries = hunt.detections
    if change == 'title':
        queries = (replace(queries[0], title='Changed typed example'), *queries[1:])
    elif change == 'text':
        queries = (replace(queries[0], text=queries[0].text + '\n'), *queries[1:])
    elif change == 'partial':
        queries = queries[:1]
    else:
        queries = ()
    guide = identify(
        replace(original, hunts=(replace(hunt, detections=queries),)), attack_release=original.attack_release
    )
    assert guide.sections == original.sections
    assert guide.content_hash != original.content_hash
    assert legacy_payload(guide)['content_hash'] == legacy_payload(original)['content_hash']
    document = to_document(guide)
    rendered = rendering_guide(document)
    result = guide_coverage(guide)
    assert result.summary.shown_queries == sum(len(section.queries) for section in rendered.sections)
    assert result.summary.shown_queries == len(queries)
    assert result.summary.unmapped_queries == len(queries)
    assert result.summary.shown_playbooks == result.summary.techniques_with_examples == 0
    assert result.summary.without_exact_bundle == 1
    assert result.summary.omitted_by_render_bounds == 0
    assert result.techniques[0].hunt_status == 'unknown_provenance'
    assert result.content_hash == document.content_hash == guide.content_hash
    assert result.summary.runnable_here is None


def test_final_display_cap_records_a_complete_typed_bundle_without_crediting_it() -> None:
    """Regression: counting before the final v2 section cap credited a playbook absent from the display."""
    original = _guide()
    padding = tuple(GuideSection(f'Context {number}', ('Synthetic context.',)) for number in range(24))
    guide = identify(replace(original, sections=padding), attack_release=original.attack_release)
    document = to_document(guide)
    assert len(document.hunts[0].detections) == 4
    rendered = rendering_guide(document)
    assert not any(section.queries for section in rendered.sections)
    assert rendered.sections[-1].title == 'Guide size limit'
    assert '```' not in to_markdown(document)
    result = guide_coverage(guide)
    assert result.summary.shown_queries == result.summary.techniques_with_examples == 0
    assert result.summary.omitted_by_render_bounds == 1
    assert result.summary.without_exact_bundle == 0
    assert result.techniques[0].hunt_status == 'render_bound'
    assert result.content_hash == document.content_hash
    assert result.summary.runnable_here is None


def test_typed_coverage_retains_ranked_scope_beyond_the_reference_cap() -> None:
    """Regression: typed rendering must not restrict coverage pagination to the twelve detail rows."""
    extra = tuple(
        tid
        for tid in all_techniques()
        if not any(template_matches(template, (tid,)) for template in TEMPLATES)
    )[:12]
    guide = _guide(('T1059.001', *extra), dict.fromkeys(extra, ('visible-report',)))
    result = guide_coverage(guide)
    first = coverage_page(result, limit=12)
    last = coverage_page(result, offset=12, limit=12)
    assert first.total == last.total == result.summary.techniques_in_scope == 13
    assert (*first.items, *last.items) == result.techniques
    assert first.summary == last.summary
    assert last.items[0].id == 'T1059.001'
    assert last.items[0].detail_status == 'detail_cap'
    assert last.items[0].hunt_status == 'example_shown'
    assert result.summary.techniques_with_examples == result.summary.outside_detail_cap == 1


def test_query_free_typed_plan_keeps_scope_and_unknown_readiness() -> None:
    guide = _guide(('T1059.008',))
    assert guide.hunts
    assert not any(hunt.detections for hunt in guide.hunts)
    result = coverage_page(guide_coverage(guide))
    assert result.total == result.summary.techniques_in_scope == 1
    assert result.summary.techniques_with_examples == result.summary.shown_queries == 0
    assert result.items[0].hunt_status == 'no_template'
    assert result.summary.runnable_here is None
    assert result.summary.readiness == 'not_assessed'


def test_removing_all_typed_hunts_does_not_credit_legacy_query_copies() -> None:
    """Regression: empty typed membership must not switch coverage back to obsolete compatibility queries."""
    original = _guide(IDS)
    guide = identify(replace(original, hunts=()), attack_release=original.attack_release)
    assert any(section.queries for section in guide.sections)
    assert not any(section.queries for section in rendering_guide(to_document(guide)).sections)
    result = guide_coverage(guide)
    assert result.summary.shown_queries == result.summary.techniques_with_examples == 0
    assert result.summary.without_exact_bundle == 3
    assert result.summary.omitted_by_render_bounds == 0
    assert result.summary.runnable_here is None
