"""Exact technique evidence selects bounded, distinct actor playbooks rather than the first twelve IDs."""

from __future__ import annotations

from dataclasses import replace

import pytest

from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.threat_library import library


@pytest.mark.parametrize(
    ('ref', 'expected'),
    [
        ('G0069', ('T1059.001', 'T1547.001', 'T1574.001')),
        ('G1054', ('T1003.001', 'T1556.002', 'T1574.001')),
    ],
)
def test_actor_selection_uses_the_whole_catalog_and_distinct_families(
    ref: str, expected: tuple[str, ...]
) -> None:
    """Regression: useful actor methods after the first twelve sorted IDs never reached the old plan."""
    lib = library()
    group = lib.groups[ref]
    plan = actor_plan(
        group.techniques,
        {},
        attack_version=lib.attack_version,
        catalog_url=group.url,
        catalog_modified=group.modified,
    )
    assert tuple(p.technique_ids[0] for p in plan.playbooks) == expected
    assert len({p.template.telemetry_family for p in plan.playbooks}) == len(plan.playbooks) == 3
    assert plan.techniques[:3] == expected
    assert set(plan.techniques) == set(group.techniques)
    assert any(tid not in sorted(group.techniques)[:12] for tid in expected)
    for playbook, section in zip(plan.playbooks, (s for s in plan.sections if s.queries), strict=True):
        assert set(playbook.technique_ids) <= set(group.techniques)
        assert len(section.queries) == 4
        assert {q.language for q in section.queries} == {'kql', 'spl', 'elastic-eql', 'security-onion'}
        assert any('catalog history' in line for line in section.lines)
        assert any(group.url in line for line in section.lines)
        assert not playbook.report_matches
    overview = '\n'.join(plan.sections[0].lines)
    assert 'seven-day example window' in overview
    assert 'Defender and Splunk examples show up to 200' in overview
    assert 'Elastic and Security Onion use their own result controls' in overview
    assert 'No query has run' not in overview  # The full guide states this once in its shared limits block.
    assert f'{len(group.techniques)} exact technique IDs' in overview
    workflow = next(s for s in plan.sections if s.title == 'Follow a lead in Security Onion 2.4')
    assert workflow.title == 'Follow a lead in Security Onion 2.4'
    assert not workflow.queries
    workflow_text = '\n'.join(workflow.lines)
    for tool in (
        'Hunt',
        'Alerts',
        'Zeek',
        'Suricata',
        'PCAP',
        'Cases',
        'CyberChef',
        'Elastic Agent',
        'Osquery',
    ):
        assert tool in workflow_text
    assert 'network-only sensor does not supply' in workflow_text
    assert 'traffic must still be retained' in workflow_text
    assert 'already enabled in Elastic Fleet' in workflow_text
    assert 'not Osquery SQL' in workflow_text
    for field in ('source.ip', 'destination.ip', 'event.dataset', 'network.community_id'):
        assert field in workflow_text
    assert 'candidate link, not a unique match' in workflow_text
    references = plan.sections[-1]
    assert references.title == 'Query language and field references'
    assert len(references.lines) == 6
    assert not references.queries


def test_visible_linked_report_promotes_a_match_without_inventing_catalog_support() -> None:
    """Regression: an explicit linked tag must beat a catalog default and retain its actual basis."""
    group = library().groups['G1054']
    assert 'T1059.001' not in group.techniques
    plan = actor_plan(
        group.techniques,
        {'T1059.001': ('report-b', 'report-a', 'report-a')},
        attack_version='20.1',
        report_count=2,
    )
    first = plan.playbooks[0]
    assert first.technique_ids == ('T1059.001',)
    assert first.catalog_ids == ()
    assert first.report_matches == (('T1059.001', ('report-a', 'report-b')),)
    assert not any('catalog history lists' in line for line in plan.sections[1].lines)
    assert any('Report IDs: report-a, report-b' in line for line in plan.sections[1].lines)
    assert sum(p.template.telemetry_family == first.template.telemetry_family for p in plan.playbooks) == 1


def test_report_backed_dll_precedes_process_examples_and_selection_is_stable() -> None:
    group = library().groups['G0069']
    plan = actor_plan(group.techniques, {'T1574.001': ('report',)}, attack_version='20.1')
    assert plan.playbooks[0].technique_ids == ('T1574.001',)
    assert 'T1059.001' in {tid for p in plan.playbooks for tid in p.technique_ids}
    shuffled = actor_plan(
        reversed(group.techniques),
        {'T1574.001': ('report',)},
        attack_version='20.1',
        templates=tuple(reversed(TEMPLATES)),
    )
    assert shuffled == plan


def test_parent_match_is_explicit_and_never_adds_the_child_to_subject_methods() -> None:
    """Regression: a parent planning match must not invent a more specific actor technique."""
    powershell = next(t for t in TEMPLATES if t.technique_ids == ('T1059.001',))
    plan = actor_plan(('T1059', 'T1016'), {'T1059.001': ()}, attack_version='20.1', templates=(powershell,))
    assert len(plan.playbooks) == 1
    assert plan.playbooks[0].technique_ids == ('T1059',)
    assert plan.playbooks[0].matches[0].relation == 'parent'
    assert set(plan.techniques) == {'T1016', 'T1059'}
    assert any('Parent match:' in line for section in plan.sections for line in section.lines)
    assert 'T1059.001' not in plan.playbooks[0].catalog_ids


def test_priority_ties_use_template_keys_and_one_template_per_family() -> None:
    template = TEMPLATES[0]
    alternatives = (replace(template, key='z-last', priority=1), replace(template, key='a-first', priority=1))
    plan = actor_plan(template.technique_ids, {}, attack_version='20.1', templates=alternatives)
    assert len(plan.playbooks) == 1
    assert plan.playbooks[0].template.key == 'a-first'


def test_report_cap_and_sparse_actor_coverage_are_explicit() -> None:
    plan = actor_plan(
        (), {'T1003.001': ('report',)}, attack_version='20.1', report_count=20, reports_capped=True
    )
    assert len(plan.playbooks) == 1
    assert any('latest 20 current linked reports' in line for line in plan.sections[0].lines)
    assert any('1 of 1 technique IDs' in line for line in plan.sections[0].lines)
