"""Industry ranking uses exact-method counts from every eligible group, after visible report tags."""

from __future__ import annotations

from insight.hunt_guide_ranking import rank_techniques
from insight.threat_library import library


def test_sector_prevalence_comes_after_reports_and_before_starter_availability() -> None:
    """Regression: the first five groups and the shared starter set hid sector-specific methods."""
    common, rare, tagged = 'T1588.002', 'T1059.001', 'T1059.008'
    groups = ((common, common, rare), (common,), (common,), ())
    ranked = rank_techniques(
        (common, rare, 'T9999'),
        {tagged: ('visible-b', 'visible-a', 'visible-a')},
        group_techniques=groups,
        playbook_ids=(rare,),
        sector_prevalence=True,
    )
    assert [item.id for item in ranked] == [tagged, common, rare]
    assert ranked[0].report_ids == ('visible-a', 'visible-b')
    assert (ranked[0].catalog_groups, ranked[0].catalog_group_total) == (0, 4)
    assert (ranked[1].catalog_groups, ranked[1].catalog_group_total) == (3, 4)
    assert 'Listed for 3 of 4 cited sector groups.' in ranked[1].reason
    assert not ranked[1].has_playbook
    assert ranked[2].has_playbook
    ordinary = rank_techniques((common, rare), {}, group_techniques=groups, playbook_ids=(rare,))
    assert [item.id for item in ordinary] == [rare, common]
    assert 'catalog groups.' in ordinary[0].reason


def test_sector_prevalence_ties_are_stable_and_unknown_methods_do_not_become_evidence() -> None:
    ids = ('T1059.003', 'T1082', 'T1003.001', 'T1059.001')
    groups = (ids, (), ids)
    ranked = rank_techniques(ids, {}, group_techniques=groups, playbook_ids=(), sector_prevalence=True)
    assert [item.id for item in ranked] == ['T1003.001', 'T1059.001', 'T1082', 'T1059.003']
    assert (
        rank_techniques(
            reversed(ids), {}, group_techniques=reversed(groups), playbook_ids=(), sector_prevalence=True
        )
        == ranked
    )
    assert rank_techniques((), {'T9999': ('hidden',)}, group_techniques=(), sector_prevalence=True) == ()


def test_finance_and_government_print_different_prevalence_lists() -> None:
    """Regression: sector guides previously printed the same twelve methods for these industries."""
    catalog = library()
    ranked = {}
    for sector in ('finance', 'government'):
        groups = catalog.groups_for(sector)
        ranked[sector] = rank_techniques(
            (tid for group in groups for tid in group.techniques),
            {},
            group_techniques=(group.techniques for group in groups),
            sector_prevalence=True,
        )
        assert all(item.catalog_group_total == len(groups) for item in ranked[sector])
        assert all(
            item.catalog_groups == sum(item.id in group.techniques for group in groups)
            for item in ranked[sector]
        )
    assert {item.id for item in ranked['finance'][:12]} != {item.id for item in ranked['government'][:12]}
    assert ranked['finance'][0].id == 'T1588.002'
    assert ranked['government'][0].id == 'T1204.002'
