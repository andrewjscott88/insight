"""R04 coverage classification and snapshot maintenance on synthetic cases (ADR 0092).

No database: each case is a hand-built golden case and a hand-built selection, so the rules are checked
independently of today's catalog. Real fixtures are checked in tests/unit/test_hunt_guide_archetypes.py.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from dataclasses import replace
from typing import Any, cast

import pytest
from scripts import golden_coverage
from tests.quality.archetype_fixtures import (
    GOLDENS,
    GoldenCase,
    coverage_regressions,
    family_coverage,
    load_goldens,
)

from insight.hunt_queries import TEMPLATES

BASE = TEMPLATES[0]
POWERSHELL = replace(BASE, key='t-powershell', technique_ids=('T1059.001',), telemetry_family='process')
LSASS = replace(BASE, key='t-lsass', technique_ids=('T1003.001',), telemetry_family='process')
WMI = replace(BASE, key='t-wmi', technique_ids=('T1047',), telemetry_family='wmi')
BRONZE = replace(BASE, key='t-bronze', technique_ids=('T1486',), telemetry_family='file')
FAKE = (POWERSHELL, LSASS, WMI, BRONZE)
TIERS = {'t-powershell': 'silver', 't-lsass': 'gold', 't-wmi': 'silver', 't-bronze': 'bronze'}


def tier(key: str) -> str:
    return TIERS[key]


def case(*families: tuple[str, list[str], list[str]]) -> GoldenCase:
    return cast(
        GoldenCase,
        {
            'name': 'Synthetic actor',
            'kind': 'actor',
            'ref': 'G9999',
            'archetypes': ['synthetic archetype'],
            'expected_hunt_families': [
                {'family': f, 'domain': 'endpoint', 'technique_ids': ids, 'roadmap': roadmap}
                for f, ids, roadmap in families
            ],
        },
    )


def playbook(template: str, family: str, *matches: tuple[str, str, str]) -> dict[str, Any]:
    return {
        'template': template,
        'family': 'endpoint',
        'telemetry_family': family,
        'technique_ids': sorted({m[1] for m in matches}),
        'matches': [
            {'technique_id': s, 'template_technique_id': t, 'relation': r, 'components': [], 'detections': []}
            for s, t, r in matches
        ],
        'languages': ['kql'],
    }


def snapshot(golden: GoldenCase, selected: list[dict[str, Any]]) -> dict[str, Any]:
    return {'selected_playbooks': selected, **family_coverage(selected, golden, FAKE, tier)}


EXEC = case(('execution', ['T1059.001', 'T1047'], ['R28']), ('impact', ['T1486'], ['R23']))
PS = playbook('t-powershell', 'process', ('T1059.001', 'T1059.001', 'exact'))
WMI_PLAY = playbook('t-wmi', 'wmi', ('T1047', 'T1047', 'exact'))


def rows(snap: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row['family']: row for row in snap['expected_family_examples']}


def test_partial_family_names_the_template_that_was_not_selected_and_bronze_is_not_verified() -> None:
    snap = snapshot(EXEC, [PS])
    execution, impact = rows(snap)['execution'], rows(snap)['impact']
    assert execution['status'] == 'partial'
    assert execution['exact_techniques'] == ['T1059.001']
    assert execution['missing_reasons'] == {
        'T1047': {
            'reason': 'verified_template_not_selected',
            'template': 't-wmi',
            'telemetry_family': 'wmi',
            'family_held_by': None,
        }
    }
    # A bronze template is planning only, so the gap is a roadmap gap, not a selection choice.
    assert impact['status'] == 'missing'
    assert impact['missing_reasons'] == {'T1486': {'reason': 'no_verified_template', 'roadmap': ['R23']}}
    assert snap['unrepresented_families'] == ['impact']


def test_inferred_match_is_partial_never_represented() -> None:
    golden = case(('credential-access', ['T1003'], ['R28']))
    inferred = playbook('t-lsass', 'process', ('T1003', 'T1003.001', 'parent'))
    row = rows(snapshot(golden, [inferred]))['credential-access']
    assert row['status'] == 'partial'
    assert row['exact_techniques'] == []
    assert row['inferred_techniques'] == ['T1003']
    assert row['missing_techniques'] == []


def test_complete_coverage_is_allowed() -> None:
    golden = case(('execution', ['T1059.001', 'T1047'], ['R28']))
    snap = snapshot(golden, [PS, WMI_PLAY])
    assert rows(snap)['execution']['status'] == 'represented'
    assert snap['unrepresented_families'] == []


def test_improvements_and_newly_available_families_are_not_regressions() -> None:
    before = snapshot(EXEC, [PS])
    after = snapshot(EXEC, [PS, WMI_PLAY])
    assert coverage_regressions(EXEC, before, after) == []
    assert after != before  # but the exact snapshot comparison still asks for a reviewed adoption


def test_lost_template_and_lost_exact_technique_name_everything_needed_to_act() -> None:
    before = snapshot(EXEC, [PS, WMI_PLAY])
    after = snapshot(EXEC, [PS])
    [problem, downgrade] = coverage_regressions(EXEC, before, after)
    assert 'Synthetic actor (actor G9999; archetypes synthetic archetype)' in problem
    assert 'lost template t-wmi (techniques T1047)' in problem
    assert 'observed templates: t-powershell' in problem
    assert 'family execution went represented -> partial' in downgrade
    assert 'lost exact techniques T1047' in downgrade


def test_a_replacement_cannot_hide_a_lost_template_or_technique() -> None:
    golden = case(('execution', ['T1059.001'], ['R28']), ('credential-access', ['T1003.001'], ['R28']))
    before = snapshot(golden, [PS])
    lsass = playbook('t-lsass', 'process', ('T1003.001', 'T1003.001', 'exact'))
    after = snapshot(golden, [lsass])  # same count of printed hunts, different coverage
    problems = coverage_regressions(golden, before, after)
    assert any('lost template t-powershell' in p for p in problems)
    assert any('family execution went represented -> missing' in p for p in problems)


def test_exact_to_inferred_is_a_regression_even_with_the_same_template() -> None:
    golden = case(('credential-access', ['T1003.001'], ['R28']))
    exact = playbook('t-lsass', 'process', ('T1003.001', 'T1003.001', 'exact'))
    inferred = playbook('t-lsass', 'process', ('T1003', 'T1003.001', 'parent'))
    before, after = snapshot(golden, [exact]), snapshot(golden, [inferred])
    [problem] = coverage_regressions(golden, before, after)
    assert 'went represented -> partial' in problem
    assert 'lost exact techniques T1003.001' in problem


def test_missing_evidence_turns_a_verified_gap_into_a_roadmap_gap() -> None:
    TIERS['t-wmi'] = 'bronze'  # R21 evidence went stale: the template no longer prints
    try:
        row = rows(snapshot(EXEC, [PS]))['execution']
    finally:
        TIERS['t-wmi'] = 'silver'
    assert row['missing_reasons']['T1047'] == {'reason': 'no_verified_template', 'roadmap': ['R28']}


def test_a_removed_expectation_is_reported() -> None:
    before = snapshot(EXEC, [PS])
    after = copy.deepcopy(before)
    after['expected_family_examples'] = after['expected_family_examples'][:1]
    assert coverage_regressions(EXEC, before, after) == [
        'Synthetic actor (actor G9999; archetypes synthetic archetype): expected family impact is no longer '
        'measured'
    ]


def test_summary_mixes_tiers_and_maps_gaps_to_roadmap_items(monkeypatch: pytest.MonkeyPatch) -> None:
    lsass = playbook('t-lsass', 'process', ('T1003.001', 'T1003.001', 'exact'))
    golden = case(('execution', ['T1059.001', 'T1047'], ['R28']), ('impact', ['T1486'], ['R23', 'R27']))
    monkeypatch.setattr('insight.hunt_events.effective_tier', tier)
    summary = golden_coverage.summarize([(golden, snapshot(golden, [PS, lsass]))])
    assert summary['totals']['printed_tiers'] == {'gold': 1, 'silver': 1}
    assert summary['totals']['families_needing_roadmap_item'] == {'R23': 1, 'R27': 1}
    assert summary['cases'][0]['families'][0]['not_selected'] == ['T1047->t-wmi']


def test_summary_is_deterministic_across_processes() -> None:
    def run() -> str:
        return subprocess.run(
            [sys.executable, 'scripts/golden_coverage.py', '--json'],
            check=True,
            capture_output=True,
            text=True,
            cwd=GOLDENS.parents[2],
        ).stdout

    first = run()
    assert first == run()
    totals = json.loads(first)['totals']
    assert totals['fixtures'] == len(load_goldens())
    assert set(totals['printed_tiers']) <= {'silver', 'gold'}
