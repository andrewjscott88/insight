"""Named R04 baselines expose missing archetype hunts without blessing unverified starter queries."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import func, select
from tests.quality.archetype_fixtures import (
    CVE,
    GOLDENS,
    GoldenCase,
    available_techniques,
    coverage_regressions,
    family_coverage,
    family_snapshot,
    golden_db,
    golden_id,
    load_goldens,
)
from tests.quality.fixture_db import FIXED_NOW, isolated_catalog

from insight import services
from insight.attack import technique
from insight.hunt_events import effective_tier
from insight.hunt_verify import PRINTABLE
from insight.models import ActorDocument, AuditEvent, Document

CASES = load_goldens()
EXPECTED_SUBJECTS = {
    ('actor', 'G0046'),  # FIN7
    ('actor', 'G1015'),  # Scattered Spider
    ('actor', 'G1024'),  # Akira
    ('actor', 'G0016'),  # APT29
    ('actor', 'G1017'),  # Volt Typhoon
    ('actor', 'G1045'),  # Salt Typhoon
    ('actor', 'G0034'),  # Sandworm
    ('actor', 'G0088'),  # TEMP.Veles
    ('actor', 'G1004'),  # LAPSUS$
    ('theme', 'ransomware'),
    ('industry', 'telecommunications'),
    ('cve', CVE),
    ('document', golden_id('document')),
}


def test_golden_manifest_keeps_every_requested_case_and_explicit_provenance() -> None:
    assert len(CASES) == len(EXPECTED_SUBJECTS) == 13
    assert {(case['kind'], case['ref']) for case in CASES} == EXPECTED_SUBJECTS
    manifest = json.loads(GOLDENS.read_text())
    assert manifest['reviewed_on'] == '2026-12-11'
    with isolated_catalog() as catalog:
        assert manifest['catalog_attack_version'] == catalog.attack_version
    for case in CASES:
        assert case['name']
        assert case['archetypes']
        assert case['sources']
        assert all(source.startswith('https://') for source in case['sources'])
        families = case['expected_hunt_families']
        assert families
        assert len({f['family'] for f in families}) == len(families)
        for family in families:
            assert family['domain'] in {'enterprise', 'ics'}
            assert family['technique_ids']
            assert family['roadmap']
            for tid in family['technique_ids']:
                known = technique(tid)
                assert known is not None, (case['name'], tid)
                assert known.domain == family['domain'], (case['name'], tid, family['domain'])
    # R04 is complete only when every desired family is printed through exact, verified matches. The manifest
    # cannot claim that early, and a fixture reaching full coverage is allowed rather than forbidden.
    rows = [row for case in CASES for row in case['baseline']['expected_family_examples']]
    gaps = [row for row in rows if row['status'] != 'represented']
    assert manifest['acceptance'] == ('baseline_only_missing_families' if gaps else 'complete')


@pytest.mark.parametrize(
    'case', CASES, ids=[f'{case["name"]} ({", ".join(case["archetypes"])})' for case in CASES]
)
def test_archetype_family_golden(case: GoldenCase) -> None:
    """Regression: a named archetype must not silently lose, gain or reorder its actual hunt families."""
    with isolated_catalog() as catalog, golden_db(case, catalog) as db:
        available = available_techniques(case, catalog)
        for expected in case['expected_hunt_families']:
            if expected['domain'] == 'enterprise':
                assert set(expected['technique_ids']) <= available, case['name']
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        guide = services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW)
        observed = family_snapshot(guide, case)
        # Losses first, with the archetype, subject, family, templates and technique IDs named.
        regressions = coverage_regressions(case, case['baseline'], observed)
        assert not regressions, '\n'.join(regressions)
        # Then any other change (an improvement, new selection or order) needs a deliberate, reviewed update.
        assert observed == case['baseline'], (
            f'{case["name"]} / {", ".join(case["archetypes"])}: selection, order or coverage changed '
            "without a loss. Review the evidence and adopt it by editing this case's baseline; "
            'never regenerate blindly.'
        )
        assert services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW) == guide
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert db.scalar(select(func.count()).select_from(ActorDocument)) == 0
        assert db.scalar(select(func.count()).select_from(Document)) == (
            1 if case['kind'] in {'cve', 'document'} else 0
        )


def test_baselines_are_internally_consistent_and_printed_only_with_current_tiers() -> None:
    """Invariants instead of today's counts: a gold promotion or a new family needs no unrelated edits."""
    for case in CASES:
        baseline = case['baseline']
        # Coverage rows are derived from the reviewed selection, never edited separately.
        assert family_coverage(baseline['selected_playbooks'], case) == {
            key: baseline[key] for key in ('expected_family_examples', 'unrepresented_families')
        }, case['name']
        printed = baseline['selected_playbooks']
        assert baseline['unrated_query_examples'] == sum(len(p['languages']) for p in printed)
        for playbook in baseline['selected_playbooks']:
            # R21: only silver or gold prints; eligibility alone is never gold.
            assert effective_tier(playbook['template']) in PRINTABLE, (case['name'], playbook['template'])
    # R03 and R04 measure the same golden selections; one cannot change without the other.
    r03 = json.loads((GOLDENS.parents[1] / 'quality' / 'baseline.json').read_text())['golden_templates']
    assert r03 == {
        f'{case["name"]} ({case["kind"]} {case["ref"]})': sorted(
            {p['template'] for p in case['baseline']['selected_playbooks']}
        )
        for case in CASES
    }
    assert {
        case['ref'] for case in CASES if any(f['domain'] == 'ics' for f in case['expected_hunt_families'])
    } == {'G0034', 'G0088'}
