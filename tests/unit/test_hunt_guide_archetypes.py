"""Named R04 baselines expose missing archetype hunts without blessing unverified starter queries."""

from __future__ import annotations

import json
from collections import Counter

import pytest
from sqlalchemy import func, select
from tests.quality.archetype_fixtures import (
    CVE,
    GOLDENS,
    GoldenCase,
    available_techniques,
    family_snapshot,
    golden_db,
    golden_id,
    load_goldens,
)
from tests.quality.fixture_db import FIXED_NOW, isolated_catalog

from insight import services
from insight.attack import technique
from insight.hunt_events import effective_tier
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
        # Full R04 acceptance remains open; zero coverage is never removed from the fixture to go green.
        assert case['baseline']['unrepresented_families'], case['name']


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
        assert family_snapshot(guide, case) == case['baseline'], (
            f'{case["name"]} / {", ".join(case["archetypes"])}: review the changed family baseline '
            'and its missing families; do not regenerate without evidence.'
        )
        assert services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW) == guide
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert db.scalar(select(func.count()).select_from(ActorDocument)) == 0
        assert db.scalar(select(func.count()).select_from(Document)) == (
            1 if case['kind'] in {'cve', 'document'} else 0
        )


def test_baseline_counts_do_not_claim_unimplemented_families() -> None:
    counts = Counter(case['kind'] for case in CASES if not case['baseline']['selected_playbooks'])
    assert counts == {'actor': 2, 'theme': 1, 'industry': 1, 'cve': 1, 'document': 1}
    assert sum(case['baseline']['unrated_query_examples'] for case in CASES) == 36
    # R01/R21: the 36 examples are printed only because their 9 templates hold a current silver tier.
    # R04 preserves the original example labels. The R02 census checks R21 evidence separately.
    printed = [p['template'] for case in CASES for p in case['baseline']['selected_playbooks']]
    assert len(printed) == 9
    assert {effective_tier(template) for template in printed} == {'silver'}
    assert {
        case['ref'] for case in CASES if any(f['domain'] == 'ics' for f in case['expected_hunt_families'])
    } == {'G0034', 'G0088'}
