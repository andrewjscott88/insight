"""Empty catalog mappings use explicit software links without claiming actor technique evidence."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import hunt_playbooks, services
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.models import AuditEvent
from insight.schemas import ActorInput, ActorLinkInput
from insight.services import actors, hunt_guides
from insight.threat_library import Software, library

from .test_threat_guides import report

NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)
EMPTY = 'No direct techniques are listed for this group in the ATT&CK catalog.'


@pytest.mark.parametrize('ref', ['G0017', 'G0055', 'G0088', 'G1028'])
def test_empty_catalog_groups_get_labelled_software_fallback(db: Session, ref: str) -> None:
    """Regression: four groups with no direct mappings hid their available software-derived checks."""
    lib = library()
    group = lib.groups[ref]
    assert not group.techniques
    before = db.scalar(select(func.count()).select_from(AuditEvent))
    guide = services.hunt_guide(db, 'actor', ref, max_tlp='CLEAR', now=NOW)
    assert guide.summary.startswith(EMPTY)
    assert guide.sections[0].lines[0] == EMPTY
    assert guide.tlp == 'CLEAR'
    playbooks = [section for section in guide.sections if section.queries]
    assert playbooks
    expected = {(query.language, query.text) for template in TEMPLATES for query in template.queries}
    for section in playbooks:
        assert any('Software-derived:' in line for line in section.lines)
        assert not any('catalog history lists' in line for line in section.lines)
        assert any('does not prove the group used this method' in line for line in section.lines)
        assert all((query.language, query.text) in expected for query in section.queries)
    sources = hunt_playbooks.software_fallback(group, lib)
    assert {item.id for item in guide.techniques} == set(sources)
    for item in guide.techniques:
        assert hunt_playbooks.software_basis(sources[item.id]) in item.reason
        assert item.report_ids == ()
        assert item.evidence_kind == ''
        assert item.catalog_groups == sum(item.id in other.techniques for other in lib.groups.values())
        assert item.catalog_group_total == len(lib.groups)
    techniques = next(section for section in guide.sections if section.title == 'Techniques and sources')
    shown = [line for line in techniques.lines if line.partition(':')[0] in sources]
    assert shown
    assert all('Software-derived from ' in line for line in shown)
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    assert library().groups[ref].techniques == ()
    package = services.create_hunt_package_from_guide(db, 'actor', ref, max_tlp='CLEAR')
    saved = services.get_hunt_package(db, package.id, max_tlp='CLEAR')
    assert saved.hypothesis.startswith(EMPTY)
    assert 'software-derived' in saved.hypothesis
    assert any(item.kind == 'technique' for item in saved.items)


def test_fallback_uses_only_exact_direct_software_links_and_known_methods() -> None:
    """Regression: prose, reverse links, missing software and parent expansion cannot fill catalog gaps."""
    lib = library()
    group = replace(lib.groups['G0017'], software=('S0013', 'S0013', 'S9999'))
    linked = replace(lib.software['S0013'], techniques=('T1059', 'T0000', 'T1059.001 ', 'T1059'))
    unrelated = Software(
        'S0002',
        'PowerShell name cannot add methods',
        'tool',
        techniques=('T1059.001',),
        groups=(group.id,),
    )
    subset = replace(lib, software={'S0013': linked, 'S0002': unrelated})
    sources = hunt_playbooks.software_fallback(group, subset)
    assert sources == {'T1059': (linked,)}
    assert hunt_playbooks.software_fallback(replace(group, techniques=('T0000',)), subset) == {}
    assert hunt_playbooks.software_fallback(None, subset) == {}
    plan = actor_plan((), {}, attack_version='20.1', software_sources=sources)
    assert not plan.playbooks
    assert plan.techniques == ('T1059',)
    direct = actor_plan(('T1016',), {}, attack_version='20.1', software_sources=sources)
    assert direct.techniques == ('T1016',)
    assert not direct.software_sources


def test_software_provenance_deduplicates_and_report_matches_keep_priority() -> None:
    """Regression: software methods must retain their sources and never gain direct actor attribution."""
    lib = library()
    one = replace(lib.software['S0013'], techniques=('T1053.005', 'T1003.001'))
    two = replace(lib.software['S0012'], techniques=('T1003.001',))
    group = replace(lib.groups['G0017'], software=(one.id, two.id))
    sources = hunt_playbooks.software_fallback(group, replace(lib, software={one.id: one, two.id: two}))
    plan = actor_plan(
        (), {'T1574.001': ('report-b', 'report-a')}, attack_version='20.1', software_sources=sources
    )
    first = plan.playbooks[0]
    assert first.technique_ids == ('T1574.001',)
    assert first.report_matches == (('T1574.001', ('report-a', 'report-b')),)
    assert not first.catalog_ids
    assert not first.software_matches
    credential = next(item for item in plan.playbooks if 'T1003.001' in item.technique_ids)
    assert credential.catalog_ids == ()
    assert [item.id for item in credential.software_matches[0][1]] == ['S0012', 'S0013']
    assert plan == actor_plan(
        (),
        {'T1574.001': ('report-a', 'report-b', 'report-a')},
        attack_version='20.1',
        software_sources=dict(reversed(list(sources.items()))),
        templates=tuple(reversed(TEMPLATES)),
    )


def test_fallback_ignores_hidden_report_tags_and_preserves_visible_tlp(db: Session) -> None:
    """Regression: software fallback must not promote restricted or removed linked report evidence."""
    before = services.hunt_guide(db, 'actor', 'G0055', max_tlp='CLEAR', now=NOW)
    hidden = report(db, 'Hidden fallback evidence', 'T1059.001', tlp='AMBER')
    services.link_report(db, 'G0055', ActorLinkInput(document_id=hidden.id, tlp='AMBER'))
    assert services.hunt_guide(db, 'actor', 'G0055', max_tlp='CLEAR', now=NOW) == before
    visible = report(db, 'Visible fallback evidence', 'T1059.001', tlp='GREEN')
    services.link_report(db, 'G0055', ActorLinkInput(document_id=visible.id, tlp='GREEN'))
    guide = services.hunt_guide(db, 'actor', 'G0055', max_tlp='GREEN', now=NOW)
    assert guide.summary.startswith(EMPTY)
    assert guide.tlp == 'GREEN'
    assert guide.techniques[0].id == 'T1059.001'
    assert guide.techniques[0].report_ids == (visible.id,)
    assert guide.techniques[0].evidence_kind == 'linked report'
    assert 'Software-derived' not in guide.techniques[0].reason
    first = next(section for section in guide.sections if section.queries)
    assert any(visible.id in line for line in first.lines)
    assert all(hidden.id not in line for section in guide.sections for line in section.lines)
    assert not any('Software-derived:' in line for line in first.lines)
    services.untag_technique(db, visible.id, 'T1059.001')
    removed = services.hunt_guide(db, 'actor', 'G0055', max_tlp='GREEN', now=NOW)
    assert removed.techniques == before.techniques
    assert [s.queries for s in removed.sections if s.queries] == [
        s.queries for s in before.sections if s.queries
    ]


def test_missing_linked_software_and_analyst_actor_stay_explicitly_empty(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: missing software data must not be replaced by names, prose or unrelated catalog methods."""
    lib = library()
    group = replace(lib.groups['G0017'], software=('S9999',), description='PowerShell T1059.001')
    patched = replace(lib, groups={**lib.groups, group.id: group})
    monkeypatch.setattr(actors, 'library', lambda: patched)
    monkeypatch.setattr(hunt_guides, 'library', lambda: patched)
    guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=NOW)
    assert guide.summary.startswith(EMPTY)
    assert any(
        'No known techniques are listed for its linked software' in line
        for s in guide.sections
        for line in s.lines
    )
    assert not any(s.queries for s in guide.sections)
    actor = services.create_actor(db, ActorInput(name='DragonOK', tlp='CLEAR'))
    local = services.hunt_guide(db, 'actor', actor.id, max_tlp='CLEAR', now=NOW)
    assert not any(s.queries for s in local.sections)
    assert not local.summary.startswith(EMPTY)


def test_ics_software_methods_remain_available_without_inventing_a_template() -> None:
    """Regression: software-derived ICS IDs must reach planning while missing R25 starters stay absent."""
    lib = library()
    group = replace(lib.groups['G0088'], software=('S1009',))
    software = Software('S1009', 'Synthetic ICS software', 'malware', techniques=('T0831', 'T0809'))
    sources = hunt_playbooks.software_fallback(group, replace(lib, software={'S1009': software}))
    plan = actor_plan((), {}, attack_version=lib.attack_version, software_sources=sources)
    assert set(plan.techniques) == {'T0831', 'T0809'}
    assert not plan.playbooks
    assert all(not section.queries for section in plan.sections)


def test_explicit_catalog_link_on_analyst_actor_preserves_its_visibility(db: Session) -> None:
    """Regression: a private actor's explicit catalog match must not bypass actor visibility checks."""
    actor = services.create_actor(
        db, ActorInput(name='Private tracked group', tlp='AMBER', attack_group_id='G0055')
    )
    with pytest.raises(LookupError, match='No such actor'):
        services.hunt_guide(db, 'actor', actor.id, max_tlp='CLEAR', now=NOW)
    guide = services.hunt_guide(db, 'actor', actor.id, max_tlp='AMBER', now=NOW)
    assert guide.tlp == 'AMBER'
    assert guide.summary.startswith(EMPTY)
    assert 'Private tracked group' in guide.title
    playbooks = [section for section in guide.sections if section.queries]
    assert len(playbooks) == 1
    assert any('Software-derived:' in line and 'S0176' in line for line in playbooks[0].lines)
    assert f'Group source: {library().groups["G0055"].url}' in playbooks[0].lines
    assert all('catalog history lists' not in line for line in playbooks[0].lines)
