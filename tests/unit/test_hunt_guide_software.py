"""Empty actor catalogs gain sourced planning methods without inferred actor query evidence (R13)."""

from __future__ import annotations

from dataclasses import asdict, replace

import pytest
from sqlalchemy.orm import Session

from insight import services
from insight.attack import all_techniques
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_software import (
    EMPTY_CATALOG,
    fallback_software,
    software_methods,
    software_ranking,
    software_section,
)
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.schemas import ActorInput, ActorLinkInput, SoftwareLinkInput
from insight.threat_library import Software, library

from .test_hunt_guide_ranking import NOW
from .test_threat_guides import report


@pytest.mark.parametrize('ref', ['G0017', 'G0055', 'G0088', 'G1028'])
def test_empty_actor_catalog_has_sourced_software_planning_without_new_queries(db: Session, ref: str) -> None:
    """Regression: four zero-technique actors hid their gap and omitted linked software planning."""
    catalog = library()
    group = catalog.groups[ref]
    assert not group.techniques
    software = fallback_software(group, catalog)
    expected = software_methods(software)
    guide = services.hunt_guide(db, 'actor', ref, max_tlp='CLEAR', now=NOW)
    assert guide.summary.startswith(EMPTY_CATALOG)
    assert guide.tlp == 'CLEAR'
    assert set(expected) == {item.id for item in guide.techniques}
    assert expected
    assert not any(section.queries for section in guide.sections)
    assert all(not item.report_ids and not item.evidence_kind for item in guide.techniques)
    for item in guide.techniques:
        assert item.software_ids == expected[item.id]
        assert 'Software-derived' in item.reason
        assert 'not a direct group mapping' in item.reason
        assert item.id in all_techniques()
    section = next(section for section in guide.sections if section.title == 'Software-derived planning')
    assert all(any(item.id in line and item.url in line for line in section.lines) for item in software)
    assert 'not actor query examples' in ' '.join(section.lines)
    assert not catalog.groups[ref].techniques


def test_direct_actor_methods_and_custom_actors_do_not_use_software_fallback(db: Session) -> None:
    """Regression: software relationships must not silently expand every actor's technique set."""
    catalog = library()
    group = catalog.groups['G0016']
    assert group.software
    assert group.techniques
    assert fallback_software(group, catalog) == ()
    guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=NOW)
    assert {item.id for item in guide.techniques} == set(group.techniques)
    assert all(not item.software_ids for item in guide.techniques)
    assert not guide.summary.startswith(EMPTY_CATALOG)
    actor = services.create_actor(db, ActorInput(name='No catalog link', tlp='GREEN'))
    custom = services.hunt_guide(db, 'actor', actor.id, max_tlp='GREEN', now=NOW)
    assert not custom.techniques
    assert not custom.summary.startswith(EMPTY_CATALOG)
    assert custom.tlp == 'GREEN'
    assert fallback_software(None, catalog) == ()


def test_explicit_catalog_profile_keeps_its_label_and_saved_planning_provenance(db: Session) -> None:
    """Regression: a profile's catalog fallback must not drop its label or its saved source basis."""
    actor = services.create_actor(
        db, ActorInput(name='Linked planning profile', attack_group_id='G0017', tlp='GREEN')
    )
    guide = services.hunt_guide(db, 'actor', actor.id, max_tlp='GREEN', now=NOW)
    assert guide.summary.startswith(EMPTY_CATALOG)
    assert guide.tlp == 'GREEN'
    assert all(item.software_ids for item in guide.techniques)
    with pytest.raises(LookupError):
        services.hunt_guide(db, 'actor', actor.id, max_tlp='CLEAR', now=NOW)
    package = services.create_hunt_package_from_guide(db, 'actor', actor.id, max_tlp='GREEN', now=NOW)
    assert package.tlp == 'GREEN'
    assert package.group_ref == actor.id
    view = services.get_hunt_package(db, package.id, max_tlp='GREEN')
    assert view.guide_items is not None
    assert view.guide_items.guide_hash == guide.content_hash
    assert view.guide_items.hunts
    for item, hunt in zip(view.guide_items.hunts, guide.hunts, strict=True):
        assert item.hypotheses == hunt.hypotheses
        assert item.requirements == hunt.data_requirements
        assert not item.queries
    methods = [item.target_id for item in view.items if item.kind == 'technique']
    assert len(methods) == 12
    assert set(methods) <= {item.id for item in guide.techniques}
    assert not library().groups['G0017'].techniques


def test_only_direct_loaded_software_links_and_exact_known_methods_are_used() -> None:
    """Regression: prose, reverse relationships, absent records and parent IDs cannot infer methods."""
    catalog = library()
    linked = Software('S0012', 'Linked software', 'malware', techniques=('T1059', 'T9999'))
    unrelated = Software(
        'S0013', 'Not directly linked', 'malware', techniques=('T1059.001',), groups=('G0017',)
    )
    group = replace(
        catalog.groups['G0017'],
        software=('S9999', 'S0012', 'S0012'),
        description='T1059.001 and another software name do not add relationships.',
    )
    catalog = replace(catalog, software={unrelated.id: unrelated, linked.id: linked})
    software = fallback_software(group, catalog)
    assert software == (linked,)
    assert software_methods(software) == {'T1059': ('S0012',)}
    assert fallback_software(replace(group, techniques=('T9999',)), catalog) == ()
    plan = actor_plan((), {}, attack_version='20.1', software=software, empty_catalog=True)
    assert plan.techniques == ('T1059',)
    assert not plan.playbooks
    assert not any(section.queries for section in plan.sections)
    assert not actor_plan((), {}, attack_version='20.1', software=software).techniques
    nonempty = actor_plan(('T1059.001',), {}, attack_version='20.1', software=software, empty_catalog=True)
    assert nonempty.techniques == ('T1059.001',)
    assert not nonempty.empty_catalog
    assert not nonempty.software


def test_missing_or_empty_software_still_has_an_explicit_gap() -> None:
    """Regression: an empty fallback must stay empty and tell the reader what is missing."""
    catalog = library()
    group = replace(catalog.groups['G0017'], software=('S9999',))
    assert fallback_software(group, catalog) == ()
    plan = actor_plan((), {}, attack_version='20.1', empty_catalog=True)
    assert plan.sections[0].lines[0] == EMPTY_CATALOG
    assert not plan.techniques
    assert not plan.playbooks
    assert any('No known technique IDs' in line for section in plan.sections for line in section.lines)
    empty = Software('S0012', 'Legacy software', 'malware')
    assert software_methods((empty,)) == {}
    assert any(empty.url in line for line in software_section((empty,), '20.1').lines)


def test_report_evidence_still_selects_unchanged_queries_ahead_of_software_planning(db: Session) -> None:
    """Regression: derived catalog methods must not displace or be mislabeled as linked report tags."""
    doc = report(db, 'Visible actor method', 'DO-NOT-COPY T1059.001', tlp='GREEN')
    services.link_report(db, 'G0088', ActorLinkInput(document_id=doc.id))
    guide = services.hunt_guide(db, 'actor', 'G0088', max_tlp='GREEN', now=NOW)
    assert guide.techniques[0].id == 'T1059.001'
    assert guide.techniques[0].report_ids == (doc.id,)
    assert guide.techniques[0].software_ids == ()
    assert guide.tlp == 'GREEN'
    blocks = [section for section in guide.sections if section.queries]
    template = next(template for template in TEMPLATES if template.technique_ids == ('T1059.001',))
    assert len(blocks) == 1
    assert blocks[0].queries == template.queries
    assert not any('catalog history lists' in line for line in blocks[0].lines)
    assert any(doc.id in line for line in blocks[0].lines)
    assert 'DO-NOT-COPY' not in str(asdict(guide))


def test_hidden_or_software_only_report_links_do_not_become_actor_evidence(db: Session) -> None:
    """Regression: software fallback cannot import the software's reports or bypass actor-link TLP."""
    before = services.hunt_guide(db, 'actor', 'G0088', max_tlp='CLEAR', now=NOW)
    hidden = report(db, 'HIDDEN-ACTOR-TAG', 'T1059.001', tlp='AMBER')
    software_only = report(db, 'SOFTWARE-ONLY-TAG', 'T1059.008', tlp='CLEAR')
    services.link_report(db, 'G0088', ActorLinkInput(document_id=hidden.id))
    services.link_software_report(db, 'S0002', SoftwareLinkInput(document_id=software_only.id))
    after = services.hunt_guide(db, 'actor', 'G0088', max_tlp='CLEAR', now=NOW)
    assert after == before
    assert hidden.id not in str(asdict(after))
    assert software_only.id not in str(asdict(after))


def test_software_provenance_is_stable_and_does_not_overwrite_report_evidence() -> None:
    first = Software('S0012', 'First', 'malware', techniques=('T1059.001',))
    second = Software('S0013', 'Second', 'tool', techniques=('T1059.001', 'T1059'))
    original = rank_techniques(('T1059', 'T1059.001'), {'T1059.001': ('report-a',)})
    ranked = software_ranking(original, (second, first, first))
    assert ranked == software_ranking(original, (first, second))
    assert [item.id for item in ranked] == [item.id for item in original]
    assert ranked[0].software_ids == ('S0012', 'S0013')
    assert ranked[0].report_ids == ('report-a',)
    assert ranked[0].evidence_kind == original[0].evidence_kind
    assert original[0].reason in ranked[0].reason
    assert software_ranking(original, ()) == original


def test_many_software_sources_keep_complete_ids_but_bound_the_ranking_reason() -> None:
    software = tuple(
        Software(f'S{number:04d}', f'Source {number}', 'tool', techniques=('T1059.001',))
        for number in range(100)
    )
    ranked = software_ranking(rank_techniques(('T1059.001',), {}), software)
    assert len(ranked[0].software_ids) == 100
    assert len(ranked[0].reason) < 400
    assert '88 more software records' in ranked[0].reason
