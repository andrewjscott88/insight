"""Actor playbooks only use current explicit links, preserve TLP and keep queries out of package prose."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import HuntGuide
from insight.models import AuditEvent
from insight.schemas import ActorInput, ActorLinkInput
from insight.services import actors, hunt_guides
from insight.services.hunt_guides import _guide_parts
from insight.threat_library import library

from .test_threat_guides import report

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)


def _playbooks(guide: HuntGuide) -> list[str]:
    return [section.title for section in guide.sections if section.queries]


def test_hidden_named_superseded_and_removed_tags_never_change_public_playbooks(db: Session) -> None:
    """Regression: actor selection must not promote private evidence or mere names in unrelated reports."""
    before = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    secret = report(db, 'Private actor evidence', 'T1059.001', tlp='AMBER')
    restricted_link = report(db, 'Private link', 'T1053.005', tlp='CLEAR')
    old = report(db, 'Old linked revision', 'T1059.001', tlp='CLEAR', key='revised')
    report(db, 'Current unlinked revision', 'T1059.001', tlp='CLEAR', key='revised')
    removed = report(db, 'Removed tag', 'T1059.001', tlp='CLEAR')
    services.untag_technique(db, removed.id, 'T1059.001')
    for document, label in ((secret, 'CLEAR'), (restricted_link, 'AMBER'), (old, 'CLEAR')):
        services.link_report(db, 'G1054', ActorLinkInput(document_id=document.id, tlp=label))
    for n in range(4):
        report(db, f'MirrorFace named candidate {n}', 'T1059.001 T1053.005', tlp='CLEAR')
    after = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    assert after == before
    services.link_report(db, 'G1054', ActorLinkInput(document_id=removed.id, tlp='CLEAR'))
    without_tag = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    assert _playbooks(without_tag) == _playbooks(before)
    assert all('T1059.001' not in line for s in without_tag.sections for line in s.lines)


def test_linked_tag_changes_selection_and_label_without_publisher_text_or_writes(db: Session) -> None:
    """Regression: report-only techniques need explicit report provenance, not catalog attribution."""
    document = report(db, 'Current linked evidence', 'PRIVATE-PROSE T1059.001', tlp='GREEN')
    services.link_report(
        db, 'G1054', ActorLinkInput(document_id=document.id, note='PRIVATE-NOTE', tlp='GREEN')
    )
    before = db.scalar(select(func.count()).select_from(AuditEvent))
    guide = services.hunt_guide(db, 'actor', 'G1054', max_tlp='GREEN', now=NOW)
    first = next(s for s in guide.sections if s.queries)
    assert guide.tlp == 'GREEN'
    assert any('T1059.001 is tagged on 1 current linked report' in line for line in first.lines)
    assert any(document.id in line for line in first.lines)
    assert not any('catalog history lists' in line for line in first.lines)
    assert all('PRIVATE-' not in line for section in guide.sections for line in section.lines)
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    public = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    assert public.tlp == 'CLEAR'
    assert all(document.id not in line for section in public.sections for line in section.lines)


def test_report_beyond_twenty_cannot_promote_its_technique(db: Session) -> None:
    """Regression: a technique outside the displayed report cap must not silently drive a playbook."""
    for n in range(21):
        doc = report(db, f'Linked report {n}', 'T1059.001' if n == 20 else 'No technique tag.', tlp='CLEAR')
        doc.created_at = (NOW - timedelta(days=n)).isoformat()
        services.link_report(db, 'G1054', ActorLinkInput(document_id=doc.id, tlp='CLEAR'))
    guide = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    assert any(
        'latest 20 current linked reports' in line for section in guide.sections for line in section.lines
    )
    assert all('T1059.001' not in line for section in guide.sections for line in section.lines)


def test_full_library_procedure_prose_does_not_infer_more_actor_methods(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    lib = library()
    before = services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW)
    group = replace(
        lib.groups['G1054'], procedures={'T1059.001': 'PowerShell text must not create a mapping.'}
    )
    full = replace(lib, edition='full', groups={**lib.groups, 'G1054': group})
    monkeypatch.setattr(actors, 'library', lambda: full)
    monkeypatch.setattr(hunt_guides, 'library', lambda: full)
    assert services.hunt_guide(db, 'actor', 'G1054', max_tlp='CLEAR', now=NOW) == before


def test_sparse_analyst_actor_has_no_filler_and_nonactor_plans_keep_existing_steps(db: Session) -> None:
    actor = services.create_actor(db, ActorInput(name='Synthetic actor', tlp='CLEAR'))
    guide = services.hunt_guide(db, 'actor', actor.id, max_tlp='CLEAR', now=NOW)
    assert not _playbooks(guide)
    assert any('No reviewed playbook matches' in line for s in guide.sections for line in s.lines)
    for kind, ref in (('theme', 'ransomware'), ('software', 'S0154'), ('industry', 'healthcare')):
        other = services.hunt_guide(db, kind, ref, max_tlp='CLEAR', now=NOW)
        assert not _playbooks(other)
        assert any(s.title == 'Behaviours to check' for s in other.sections)


def test_saved_actor_package_keeps_selected_techniques_and_whole_typed_queries(db: Session) -> None:
    """Regression: the package used to discard every example and truncate the guide's planning text."""
    guide, _, techniques, _ = _guide_parts(db, 'actor', 'G0069', max_tlp='CLEAR', now=NOW)
    assert techniques == tuple(item.id for item in guide.techniques)
    assert {'T1059.001', 'T1003.001', 'T1053.005', 'T1560.001'} <= set(techniques[:12])
    saved = services.create_hunt_package_from_guide(db, 'actor', 'G0069', max_tlp='CLEAR', now=NOW)
    package = services.get_hunt_package(db, saved.id, max_tlp='CLEAR')
    assert set(techniques[:12]) == {item.target_id for item in package.items if item.kind == 'technique'}
    assert package.guide_items is not None
    stored = package.guide_items.hunts
    assert stored
    assert any(item.queries for item in stored)
    for item, hunt in zip(stored, guide.hunts, strict=True):
        assert (item.id, item.title, item.template_id) == (hunt.id, hunt.title, hunt.template_id)
        assert item.hypotheses == hunt.hypotheses
        assert item.requirements == hunt.data_requirements
        assert item.queries == hunt.detections
        for query in item.queries:
            assert query.text not in package.hypothesis
            assert query.verification == 'unverified'
