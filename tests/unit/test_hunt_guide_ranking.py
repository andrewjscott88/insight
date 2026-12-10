"""Ranking regressions cover evidence priority, bounds, all nine entry points and private evidence."""

from __future__ import annotations

from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from io import BytesIO

import pytest
from pypdf import PdfReader
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import services
from insight.attack import all_techniques
from insight.hunt_guide import GuideSection, HuntGuide, bounded, to_markdown, to_pdf
from insight.hunt_guide_plan import planning_sections
from insight.hunt_guide_ranking import rank_techniques
from insight.models import Entity
from insight.schemas import ActorLinkInput, CampaignInput, SoftwareLinkInput, ThreatLinkInput
from insight.threat_library import Software

from .test_threat_guides import report

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)


def test_linked_unsupported_technique_beats_every_catalog_starter() -> None:
    """Regression: a report-backed network method was buried behind selected Windows templates."""
    ranked = rank_techniques(
        ('T1003.001', 'T1059.001', 'T1059.008'), {'T1059.008': ('visible-b', 'visible-a', 'visible-a')}
    )
    assert ranked[0].id == 'T1059.008'
    assert ranked[0].report_ids == ('visible-a', 'visible-b')
    assert not ranked[0].has_playbook
    assert '2 current selected reports' in ranked[0].reason


def test_playbook_then_inverse_frequency_then_tactic_spread_with_stable_id_ties() -> None:
    common, rare, unsupported = 'T1059.001', 'T1059.003', 'T1059.008'
    ranked = rank_techniques(
        (common, rare, unsupported),
        {},
        group_techniques=((common, common, rare), (common,), (common,)),
        playbook_ids=(common, rare),
    )
    assert [item.id for item in ranked] == [rare, common, unsupported]
    assert (ranked[0].catalog_groups, ranked[0].catalog_group_total) == (1, 3)
    ids = ('T1059.003', 'T1082', 'T1003.001', 'T1059.001')
    spread = rank_techniques(ids, {}, group_techniques=(), playbook_ids=())
    assert [item.id for item in spread] == ['T1003.001', 'T1059.001', 'T1082', 'T1059.003']
    assert rank_techniques(reversed(ids), {}, group_techniques=(), playbook_ids=()) == spread


def test_empty_unknown_and_parent_tags_do_not_invent_specific_methods() -> None:
    ranked = rank_techniques(('T1059', 'T9999'), {'T9999': ('ref',), 'T1059.001': ()})
    assert [item.id for item in ranked] == ['T1059']
    assert not ranked[0].has_playbook
    assert rank_techniques((), {}) == ()


def test_software_sources_only_annotate_existing_ranked_candidates() -> None:
    """Regression: software provenance must not add methods or change report priority or group counts."""
    common, fallback, reported, absent = 'T1059.001', 'T1003.001', 'T1059.008', 'T1082'
    ids = (common, fallback, reported)
    reports = {reported: ('visible-b', 'visible-a', 'visible-a')}
    groups = ((common, common), (common, fallback))
    starters = (common, fallback)
    source = Software('S9999', 'Synthetic source', 'tool', techniques=(fallback, reported, absent))
    sources = dict.fromkeys(source.techniques, (source,))
    before = rank_techniques(
        ids, reports, evidence_kind='linked report', group_techniques=groups, playbook_ids=starters
    )
    after = rank_techniques(
        ids,
        reports,
        evidence_kind='linked report',
        group_techniques=groups,
        playbook_ids=starters,
        software_sources=sources,
    )
    assert [item.id for item in after] == [reported, fallback, common]
    assert [item.id for item in after] == [item.id for item in before]
    assert after[0].report_ids == ('visible-a', 'visible-b')
    assert after[0].evidence_kind == 'linked report'
    for original, annotated in zip(before, after, strict=True):
        assert replace(annotated, reason=original.reason) == original
        if original.id in sources:
            assert annotated.reason == original.reason + ' Software-derived from S9999 (Synthetic source).'
        else:
            assert annotated.reason == original.reason
    assert absent not in {item.id for item in after}
    assert rank_techniques((), {}, software_sources=sources) == ()


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
def test_salt_typhoon_report_only_network_method_prints_with_evidence(db: Session, format: str) -> None:
    """Regression: the issue's G1045/T1059.008 case must appear in every export."""
    doc = report(db, 'Network method', 'PRIVATE-PROSE T1059.008', tlp='GREEN')
    services.link_report(db, 'G1045', ActorLinkInput(document_id=doc.id))
    guide = services.hunt_guide(db, 'actor', 'G1045', max_tlp='GREEN', now=NOW)
    assert guide.techniques[0].id == 'T1059.008'
    assert guide.techniques[0].report_ids == (doc.id,)
    assert guide.tlp == 'GREEN'
    if format == 'json':
        content = str(asdict(guide))
        assert len(guide.techniques) > 12
    elif format == 'md':
        content = to_markdown(guide)
    else:
        content = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert 'T1059.008' in content
    assert 'Rank 1' in content
    assert 'Tactic: Execution' in content
    assert 'PRIVATE-PROSE' not in content


def test_all_nine_kinds_rank_visible_report_tags_first(db: Session) -> None:
    """Regression: theme and software plans previously ignored tagged report methods entirely."""
    doc = report(
        db,
        'Ransomware telecommunications bulletin',
        'Ransomware telecommunications CVE-2026-12345 public proof of concept. T1059.008.',
        tlp='CLEAR',
    )
    doc.created_at = (NOW - timedelta(days=1)).isoformat()
    services.link_report(db, 'G1045', ActorLinkInput(document_id=doc.id))
    services.link_software_report(db, 'S0154', SoftwareLinkInput(document_id=doc.id))
    campaign = services.create_campaign(db, CampaignInput(name='Synthetic ranking case', tlp='CLEAR'))
    services.link_threat(
        db,
        'campaign',
        campaign.id,
        ThreatLinkInput(target_kind='document', target_id=doc.id, tlp='CLEAR'),
    )
    entity = db.scalar(select(Entity).where(Entity.value == 'CVE-2026-12345'))
    assert entity is not None
    cases = (
        ('actor', 'G1045'),
        ('software', 'S0154'),
        ('theme', 'ransomware'),
        ('industry', 'telecommunications'),
        ('document', doc.id),
        ('cve', entity.value),
        ('exploit', entity.value),
        ('indicator', entity.id),
        ('campaign', campaign.id),
    )
    for kind, ref in cases:
        guide = services.hunt_guide(db, kind, ref, max_tlp='CLEAR', now=NOW)
        assert guide.techniques, kind
        assert guide.techniques[0].id == 'T1059.008', kind
        assert guide.techniques[0].report_ids == (doc.id,), kind
        assert guide.tlp == 'CLEAR', kind


def test_hidden_link_removed_tag_and_old_revision_never_change_public_ranking(db: Session) -> None:
    """Regression: ranking inputs and full JSON must preserve the same visibility boundary as prose."""
    before = services.hunt_guide(db, 'actor', 'G1045', max_tlp='GREEN', now=NOW)
    secret = report(db, 'SECRET evidence', 'T1059.001', tlp='AMBER')
    link = report(db, 'Restricted link', 'T1059.003', tlp='CLEAR')
    old = report(db, 'Old revision', 'T1059.008', tlp='CLEAR', key='ranking-revision')
    report(db, 'New unlinked revision', 'T1059.001', tlp='CLEAR', key='ranking-revision')
    removed = report(db, 'Removed tag', 'T1059.006', tlp='CLEAR')
    services.untag_technique(db, removed.id, 'T1059.006')
    for item, label in ((secret, 'CLEAR'), (link, 'AMBER'), (old, 'CLEAR'), (removed, 'CLEAR')):
        services.link_report(db, 'G1045', ActorLinkInput(document_id=item.id, tlp=label))
    after = services.hunt_guide(db, 'actor', 'G1045', max_tlp='GREEN', now=NOW)
    assert after.techniques == before.techniques
    assert all(not item.report_ids for item in after.techniques)
    assert secret.id not in str(asdict(after))
    assert link.id not in str(asdict(after))
    assert old.id not in str(asdict(after))
    assert 'SECRET' not in str(asdict(after))


def test_all_report_techniques_survive_display_and_text_caps() -> None:
    """Regression: the primary twelve-item cap cannot hide the other cited report techniques."""
    ids = tuple(all_techniques())
    ranked = rank_techniques(ids, dict.fromkeys(ids, ('synthetic-report',)))
    guide = bounded(
        HuntGuide(
            'document',
            'synthetic',
            'Synthetic maximal report',
            'A bounded plan.',
            'CLEAR',
            NOW.isoformat(),
            (
                GuideSection('Long source context', ('x' * 1_200,) * 150),
                *planning_sections(ids, ranking=ranked),
                GuideSection('Gaps and limits', ('No search or rule has run.',)),
            ),
            ranked,
        )
    )
    text = '\n'.join(line for section in guide.sections for line in section.lines)
    assert len(guide.techniques) == len(ids)
    assert all(tid in text for tid in ids)
    assert 'No search or rule has run.' in text
    assert 'Additional report techniques' in to_markdown(guide)
    assert any(section.title == 'Guide size limit' for section in guide.sections)
    assert len(next(s for s in guide.sections if s.title == 'Techniques and sources').lines) < 30
