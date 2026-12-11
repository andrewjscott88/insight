"""Sector group order and technique prevalence retain current evidence and every sharing boundary."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import HuntGuide
from insight.models import IndustryClaim
from insight.schemas import ActorLinkInput, IndustryClaimInput
from insight.services import hunt_guide_industries as module
from insight.services.actors import GroupSubject
from insight.threat_library import Claim, library

from .test_threat_guides import report

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)


def _candidate(
    ref: str,
    source: str = 'attack',
    *,
    modified: str = '2026-01-01',
    techniques: tuple[str, ...] = ('T1059.001',),
) -> tuple[GroupSubject, list[Claim], str]:
    claim = Claim(('telecommunications',), source, 'Synthetic sector claim.', 'https://example.org/source')
    group = replace(
        library().groups['G0016'],
        id=ref,
        name=f'Synthetic {ref}',
        modified=modified,
        techniques=techniques,
        claims=(claim,),
    )
    return GroupSubject(ref, 'catalog', group.name, (), '', 'CLEAR', group), [claim], 'CLEAR'


def _groups(guide: HuntGuide) -> tuple[str, ...]:
    return next(
        section.lines for section in guide.sections if section.title == 'Groups known to target this sector'
    )


def test_group_order_uses_claim_source_then_link_recency_then_catalog_date() -> None:
    candidates = {
        'G9001': _candidate('G9001', 'misp-galaxy', modified='2026-12-01'),
        'G9002': _candidate('G9002', modified='2026-10-01'),
        'G9003': _candidate('G9003', modified='2026-01-01'),
        'G9004': _candidate('G9004', 'analyst', modified='2026-12-02'),
    }
    latest = {'G9001': '2026-12-03', 'G9003': '2026-12-01', 'G9004': '2026-12-04'}
    assert module._group_order(candidates, latest) == ['G9003', 'G9002', 'G9001', 'G9004']
    assert module._group_order(candidates, {}) == ['G9002', 'G9003', 'G9001', 'G9004']
    subject, claims, label = candidates['G9001']
    candidates['G9001'] = (subject, [*claims, candidates['G9002'][1][0]], label)
    assert module._group_order(candidates, latest)[0] == 'G9001'


def test_equal_evidence_uses_ids_and_missing_or_bad_dates_remain_unknown() -> None:
    candidates = {'G9002': _candidate('G9002', modified='bad'), 'G9001': _candidate('G9001', modified='')}
    subject, claims, label = candidates['G9001']
    candidates['G9001'] = (replace(subject, name='Zulu', catalog=None), claims, label)
    assert module._group_order(candidates, {}) == ['G9001', 'G9002']
    assert module._group_order(
        candidates,
        {'G9001': '2026-12-01T12:00:00+00:00', 'G9002': '2026-12-01T08:00:00-04:00'},
    ) == ['G9001', 'G9002']
    assert module._date_text('bad') == 'unknown'
    assert module._date_text('0001-01-01T00:00:00+23:59') == 'unknown'
    assert module._date_text('2026-12-01') == '2026-12-01'


def test_every_sector_group_supplies_methods_even_when_not_in_the_display_five(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a sixth group's unique method disappeared before technique ranking even started."""
    candidates = {f'G900{n}': _candidate(f'G900{n}') for n in range(1, 6)}
    candidates['G9006'] = _candidate('G9006', techniques=('T1059.008', 'T1059.008'))

    def selected(
        db: Session, industry: str, max_tlp: str | None
    ) -> tuple[dict[str, tuple[GroupSubject, list[Claim], str]], list[IndustryClaim]]:
        assert industry == 'telecommunications'
        assert max_tlp == 'CLEAR'
        return candidates, []

    monkeypatch.setattr(module, '_candidates', selected)
    guide = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='CLEAR', now=NOW)
    assert not any('G9006' in line for line in _groups(guide))
    assert all('MITRE ATT&CK: https://example.org/source' in line for line in _groups(guide)[:5])
    methods = {item.id: item for item in guide.techniques}
    assert set(methods) == {'T1059.001', 'T1059.008'}
    assert methods['T1059.001'].catalog_groups == 5
    assert methods['T1059.008'].catalog_groups == 1
    assert all(item.catalog_group_total == 6 for item in methods.values())
    assert not any(section.queries for section in guide.sections)


def test_alias_records_do_not_multiply_catalog_prevalence_and_empty_actors_remain_in_the_count() -> None:
    original = _candidate('G9001')
    subject, claims, label = original
    candidates = {
        'G9001': original,
        'analyst-copy': (replace(subject, ref='analyst-copy', kind='analyst'), claims, label),
        'manual-only': (replace(subject, ref='manual-only', kind='analyst', catalog=None), claims, label),
    }
    assert module._sector_methods(candidates) == (('T1059.001',), ())
    assert module._sector_methods({}) == ()


def test_salt_typhoon_is_in_the_bundled_telecommunications_top_five(db: Session) -> None:
    """Regression: alphabetic names displaced sourced, recently updated telecommunications groups."""
    guide = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='CLEAR', now=NOW)
    assert any('Salt Typhoon (G1045).' in line for line in _groups(guide)[:5])
    assert len(guide.techniques) > 12
    total = len(library().groups_for('telecommunications'))
    assert all(item.catalog_group_total == total for item in guide.techniques)
    assert any(
        'including groups outside the first five' in line
        for section in guide.sections
        for line in section.lines
    )


def test_link_recency_precedes_report_counts_and_hidden_changes_do_not_leak(db: Session) -> None:
    """Regression: private links and hidden reports must not change a public group's rank or hash."""
    for n in range(3):
        doc = report(db, f'Older explicit link {n}', f'Synthetic linked record {n}.', tlp='CLEAR')
        doc.created_at = (NOW - timedelta(days=10 + n)).isoformat()
        services.link_report(db, 'G1059', ActorLinkInput(document_id=doc.id, tlp='CLEAR'))
    recent = report(db, 'Recent explicit link', 'Synthetic recent link.', tlp='CLEAR')
    recent.created_at = (NOW - timedelta(days=2)).isoformat()
    services.link_report(db, 'G1045', ActorLinkInput(document_id=recent.id, tlp='CLEAR'))
    baseline = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    assert _groups(baseline)[0].startswith('Salt Typhoon (G1045). Rank 1.')
    for title, age, label, link_label in (
        ('PRIVATE report', 1, 'AMBER', 'CLEAR'),
        ('PRIVATE association', 0, 'CLEAR', 'AMBER'),
        ('Future report', -1, 'CLEAR', 'CLEAR'),
        ('Old report', 31, 'CLEAR', 'CLEAR'),
    ):
        doc = report(db, title, f'Synthetic {title}.', tlp=label)
        doc.created_at = (NOW - timedelta(days=age)).isoformat()
        services.link_report(db, 'G1059', ActorLinkInput(document_id=doc.id, tlp=link_label))
    old = report(db, 'Old revision', 'Synthetic superseded source.', tlp='CLEAR', key='r11-revision')
    old.created_at = (NOW - timedelta(hours=1)).isoformat()
    services.link_report(db, 'G1059', ActorLinkInput(document_id=old.id, tlp='CLEAR'))
    report(db, 'New revision', 'Synthetic unlinked replacement.', tlp='CLEAR', key='r11-revision')
    public = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    assert public == baseline
    private = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='AMBER', now=NOW)
    assert private.tlp == 'AMBER'
    assert _groups(private)[0].startswith('NIMBUS MANTICORE (G1059). Rank 1.')


def test_visible_removal_changes_full_sector_prevalence_under_its_own_label(db: Session) -> None:
    baseline = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    services.record_industry_claim(
        db,
        'G1045',
        IndustryClaimInput(
            industry='telecommunications', decision='removed', reason='PRIVATE decision.', tlp='AMBER'
        ),
    )
    public = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    restricted = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='AMBER', now=NOW)
    assert public == baseline
    assert restricted.tlp == 'AMBER'
    total = baseline.techniques[0].catalog_group_total - 1
    assert all(item.catalog_group_total == total for item in restricted.techniques)
    assert not any('Salt Typhoon' in line or 'PRIVATE' in line for line in _groups(restricted))
