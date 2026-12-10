"""Sector ordering uses cited mappings and all exact catalog methods, with visible evidence first."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from insight import services
from insight.attack import all_techniques
from insight.hunt_guide_ranking import rank_techniques
from insight.schemas import ActorInput, ActorLinkInput, IndustryClaimInput
from insight.threat_library import Claim, library

from .test_threat_guides import report

NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)


def _group_refs(db: Session, sector: str = 'telecommunications') -> list[str]:
    guide = services.hunt_guide(db, 'industry', sector, max_tlp='GREEN', now=NOW)
    section = next(part for part in guide.sections if part.title == 'Groups known to target this sector')
    return [match[1] for line in section.lines if (match := re.search(r'\((G\d{4})\)', line))]


def test_empty_telecom_places_salt_typhoon_in_the_first_five(db: Session) -> None:
    """Regression: an alphabetic cut hid a current cited telecom group when no report was imported."""
    assert 'G1045' in _group_refs(db)


@pytest.mark.parametrize('sector', ['telecommunications', 'finance', 'government'])
def test_every_sector_catalog_group_supplies_methods_before_the_display_cap(db: Session, sector: str) -> None:
    """Regression: methods from the sixth and later source-backed groups must survive in full JSON."""
    groups = library().groups_for(sector)
    known = all_techniques()
    expected = {tid for group in groups for tid in group.techniques if tid in known}
    guide = services.hunt_guide(db, 'industry', sector, max_tlp='GREEN', now=NOW)
    assert {item.id for item in guide.techniques} == expected
    counts = Counter(tid for group in groups for tid in set(group.techniques) if tid in known)
    for item in guide.techniques:
        fields = asdict(item)
        assert fields['sector_groups'] == counts[item.id]
        assert fields['sector_group_total'] == len(groups)
    assert [counts[item.id] for item in guide.techniques] == sorted(counts.values(), reverse=True)


def test_finance_and_government_have_distinct_primary_technique_sets(db: Session) -> None:
    """Regression: separate sector evidence cannot collapse to the same alphabetical group sample."""
    finance = services.hunt_guide(db, 'industry', 'finance', max_tlp='GREEN', now=NOW)
    government = services.hunt_guide(db, 'industry', 'government', max_tlp='GREEN', now=NOW)
    assert len(finance.techniques) >= 12
    assert len(government.techniques) >= 12
    assert {item.id for item in finance.techniques[:12]} != {item.id for item in government.techniques[:12]}


def test_sector_source_strength_then_link_recency_then_catalog_date(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: more old links and an alphabetic name cannot outrank stronger or fresher evidence."""
    import insight.services.hunt_guide_industries as module

    specifications = (
        ('G0008', 'A MISP group', 'misp-galaxy', '2026-12-01', (1, 2, 3, 4)),
        ('G0009', 'B old linked group', 'attack', '2026-12-01', (10, 11, 12)),
        ('G1045', 'Z recent linked group', 'attack', '2025-01-01', (2,)),
        ('G0016', 'Y same recent newer catalog', 'attack', '2026-01-01', (2,)),
        ('G0049', 'C unlinked group', 'attack', '2026-12-03', ()),
        ('G0046', 'A local claim with ATT&CK profile', 'analyst', '2026-12-04', (0,)),
    )
    candidates = {}
    for ref, name, source, modified, ages in specifications:
        subject = services.resolve_group(db, ref)
        assert subject.catalog is not None
        catalog_group = replace(subject.catalog, modified=modified)
        subject = replace(subject, name=name, catalog=catalog_group)
        claim = Claim(('telecommunications',), source, 'Synthetic cited target mapping.', catalog_group.url)
        candidates[ref] = (subject, [claim], 'CLEAR')
        for age in ages:
            doc = report(db, f'Linked source {ref} {age}', 'Routine bulletin.', tlp='CLEAR')
            doc.created_at = (NOW - timedelta(days=age)).isoformat()
            services.link_report(db, ref, ActorLinkInput(document_id=doc.id, tlp='CLEAR'))
    db.flush()
    monkeypatch.setattr(module, '_candidates', lambda _db, _ref, _limit: (candidates, []))
    assert _group_refs(db) == ['G0016', 'G1045', 'G0009', 'G0049', 'G0008']


def test_equal_source_and_dates_use_exact_ids_instead_of_display_names(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: display names must not break ties between otherwise equal source evidence."""
    import insight.services.hunt_guide_industries as module

    candidates = {}
    for ref, name in (('G0016', 'A first alphabetically'), ('G0009', 'Z last alphabetically')):
        subject = services.resolve_group(db, ref)
        assert subject.catalog is not None
        catalog_group = replace(subject.catalog, modified='2026-12-03')
        claim = Claim(('telecommunications',), 'attack', 'Synthetic cited mapping.', catalog_group.url)
        candidates[ref] = (replace(subject, name=name, catalog=catalog_group), [claim], 'CLEAR')
        doc = report(db, f'Explicit source {ref}', 'Routine bulletin.', tlp='CLEAR')
        doc.created_at = (NOW - timedelta(days=1)).isoformat()
        services.link_report(db, ref, ActorLinkInput(document_id=doc.id, tlp='CLEAR'))
    db.flush()
    monkeypatch.setattr(module, '_candidates', lambda _db, _ref, _limit: (candidates, []))
    assert _group_refs(db) == ['G0009', 'G0016']


def test_sector_prevalence_follows_report_evidence_and_counts_each_group_once() -> None:
    """Regression: common sector methods must beat a rarer starter, without burying a report tag."""
    reported, prevalent, starter, unrelated = 'T1059.008', 'T1082', 'T1003.001', 'T1059.003'
    groups = ((prevalent, prevalent, starter), (prevalent,), (prevalent, unrelated, 'T9999'))
    ranked = rank_techniques(
        (prevalent, starter),
        {reported: ('visible-report',)},
        sector_techniques=groups,
        group_techniques=groups,
        playbook_ids=(starter,),
    )
    assert [item.id for item in ranked] == [reported, prevalent, starter]
    assert [(item.sector_groups, item.sector_group_total) for item in ranked] == [(0, 3), (3, 3), (1, 3)]
    assert ranked[0].report_ids == ('visible-report',)
    assert 'Listed for 0 of 3 cited sector catalog groups' in ranked[0].reason
    ordinary = rank_techniques((prevalent, starter), {})
    assert all(item.sector_groups is None and item.sector_group_total is None for item in ordinary)


def test_catalog_aliases_do_not_inflate_prevalence_or_drop_omitted_claim_labels(db: Session) -> None:
    """Regression: a restricted alias can add handling context without counting the same catalog twice."""
    before = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    actor = services.create_actor(
        db, ActorInput(name='PRIVATE local Salt alias', attack_group_id='G1045', tlp='AMBER')
    )
    services.record_industry_claim(
        db,
        actor.id,
        IndustryClaimInput(
            industry='telecommunications', citation_url='https://example.org/private-claim', tlp='AMBER'
        ),
    )
    hidden = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    visible = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='AMBER', now=NOW)
    assert hidden == before
    assert visible.tlp == 'AMBER'
    assert visible.techniques == before.techniques
    content = str(asdict(visible))
    assert 'PRIVATE local Salt alias' not in content
    assert 'Shows 5 of 27 cited groups' in content


def test_visible_removal_changes_sector_counts_and_preserves_its_label(db: Session) -> None:
    """Regression: only an authorized removal may change the sector denominator or method counts."""
    before = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    services.record_industry_claim(
        db,
        'G1045',
        IndustryClaimInput(
            industry='telecommunications', decision='removed', reason='PRIVATE removal', tlp='AMBER'
        ),
    )
    assert services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW) == before
    after = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='AMBER', now=NOW)
    groups = [group for group in library().groups_for('telecommunications') if group.id != 'G1045']
    counts = Counter(tid for group in groups for tid in set(group.techniques))
    assert after.tlp == 'AMBER'
    assert all(item.sector_group_total == len(groups) for item in after.techniques)
    assert all(item.sector_groups == counts[item.id] for item in after.techniques)
    assert 'PRIVATE removal' not in str(asdict(after))


def test_hidden_old_future_superseded_and_name_only_reports_do_not_change_order(db: Session) -> None:
    """Regression: recency is based on current visible explicit links, never private or name-only evidence."""
    before = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    for title, doc_tlp, link_tlp, age in (
        ('Private report', 'AMBER', 'CLEAR', 1),
        ('Private link', 'CLEAR', 'AMBER', 1),
        ('Old report', 'CLEAR', 'CLEAR', 31),
        ('Future report', 'CLEAR', 'CLEAR', -1),
    ):
        doc = report(db, title, 'T1059.001', tlp=doc_tlp)
        doc.created_at = (NOW - timedelta(days=age)).isoformat()
        services.link_report(db, 'G0049', ActorLinkInput(document_id=doc.id, tlp=link_tlp))
    old = report(db, 'Old revision', 'T1059.003', tlp='CLEAR', key='sector-ranking-revision')
    old.created_at = (NOW - timedelta(days=1)).isoformat()
    services.link_report(db, 'G0049', ActorLinkInput(document_id=old.id, tlp='CLEAR'))
    current = report(db, 'Current unlinked revision', 'T1059.008', tlp='CLEAR', key='sector-ranking-revision')
    current.created_at = (NOW - timedelta(days=1)).isoformat()
    named = report(db, 'OilRig named', 'OilRig was mentioned without an analyst link.', tlp='CLEAR')
    named.created_at = (NOW - timedelta(days=1)).isoformat()
    db.flush()
    assert services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW) == before
    visible = report(db, 'Explicit public link', 'Routine bulletin.', tlp='CLEAR')
    visible.created_at = (NOW - timedelta(days=1)).isoformat()
    services.link_report(db, 'G0049', ActorLinkInput(document_id=visible.id, tlp='CLEAR'))
    assert _group_refs(db)[0] == 'G0049'


@pytest.mark.parametrize('bad', ['', 'unknown', '2026-02-30', '2026-13-01', '0001-01-01T00:00:00+01:00'])
def test_invalid_dates_carry_no_recency(bad: str) -> None:
    from insight.services.industry_briefs import _date_order

    assert _date_order(bad) == 0


@pytest.mark.parametrize(
    'bad',
    [
        '',
        'unknown',
        '2026-02-30',
        '2026-13-01',
        '20261203',
        '2026-W49-4',
        '2026-12-03T00:00:00',
        '２０２６-１２-０３',
    ],
)
def test_catalog_dates_require_the_canonical_ascii_calendar_form(bad: str) -> None:
    """Regression: ranking must not assign recency to catalog dates whose displayed date is unknown."""
    from insight.services.hunt_guide_industries import _catalog_date_order

    assert _catalog_date_order(bad) == 0


def test_date_order_compares_calendar_instants_without_float_rounding() -> None:
    from insight.services.industry_briefs import _date_order

    instant = _date_order('2026-01-02T00:00:00+00:00')
    assert instant == _date_order('2026-01-01T19:00:00-05:00') == _date_order('2026-01-02')
    assert instant + 1 == _date_order('2026-01-02T00:00:00.000001Z')


@pytest.mark.parametrize('recent_count', [20, 100])
def test_report_used_only_for_group_order_keeps_its_label_beyond_the_report_cap(
    db: Session, recent_count: int
) -> None:
    """Regression: omitted reports can affect group order but cannot lose TLP or supply hidden tags."""
    linked = report(db, 'PRIVATE ordering source', 'T1059.008', tlp='AMBER')
    linked.created_at = (NOW - timedelta(days=2)).isoformat()
    services.link_report(db, 'G0049', ActorLinkInput(document_id=linked.id, tlp='CLEAR'))
    for offset in range(recent_count):
        doc = report(db, f'Telecommunications bulletin {offset}', 'Routine bulletin.', tlp='CLEAR')
        doc.created_at = (NOW - timedelta(minutes=offset + 1)).isoformat()
    db.flush()
    public = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='GREEN', now=NOW)
    restricted = services.hunt_guide(db, 'industry', 'telecommunications', max_tlp='AMBER', now=NOW)
    assert public.tlp == 'CLEAR'
    assert restricted.tlp == 'AMBER'
    first = next(part for part in restricted.sections if part.title == 'Groups known to target this sector')
    assert first.lines[0].startswith('Rank 1: OilRig (G0049)')
    assert linked.id not in str(asdict(restricted))
    assert 'PRIVATE ordering source' not in str(asdict(restricted))
    assert all(not item.report_ids for item in restricted.techniques)
    assert _group_refs(db)[0] != 'G0049'
