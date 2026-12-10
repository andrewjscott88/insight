"""Catalog context is sourced, bounded and distinct from activity in the reader's systems."""

from __future__ import annotations

from dataclasses import asdict, replace
from io import BytesIO

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from tests.quality.fixture_db import FIXED_NOW, fixture_db, isolated_catalog

from insight import services
from insight.hunt_guide import HuntGuide, to_markdown, to_pdf
from insight.hunt_guide_context import (
    MAX_CONTEXT_CHARACTERS,
    MAX_CONTEXT_LINES,
    MAX_LINE_CHARACTERS,
    SectorDecision,
    actor_context,
    software_context,
)
from insight.industries import BY_KEY
from insight.models import AuditEvent
from insight.schemas import ActorInput, IndustryClaimInput
from insight.services import actors, hunt_guides
from insight.threat_library import Campaign, Claim, library

from .test_threat_guides import report


def _why(guide: HuntGuide) -> str:
    return '\n'.join(
        next(section.lines for section in guide.sections if section.title == 'Why this hunt matters')
    )


@pytest.mark.parametrize('kind', ['actor', 'software'])
def test_every_bundled_description_is_shown_in_full_with_its_source_id(kind: str) -> None:
    """Regression: actor and software descriptions were loaded but omitted from every hunt guide."""
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=False, now=FIXED_NOW) as db:
        items = catalog.groups if kind == 'actor' else catalog.software
        assert len(items) == (178 if kind == 'actor' else 842)
        for ref, item in items.items():
            guide = services.hunt_guide(db, kind, ref, max_tlp='CLEAR', now=FIXED_NOW)
            why = next(section for section in guide.sections if section.title == 'Why this hunt matters')
            description = ' '.join(item.description.split())
            assert description
            assert any(description in line and f'attack:{ref}' in line for line in why.lines), ref
            context_lines = why.lines
            if kind == 'actor' and not catalog.groups[ref].techniques:
                assert why.lines[:2] == (
                    'No direct techniques are listed for this group in the ATT&CK catalog.',
                    'Software-derived leads use methods of software linked in the catalog. '
                    'These links do not show which methods the group used.',
                )
                context_lines = why.lines[2:]
            assert context_lines
            assert all(line.startswith('Source id: ') for line in context_lines)
            assert len(why.lines) <= MAX_CONTEXT_LINES
            assert sum(map(len, why.lines)) <= MAX_CONTEXT_CHARACTERS
            assert all(len(line) <= MAX_LINE_CHARACTERS for line in why.lines)
            assert not any(
                'Text shortened' in line or 'Further context was omitted' in line for line in why.lines
            )


def test_bundled_sector_campaign_and_software_relationships_keep_their_source_ids() -> None:
    with isolated_catalog() as catalog:
        sector_groups, campaign_groups = 0, 0
        for group in catalog.groups.values():
            lines = actor_context(catalog, ref=group.id, description=group.description, group=group)
            if group.claims:
                sector_groups += 1
                for claim in group.claims:
                    for sector in claim.industries:
                        assert any(
                            f'Source id: {claim.source}:{group.id}.' in line
                            and 'Catalog sector claims' in line
                            and BY_KEY[sector].name in line
                            for line in lines
                        )
            if group.campaigns:
                campaign_groups += 1
                for campaign in group.campaigns:
                    matching = [line for line in lines if f'Source id: attack:{campaign.id}.' in line]
                    assert len(matching) == 1
                    assert campaign.name in matching[0]
                    for value in (campaign.first_seen, campaign.last_seen):
                        if value:
                            assert value in matching[0]
            for software_id in group.software:
                assert any(
                    f'Source id: attack:{group.id}, attack:{software_id}.' in line
                    and 'Catalog linked software:' in line
                    for line in lines
                )
        assert sector_groups == 127
        assert campaign_groups == 19


@pytest.mark.parametrize('first', ['', '2026-13-01', '20261209', '2026-W01-1'])
def test_missing_or_malformed_campaign_dates_stay_unknown(first: str) -> None:
    catalog = library()
    group = replace(
        catalog.groups['G0016'],
        modified='2099-12-31',
        campaigns=(Campaign('C0001', 'Synthetic campaign', first, '2020-05-01'),),
    )
    lines = actor_context(catalog, ref=group.id, description=group.description, group=group)
    campaign = next(line for line in lines if 'Catalog campaign attributed' in line)
    assert 'Campaign first seen: unknown; last seen: 2020-05-01.' in campaign
    assert '2099-12-31' not in campaign
    assert any('Catalog record updated: 2099-12-31 (record date).' in line for line in lines)
    assert not any('Actor first seen:' in line or 'Actor last seen:' in line for line in lines)


def test_software_never_borrows_related_actor_sectors_campaigns_or_dates() -> None:
    """Regression: an actor's catalog history is not direct evidence about every tool that actor used."""
    catalog = library()
    group = replace(
        catalog.groups['G0016'],
        description='ACTOR-DESCRIPTION-ONLY',
        modified='2099-12-31',
        campaigns=(Campaign('C0001', 'ACTOR-CAMPAIGN-ONLY', '2020-01-01', '2020-05-01'),),
        claims=(Claim(('healthcare',), 'attack', 'ACTOR-SECTOR-EVIDENCE', 'https://example.org/group'),),
    )
    item = replace(catalog.software['S0154'], groups=(group.id,))
    catalog = replace(catalog, groups={group.id: group})
    lines = software_context(item, catalog)
    text = '\n'.join(lines)
    assert any(f'attack:{item.id}, attack:{group.id}' in line and group.name in line for line in lines)
    assert 'Software first seen: unknown; last seen: unknown.' in text
    assert 'Direct software sector and campaign history: not recorded' in text
    for forbidden in ('ACTOR-', '2020-01-01', '2020-05-01', '2099-12-31', BY_KEY['healthcare'].name):
        assert forbidden not in text


def test_full_edition_long_descriptions_and_many_relationships_disclose_bounds() -> None:
    catalog = library()
    group = replace(
        catalog.groups['G0016'], description='LONG-CATALOG-CONTEXT ' * 200, software=('S0154',) * 500
    )
    # Distinct named records can exceed either the line or character budget; duplicates alone do not.
    software = {
        f'S{number:04d}': replace(catalog.software['S0154'], id=f'S{number:04d}') for number in range(300)
    }
    group = replace(group, software=tuple(software))
    catalog = replace(catalog, edition='full', software=software)
    lines = actor_context(catalog, ref=group.id, description=group.description, group=group)
    assert lines[0].startswith(f'Source id: attack:{group.id}. Catalog description: ')
    assert lines[0].endswith('[Text shortened; open the source record for the rest.]')
    assert lines[-1].startswith(f'Source id: attack:{group.id}. Further context was omitted')
    assert len(lines) <= MAX_CONTEXT_LINES
    assert sum(map(len, lines)) <= MAX_CONTEXT_CHARACTERS
    assert all(len(line) <= MAX_LINE_CHARACTERS for line in lines)


def test_unsupported_source_identifier_is_explicit_and_cannot_break_line_bounds() -> None:
    catalog = library()
    item = replace(catalog.software['S0154'], id='S' * 2_000, description='Description ' * 300)
    lines = software_context(item, catalog)
    assert all(len(line) <= MAX_LINE_CHARACTERS for line in lines)
    assert lines[0].startswith('Source id: unavailable. ')
    assert '[Text shortened;' in lines[0]


def test_missing_context_and_missing_relationship_targets_are_explicit() -> None:
    catalog = library()
    group = replace(
        catalog.groups['G0016'], description='', claims=(), campaigns=(), software=('S9999',), modified=''
    )
    lines = actor_context(catalog, ref=group.id, description='', group=group)
    text = '\n'.join(lines)
    assert 'Catalog description: not recorded' in text
    assert 'No catalog sector claims are shown' in text
    assert 'No attributed campaign records or campaign activity dates are recorded' in text
    assert 'S9999 (name not available)' in text
    assert 'Catalog record updated: unknown (record date)' in text
    assert 'Source id: attack:G0016, attack:S9999.' not in text
    item = replace(catalog.software['S0154'], description='', platforms=(), groups=())
    text = '\n'.join(software_context(item, catalog))
    assert 'Catalog platforms: not recorded' in text
    assert 'No direct group uses links are recorded' in text


def test_visible_sector_removal_changes_only_authorized_context_and_keeps_its_label(db: Session) -> None:
    """Regression: a restricted exclusion cannot change a public guide or produce a public-labelled result."""
    group = next(group for group in library().groups.values() if group.claims_for('healthcare'))
    before = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=FIXED_NOW)
    decision = services.record_industry_claim(
        db,
        group.id,
        IndustryClaimInput(
            industry='healthcare', decision='removed', reason='PRIVATE-CORRECTION-REASON', tlp='AMBER'
        ),
    )
    assert services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=FIXED_NOW) == before
    full = services.hunt_guide(db, 'actor', group.id, max_tlp='AMBER', now=FIXED_NOW)
    assert full.tlp == 'AMBER'
    context = _why(full)
    assert f'industry-claim:{decision.id}' in context
    assert BY_KEY['healthcare'].name not in '\n'.join(
        line for line in context.splitlines() if 'Catalog sector claims' in line
    )
    assert 'PRIVATE-CORRECTION-REASON' not in str(asdict(full))
    assert [section.queries for section in full.sections] == [section.queries for section in before.sections]


@pytest.mark.parametrize('ref', ['G0016', 'G0055'])
def test_claim_source_report_label_is_rechecked_without_copying_body_or_reason(db: Session, ref: str) -> None:
    """Regression: the empty-catalog opening must retain context claims and their effective labels."""
    group = library().groups[ref]
    source = report(db, 'Decision source', 'DO-NOT-COPY-CONTEXT-BODY', tlp='CLEAR')
    decision = services.record_industry_claim(
        db,
        group.id,
        IndustryClaimInput(
            industry='healthcare', document_id=source.id, reason='PRIVATE-CLAIM-REASON', tlp='CLEAR'
        ),
    )
    decision_id, source_id = decision.id, source.id
    source.tlp = 'AMBER'
    db.flush()
    db.expire_all()
    public = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=FIXED_NOW)
    assert f'industry-claim:{decision_id}' not in _why(public)
    full = services.hunt_guide(db, 'actor', group.id, max_tlp='AMBER', now=FIXED_NOW)
    assert full.tlp == 'AMBER'
    assert f'industry-claim:{decision_id}' in _why(full)
    assert f'report:{source_id}' in _why(full)
    assert 'DO-NOT-COPY-CONTEXT-BODY' not in str(asdict(full))
    assert 'PRIVATE-CLAIM-REASON' not in str(asdict(full))
    assert ' '.join(group.description.split()) in _why(full)
    assert public.techniques == full.techniques
    if not group.techniques:
        assert public.summary.startswith('No direct techniques are listed')
        assert full.summary.startswith('No direct techniques are listed')
        assert all('Software-derived from ' in item.reason for item in full.techniques)


def test_excluded_sector_label_survives_context_truncation(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a correction omitted by size still affects the sector list and its aggregate label."""
    catalog = library()
    original = next(group for group in catalog.groups.values() if group.claims_for('healthcare'))
    software = {
        f'S{number:04d}': replace(catalog.software['S0154'], id=f'S{number:04d}') for number in range(300)
    }
    group = replace(original, software=tuple(software))
    expanded = replace(catalog, groups={**catalog.groups, group.id: group}, software=software)
    monkeypatch.setattr(actors, 'library', lambda: expanded)
    monkeypatch.setattr(hunt_guides, 'library', lambda: expanded)
    decision = services.record_industry_claim(
        db,
        group.id,
        IndustryClaimInput(
            industry='healthcare', decision='removed', reason='PRIVATE-EXCLUSION', tlp='AMBER'
        ),
    )
    full = services.hunt_guide(db, 'actor', group.id, max_tlp='AMBER', now=FIXED_NOW)
    assert full.tlp == 'AMBER'
    assert decision.id not in _why(full)
    assert 'Further context was omitted' in _why(full)
    assert BY_KEY['healthcare'].name not in '\n'.join(
        line for line in _why(full).splitlines() if 'Catalog sector claims' in line
    )


def test_profile_description_is_separate_from_linked_catalog_and_never_written(db: Session) -> None:
    actor = services.create_actor(
        db,
        ActorInput(
            name='Synthetic profile',
            description='Reader-visible profile description.',
            attack_group_id='G0016',
            tlp='GREEN',
        ),
    )
    before = db.scalar(select(func.count()).select_from(AuditEvent))
    guide = services.hunt_guide(db, 'actor', actor.id, max_tlp='GREEN', now=FIXED_NOW)
    context = _why(guide)
    assert (
        f'Source id: actor:{actor.id}. Actor profile description: Reader-visible profile description.'
        in context
    )
    assert 'Source id: attack:G0016. Catalog description:' in context
    assert 'An analyst linked this profile to catalog group G0016.' in context
    assert guide.tlp == 'GREEN'
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
    with pytest.raises(LookupError):
        services.hunt_guide(db, 'actor', actor.id, max_tlp='CLEAR', now=FIXED_NOW)


def test_catalog_prose_is_escaped_in_exports_and_never_changes_queries(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: catalog prose cannot become query text or technique evidence."""
    catalog = library()
    before = services.hunt_guide(db, 'actor', 'G0069', max_tlp='CLEAR', now=FIXED_NOW)
    group = replace(
        catalog.groups['G0069'],
        description='<script>CATALOG-PROSE T1556.002 at https://context.example.com</script>',
    )
    expanded = replace(catalog, groups={**catalog.groups, group.id: group})
    monkeypatch.setattr(actors, 'library', lambda: expanded)
    monkeypatch.setattr(hunt_guides, 'library', lambda: expanded)
    guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=FIXED_NOW)
    assert [section.queries for section in guide.sections] == [section.queries for section in before.sections]
    markdown = to_markdown(guide)
    assert '<script>' not in markdown
    assert '&lt;script&gt;' in markdown
    assert 'hxxps://context\\[.\\]example\\[.\\]com' in markdown
    pdf = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert 'Source id: attack:G0069.' in pdf
    assert 'CATALOG-PROSE' in pdf
    assert 'hxxps://context[.]example[.]com' in pdf


def test_sector_decisions_do_not_export_private_reason_fields() -> None:
    catalog = library()
    lines = actor_context(
        catalog,
        ref='synthetic-actor',
        description='',
        group=None,
        decisions=(
            SectorDecision('decision-1', 'finance', 'added', 'https://example.org/mapping'),
            SectorDecision('decision-2', 'healthcare', 'removed'),
        ),
    )
    assert any('Source id: industry-claim:decision-1.' in line and 'Reference:' in line for line in lines)
    assert any(
        'Source id: industry-claim:decision-2.' in line and 'Sector mapping excluded:' in line
        for line in lines
    )
