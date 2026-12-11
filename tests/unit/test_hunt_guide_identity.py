"""Stable guide content identity and review windows never replace current access checks (R15)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from uuid import UUID

import pytest
from pypdf import PdfReader

from insight.hunt_guide import GuideCatalogSource, GuideQuery, GuideSection, HuntGuide, to_markdown, to_pdf
from insight.hunt_guide_identity import (
    PREVIEW_LIFETIME,
    SCHEMA_VERSION,
    changes,
    checked_preview,
    content_hash,
    identify,
)
from insight.hunt_guide_ranking import rank_techniques

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
COMMIT = 'a' * 40


def example() -> HuntGuide:
    return HuntGuide(
        'actor',
        'G0016',
        'Example actor plan',
        'Check these leads against normal use.',
        'GREEN',
        NOW.isoformat(),
        (
            GuideSection('Why this hunt matters', ('Catalog planning context.',)),
            GuideSection('Reports used', ('Visible report: report-a.',)),
            GuideSection('Reviewed indicators to check', ('Reserved indicator: 192.0.2.4.',)),
            GuideSection('Catalog sources', ('Public catalog reference.',)),
            GuideSection('Starter', ('Review the result.',), (GuideQuery('Example', 'kql', 'DeviceEvents'),)),
        ),
        rank_techniques(('T1059.001',), {'T1059.001': ('report-a',)}),
        (GuideCatalogSource('attack:G0016', 'Public record', 'https://attack.mitre.org/groups/G0016/'),),
    )


def identified() -> HuntGuide:
    return identify(example(), attack_release='20.1', build_commit=COMMIT)


def test_guide_identity_and_hash_are_stable_when_only_build_clock_changes() -> None:
    """Regression: a generation timestamp must not give unchanged evidence a different revision."""
    before = identified()
    after = identify(
        replace(example(), created_at=(NOW + timedelta(minutes=5)).isoformat()),
        attack_release='20.1',
        build_commit=COMMIT,
    )
    assert before.id == after.id
    assert UUID(before.id).version == 5
    assert before.content_hash == after.content_hash == content_hash(before)
    assert len(before.content_hash) == 64
    assert before.created_at != after.created_at
    assert before.valid_until != after.valid_until
    assert datetime.fromisoformat(before.valid_until) == NOW + PREVIEW_LIFETIME
    assert before.schema_version == SCHEMA_VERSION
    assert before.build_commit == COMMIT
    assert before.attack_release == '20.1'
    assert identify(replace(example(), ref='G0017'), attack_release='20.1').id != before.id
    assert identify(replace(example(), kind='software'), attack_release='20.1').id != before.id


@pytest.mark.parametrize(
    'field',
    [
        'kind',
        'ref',
        'title',
        'summary',
        'tlp',
        'schema_version',
        'build_commit',
        'attack_release',
        'sections',
        'techniques',
        'catalog_sources',
    ],
)
def test_each_semantic_content_or_provenance_field_changes_the_digest(field: str) -> None:
    """Regression: source labels, editions and structured evidence must be covered by the digest."""
    guide = identified()
    variants = {
        'kind': replace(guide, kind='software'),
        'ref': replace(guide, ref='G0017'),
        'title': replace(guide, title='Changed title'),
        'summary': replace(guide, summary='Changed summary'),
        'tlp': replace(guide, tlp='AMBER'),
        'schema_version': replace(guide, schema_version='insight-hunt-guide-next'),
        'build_commit': replace(guide, build_commit='b' * 40),
        'attack_release': replace(guide, attack_release='21.0'),
        'sections': replace(
            guide, sections=(*guide.sections, GuideSection('New guidance', ('Review a new fact.',)))
        ),
        'techniques': replace(guide, techniques=(replace(guide.techniques[0], report_ids=('report-b',)),)),
        'catalog_sources': replace(guide, catalog_sources=(replace(guide.catalog_sources[0], linked=True),)),
    }
    assert content_hash(variants[field]) != guide.content_hash


@pytest.mark.parametrize('field', ['source_id', 'title', 'url', 'publisher', 'published_at'])
def test_catalog_source_metadata_is_included_even_without_a_prose_change(field: str) -> None:
    guide = identified()
    source = guide.catalog_sources[0]
    value = 'Different catalog metadata'
    variants = {
        'source_id': replace(source, source_id=value),
        'title': replace(source, title=value),
        'url': replace(source, url=value),
        'publisher': replace(source, publisher=value),
        'published_at': replace(source, published_at=value),
    }
    assert content_hash(replace(guide, catalog_sources=(variants[field],))) != guide.content_hash


def test_query_bytes_order_and_rank_reasons_are_part_of_the_content_hash() -> None:
    guide = identified()
    query = guide.sections[-1].queries[0]
    changed = replace(guide.sections[-1], queries=(replace(query, text=query.text + '\n| take 10'),))
    assert content_hash(replace(guide, sections=(*guide.sections[:-1], changed))) != guide.content_hash
    assert content_hash(replace(guide, sections=tuple(reversed(guide.sections)))) != guide.content_hash
    reason = replace(guide.techniques[0], reason='Changed evidence rationale')
    assert content_hash(replace(guide, techniques=(reason,))) != guide.content_hash


def test_derived_identity_fields_are_not_used_as_digest_input() -> None:
    guide = identified()
    changed = replace(
        guide,
        id='untrusted-old-id',
        content_hash='0' * 64,
        created_at='2000-01-01T00:00:00+00:00',
        valid_until='2000-01-01T01:00:00+00:00',
    )
    assert content_hash(changed) == guide.content_hash


def test_hashing_and_rendering_an_already_bounded_guide_is_idempotent() -> None:
    """Regression: repeated rendering must not lose a size notice and silently change the digest."""
    raw = replace(example(), sections=(GuideSection('Long context', ('x' * 2_000,) * 200),))
    guide = identify(raw, attack_release='20.1', build_commit=COMMIT)
    assert content_hash(guide) == guide.content_hash
    assert identify(guide, attack_release='20.1', build_commit=COMMIT) == guide


def test_same_content_download_uses_fresh_fields_and_preserves_only_preview_times() -> None:
    """Regression: a hash match cannot replay stale objects or trust a stored ID/hash as a credential."""
    previous = replace(identified(), id='stale-id', content_hash='0' * 64)
    current = identify(
        replace(example(), created_at=(NOW + timedelta(minutes=10)).isoformat()),
        attack_release='20.1',
        build_commit=COMMIT,
    )
    frozen, notes = checked_preview(previous, current, now=NOW + timedelta(minutes=10))
    assert not notes
    assert frozen.id == current.id
    assert frozen.content_hash == current.content_hash
    assert frozen.sections is current.sections
    assert frozen.catalog_sources is current.catalog_sources
    assert frozen.created_at == previous.created_at
    assert frozen.valid_until == previous.valid_until
    assert to_markdown(frozen) == to_markdown(identified())
    assert to_pdf(frozen) == to_pdf(identified())


def test_changed_content_returns_only_the_current_guide_and_safe_change_categories() -> None:
    """Regression: changed-preview notices must not copy newly hidden report names or indicator values."""
    previous = identify(
        replace(
            example(),
            tlp='AMBER',
            sections=(
                GuideSection('Reports used', ('SECRET-REPORT-ID SECRET-REPORT-TITLE',)),
                GuideSection('Reviewed indicators to check', ('SECRET-INDICATOR',)),
                GuideSection('Catalog sources', ('SECRET-CATALOG-LINK-STATE',)),
                GuideSection('Private guidance', ('SECRET-GUIDANCE',)),
            ),
        ),
        attack_release='20.1',
        build_commit=COMMIT,
    )
    current = identify(
        replace(example(), created_at=(NOW + timedelta(minutes=10)).isoformat(), techniques=()),
        attack_release='21.0',
        build_commit='b' * 40,
    )
    found, notes = checked_preview(previous, current, now=NOW + timedelta(minutes=10))
    assert found is current
    assert notes == changes(previous, current)
    assert notes == (
        'Sharing label changed.',
        'Technique selection changed.',
        'Report selection changed.',
        'Indicator selection changed.',
        'Catalog references changed.',
        'Planning guidance changed.',
        'The software or catalog edition changed.',
    )
    assert 'SECRET-' not in str(notes)
    assert 'SECRET-' not in to_markdown(found)


@pytest.mark.parametrize('offset', [timedelta(0), timedelta(microseconds=1)])
def test_preview_expires_at_its_review_deadline(offset: timedelta) -> None:
    previous = identified()
    when = datetime.fromisoformat(previous.valid_until) + offset
    current = identify(
        replace(example(), created_at=when.isoformat()), attack_release='20.1', build_commit=COMMIT
    )
    found, notes = checked_preview(previous, current, now=when)
    assert found is current
    assert notes == ('The preview review window ended.',)
    frozen, notes = checked_preview(previous, current, now=when - offset - timedelta(microseconds=1))
    assert not notes
    assert frozen.created_at == previous.created_at


def test_preview_expiry_defaults_to_the_actual_current_clock() -> None:
    now = datetime.now(UTC)
    previous = identify(
        replace(example(), created_at=(now - timedelta(hours=2)).isoformat()),
        attack_release='20.1',
        build_commit=COMMIT,
    )
    current = identify(
        replace(example(), created_at=now.isoformat()), attack_release='20.1', build_commit=COMMIT
    )
    found, notes = checked_preview(previous, current)
    assert found is current
    assert notes == ('The preview review window ended.',)


def test_time_zone_is_required_and_review_deadline_is_utc() -> None:
    offset = replace(example(), created_at='2026-12-10T07:00:00-05:00')
    guide = identify(offset, attack_release='20.1')
    assert guide.valid_until == (NOW + PREVIEW_LIFETIME).isoformat()
    with pytest.raises(ValueError, match='time zone'):
        identify(replace(example(), created_at='2026-12-10T12:00:00'), attack_release='20.1')


def test_markdown_and_pdf_print_all_identity_fields() -> None:
    guide = identified()
    # A literal plus in the ISO timestamp is escaped in Markdown source and renders unchanged.
    markdown = to_markdown(guide).replace(r'\+', '+')
    pdf = PdfReader(BytesIO(to_pdf(guide)))
    text = '\n'.join(page.extract_text() for page in pdf.pages)
    for field in ('id', 'schema_version', 'content_hash', 'build_commit', 'attack_release', 'valid_until'):
        value = getattr(guide, field)
        assert value in markdown
        assert value in text
    assert all('TLP:GREEN' in page.extract_text() for page in pdf.pages)
