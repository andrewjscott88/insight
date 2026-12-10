"""Catalog citations stay visible context; private associations never become public link metadata."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, replace
from datetime import UTC, datetime
from io import BytesIO

import pytest
from pypdf import PdfReader
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import GuideCatalogSource, GuideSection, bounded, to_markdown, to_pdf
from insight.hunt_guide_sources import (
    MAX_SOURCE_TEXT,
    _usable_url,
    catalog_sources,
    source_line,
    sources_section,
)
from insight.models import ActorDocument, AuditEvent, SoftwareDocument
from insight.schemas import ActorInput, ActorLinkInput, SoftwareLinkInput
from insight.threat_library import Citation, _citation, library

from .test_threat_guides import report

NOW = datetime(2026, 12, 9, tzinfo=UTC)


def sources(
    db: Session, kind: str = 'actor', ref: str = 'G0016', limit: str = 'GREEN'
) -> tuple[GuideCatalogSource, ...]:
    return services.hunt_guide(db, kind, ref, max_tlp=limit, now=NOW).catalog_sources


def test_all_528_bundled_citations_print_without_claiming_import_or_publication_facts(db: Session) -> None:
    total = 0
    for group in library().groups.values():
        guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR', now=NOW)
        catalog = next(section for section in guide.sections if section.title == 'Catalog sources')
        assert guide.tlp == 'CLEAR'
        assert len(guide.catalog_sources) == 1 + len(group.references)
        for citation, source in zip(group.references, guide.catalog_sources[1:], strict=True):
            assert source.title == ' '.join(citation.name.split())
            assert source.url == citation.url
            assert source.publisher == source.published_at == ''
            assert not source.linked
            assert source_line(source) in catalog.lines
            assert 'Not linked in this instance' in source_line(source)
            assert 'Publication date: Not supplied by catalog' in source_line(source)
            total += 1
    assert total == 528
    assert db.scalar(select(AuditEvent)) is None


@pytest.mark.parametrize(
    ('kind', 'ref', 'linker', 'payload'),
    [
        ('actor', 'G0016', services.link_report, ActorLinkInput),
        ('software', 'S0154', services.link_software_report, SoftwareLinkInput),
    ],
)
def test_hidden_documents_and_links_do_not_change_public_source_state(
    db: Session,
    kind: str,
    ref: str,
    linker: Callable[..., ActorDocument | SoftwareDocument],
    payload: type[ActorLinkInput],
) -> None:
    source = sources(db, kind, ref)[0]
    before = asdict(services.hunt_guide(db, kind, ref, max_tlp='GREEN', now=NOW))
    doc = report(db, 'Hidden link title', 'PRIVATE body', tlp='CLEAR')
    doc.source_url = source.url
    linker(db, ref, payload(document_id=doc.id, tlp='AMBER', note='PRIVATE note'))
    assert asdict(services.hunt_guide(db, kind, ref, max_tlp='GREEN', now=NOW)) == before
    private = services.hunt_guide(db, kind, ref, max_tlp='AMBER', now=NOW)
    assert private.tlp == 'AMBER'
    assert private.catalog_sources[0].linked
    assert 'PRIVATE' not in str(asdict(private))
    doc.tlp = 'AMBER'
    assert sources(db, kind, ref)[0].linked is False
    doc.is_current = False
    assert sources(db, kind, ref, 'AMBER')[0].linked is False


def test_source_link_beyond_report_cap_still_raises_effective_label(db: Session) -> None:
    source = sources(db)[1]
    old = report(db, 'Older exact source', 'PRIVATE original', tlp='CLEAR')
    old.source_url, old.created_at = source.url, '2020-01-01T00:00:00+00:00'
    services.link_report(db, 'G0016', ActorLinkInput(document_id=old.id, tlp='AMBER'))
    for number in range(25):
        doc = report(db, f'Newer {number}', f'Other text {number}', tlp='CLEAR')
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    guide = services.hunt_guide(db, 'actor', 'G0016', max_tlp='AMBER', now=NOW)
    assert old.id not in str(asdict(guide))
    assert guide.catalog_sources[1].linked
    assert guide.tlp == 'AMBER'
    assert not sources(db)[1].linked


@pytest.mark.parametrize(
    ('kind', 'ref', 'model', 'linker', 'payload'),
    [
        ('actor', 'G0016', ActorDocument, services.link_report, ActorLinkInput),
        ('software', 'S0154', SoftwareDocument, services.link_software_report, SoftwareLinkInput),
    ],
)
def test_explicit_link_preserves_existing_notes_labels_and_audits(
    db: Session,
    kind: str,
    ref: str,
    model: type[ActorDocument] | type[SoftwareDocument],
    linker: Callable[..., ActorDocument | SoftwareDocument],
    payload: type[ActorLinkInput],
) -> None:
    source = sources(db, kind, ref)[0]
    doc = report(db, 'Exact source', 'Do not republish', tlp='GREEN')
    doc.source_url = source.url
    services.set_actor(db, 'user:source-link-reviewer')
    row = linker(db, ref, payload(document_id=doc.id, tlp='AMBER', note='Existing private analysis'))
    for _ in range(2):
        services.link_hunt_guide_source(db, kind, ref, source.source_id, source.url, doc.id, max_tlp='AMBER')
    assert db.scalars(select(model)).all() == [row]
    assert (row.note, row.tlp) == ('Existing private analysis', 'AMBER')
    events = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.source.link')).all()
    assert len(events) == 2
    assert all(e.actor == 'user:source-link-reviewer' and doc.id in e.detail for e in events)
    assert sources(db, kind, ref, 'AMBER')[0].linked


def test_fallback_actor_source_link_adds_report_priority_without_erasing_software_basis(db: Session) -> None:
    """Regression: explicitly linking a source must retain fallback context and separate report evidence."""
    before = services.hunt_guide(db, 'actor', 'G0055', max_tlp='GREEN', now=NOW)
    source = before.catalog_sources[0]
    doc = report(db, 'NEODYMIUM source report', 'PRIVATE-SOURCE-BODY T1059.008', tlp='GREEN')
    doc.source_url = source.url
    assert services.hunt_guide(db, 'actor', 'G0055', max_tlp='GREEN', now=NOW) == before
    services.link_hunt_guide_source(
        db, 'actor', 'G0055', source.source_id, source.url, doc.id, max_tlp='GREEN'
    )
    linked = services.hunt_guide(db, 'actor', 'G0055', max_tlp='GREEN', now=NOW)
    assert linked.catalog_sources[0].linked
    assert linked.tlp == 'GREEN'
    assert linked.techniques[0].id == 'T1059.008'
    assert linked.techniques[0].report_ids == (doc.id,)
    assert linked.techniques[0].evidence_kind == 'linked report'
    assert not linked.techniques[0].has_playbook
    assert 'Software-derived' not in linked.techniques[0].reason
    assert linked.summary.startswith('No direct techniques are listed')
    assert linked.sections[0].lines[0].startswith('No direct techniques are listed')
    playbooks = [section for section in linked.sections if section.queries]
    assert [section.queries for section in playbooks] == [
        section.queries for section in before.sections if section.queries
    ]
    assert all(any('Software-derived:' in line for line in section.lines) for section in playbooks)
    assert 'PRIVATE-SOURCE-BODY' not in str(asdict(linked))
    assert services.hunt_guide(db, 'actor', 'G0055', max_tlp='CLEAR', now=NOW) == before


@pytest.mark.parametrize('change', ['url', 'revision', 'label', 'source_id', 'source_url', 'missing'])
def test_stale_or_mismatched_source_cannot_link(db: Session, change: str) -> None:
    source = sources(db)[1]
    doc = report(db, 'Exact source', 'Text', tlp='GREEN')
    doc.source_url = source.url
    source_id, url, document_id = source.source_id, source.url, doc.id
    if change == 'url':
        doc.source_url += '?not-the-source'
    elif change == 'revision':
        doc.is_current = False
    elif change == 'label':
        doc.tlp = 'AMBER'
    elif change == 'source_id':
        source_id += '-stale'
    elif change == 'source_url':
        url += '?stale'
    else:
        document_id = 'no-such-report'
    with pytest.raises(LookupError, match='Catalog source unavailable'):
        services.link_hunt_guide_source(db, 'actor', 'G0016', source_id, url, document_id, max_tlp='GREEN')
    assert db.scalar(select(ActorDocument)) is None
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == 'hunt.source.link')) is None


@pytest.mark.parametrize(
    ('kind', 'ref', 'linker', 'payload'),
    [
        ('actor', 'G0016', services.link_report, ActorLinkInput),
        ('software', 'S0154', services.link_software_report, SoftwareLinkInput),
    ],
)
def test_guarded_link_refuses_an_existing_hidden_association(
    db: Session,
    kind: str,
    ref: str,
    linker: Callable[..., ActorDocument | SoftwareDocument],
    payload: type[ActorLinkInput],
) -> None:
    source = sources(db, kind, ref)[0]
    doc = report(db, 'Visible report', 'Visible report text', tlp='CLEAR')
    doc.source_url = source.url
    row = linker(db, ref, payload(document_id=doc.id, tlp='AMBER', note='Hidden analyst note'))
    before = (row.id, row.note, row.tlp)
    with pytest.raises(LookupError, match='Report link unavailable'):
        services.link_hunt_guide_source(db, kind, ref, source.source_id, source.url, doc.id, max_tlp='GREEN')
    assert (row.id, row.note, row.tlp) == before
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == 'hunt.source.link')) is None


def test_choices_are_exact_current_visible_metadata_and_cap_at_50(db: Session) -> None:
    source = sources(db)[1]
    for number in range(53):
        doc = report(db, f'Exact {number}', f'PRIVATE body {number}', tlp='GREEN')
        doc.source_url = source.url
    for title, label, current, url in [
        ('Hidden title', 'AMBER', True, source.url),
        ('Old title', 'GREEN', False, source.url),
        ('Different URL', 'GREEN', True, source.url + '?different'),
    ]:
        doc = report(db, title, title + ' private body', tlp=label)
        doc.source_url, doc.is_current = url, current
    choices = services.hunt_guide_source_choices(
        db, 'actor', 'G0016', source.source_id, source.url, max_tlp='GREEN'
    )
    assert len(choices) == 50
    assert all(title.startswith('Exact ') and label == 'GREEN' for _, title, label in choices)
    assert 'PRIVATE' not in str(choices)


def test_custom_actor_uses_catalog_reference_but_its_own_explicit_link(db: Session) -> None:
    actor = services.create_actor(db, ActorInput(name='Local group', attack_group_id='G0016', tlp='GREEN'))
    source = sources(db, ref=actor.id)[1]
    doc = report(db, 'Local source', 'Text', tlp='GREEN')
    doc.source_url = source.url
    services.link_hunt_guide_source(
        db, 'actor', actor.id, source.source_id, source.url, doc.id, max_tlp='GREEN'
    )
    row = db.scalars(select(ActorDocument)).one()
    assert row.group_ref == actor.id
    assert sources(db, ref=actor.id)[1].linked
    assert not sources(db)[1].linked


def test_catalog_metadata_and_size_limits_are_explicit(db: Session) -> None:
    catalog = library()
    group = catalog.groups['G0016']
    references = (
        Citation('Explicit publication', 'https://example.org/one', 'Example publisher', '2026-12-01'),
        Citation('Unsafe URL', 'javascript:alert(1)'),
        Citation('Too long URL', 'https://example.org/' + 'x' * 650),
        *(Citation('Large title ' * 70, f'https://example.org/{n}') for n in range(100)),
    )
    changed = replace(catalog, groups={group.id: replace(group, references=references)})
    shown, omitted = catalog_sources(changed, 'actor', group.id)
    assert len(shown) <= 25
    assert omitted == 104 - len(shown)
    assert sum(len(source_line(item)) for item in shown) <= MAX_SOURCE_TEXT
    assert shown[1].publisher == 'Example publisher'
    assert shown[1].published_at == '2026-12-01'
    assert all(len(source_line(item)) <= 1_200 for item in shown)
    assert 'omitted' in sources_section(shown, omitted)[0].lines[-1]
    guide = services.hunt_guide(db, 'actor', group.id, now=NOW)
    huge = replace(guide, sections=(GuideSection('Large report', ('x' * 1_200,) * 150), *guide.sections))
    capped = bounded(huge)
    section = next(s for s in capped.sections if s.title == 'Catalog sources')
    assert all(source_line(item) in section.lines for item in guide.catalog_sources)
    assert sum(len(line) for s in capped.sections for line in s.lines) < 40_200


@pytest.mark.parametrize(
    'raw',
    [
        {'publisher': []},
        {'published_at': 2026},
        {'published_at': '2026-99-99'},
        {'published_at': '20261201'},
    ],
)
def test_invalid_optional_publication_metadata_is_refused(raw: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r'(?i)(catalog|date|month)'):
        _citation({'name': 'Test', 'url': 'https://example.org/', **raw})


@pytest.mark.parametrize(
    'url',
    [
        'https://example.org:invalid/report',
        'https://example.org:65536/report',
        'https://user:password@example.org/report',
        'https://example.org/white space',
    ],
)
def test_source_url_must_be_valid_without_opening_it(url: str) -> None:
    assert not _usable_url(url)


@pytest.mark.parametrize('ref', ['G' * 100, 'G0001\nextra'])
def test_invalid_source_ids_are_omitted_with_their_count(ref: str) -> None:
    catalog = library()
    group = replace(catalog.groups['G0016'], id=ref)
    changed = replace(catalog, groups={ref: group})
    shown, omitted = catalog_sources(changed, 'actor', ref)
    assert shown == ()
    assert omitted == len(group.references) + 1
    assert 'omitted' in sources_section(shown, omitted)[0].lines[-1]


def test_catalog_sources_survive_markdown_and_pdf_with_literal_source_text(db: Session) -> None:
    guide = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    markdown = to_markdown(guide)
    pdf = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    for content in (markdown, pdf):
        assert 'Catalog sources' in content
        assert 'Not linked in this instance' in content
        assert 'Publication date: Not supplied by catalog' in content
        assert 'attack:G0016:reference:1' in content
        assert 'MITRE ATT' in content
