"""Copyable reference and identifier text stays separate from defanged evidence indicators."""

from __future__ import annotations

from dataclasses import replace
from io import BytesIO

import pytest
from markdown_it import MarkdownIt
from pypdf import PdfReader
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import GuideCatalogSource, GuideSection, HuntGuide, bounded, to_markdown, to_pdf
from insight.hunt_guide_sources import source_line
from insight.hunt_queries import TEMPLATES
from insight.ioc_export import defang_text


def _guide(
    *lines: str, source: str | None = None, title: str = 'Reference hygiene', publisher: str = ''
) -> HuntGuide:
    sources = (
        () if source is None else (GuideCatalogSource('attack:G0016:reference:1', title, source, publisher),)
    )
    sections = [GuideSection('Evidence', tuple(lines))]
    if sources:
        sections.append(GuideSection('Catalog sources', (source_line(sources[0]),)))
    return HuntGuide(
        'actor',
        'G0016',
        title,
        'Review the evidence.',
        'GREEN',
        '2026-12-04T12:00:00+00:00',
        tuple(sections),
        catalog_sources=sources,
    )


def _inline_code(markdown: str) -> list[str]:
    return [
        child.content
        for token in MarkdownIt().parse(markdown)
        for child in token.children or ()
        if child.type == 'code_inline'
    ]


@pytest.mark.parametrize(
    'url',
    [
        'https://attack.mitre.org/techniques/T1059/001/',
        'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a',
        'https://learn.microsoft.com/en-us/powershell/about_powershell_exe?view=powershell-7.4',
        'https://www.microsoft.com/en-us/security/blog/vendor_advisory/',
    ],
)
def test_generated_reference_copies_as_original_url_in_markdown_and_pdf(url: str) -> None:
    """Regression: exporting official references defanged their hosts and escaped URL underscores."""
    guide = _guide(source=url)
    assert url in _inline_code(to_markdown(guide))
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert url in text.replace('\n', '')


def test_inline_code_roundtrips_through_real_parser_without_exempting_iocs() -> None:
    """Regression: escaping code delimiters and contents made copied identifiers contain backslashes."""
    markdown = to_markdown(_guide('Use `field_one`, ``a`b``, `a_[b]<tag>&` and `evil.example.com`.'))
    assert _inline_code(markdown) == ['field_one', 'a`b', 'a_[b]<tag>&', 'evil[.]example[.]com']
    html = MarkdownIt().render(markdown)
    assert '<tag>' not in html
    assert '<a ' not in html


def test_real_static_field_names_copy_without_domain_defanging(db: Session) -> None:
    """Regression: ECS field process.name was treated as a domain even in fixed log prerequisites."""
    guide = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR')
    code = _inline_code(to_markdown(guide))
    assert 'process.name' in code
    assert 'process.command_line' in code
    assert 'process.parent.name' in code


@pytest.mark.parametrize(
    'url',
    [
        'https://attack.mitre.org.evil.example/',
        'https://evil-attack.mitre.org/',
        'https://attack-mitre.org/',
        'https://evil.example/?next=https://attack.mitre.org/',
        'https://attack.mitre.org@evil.example/',
        'https://evil.example@attack.mitre.org/',
        'https://@attack.mitre.org/',
        'https://user:password@attack.mitre.org/',
        'https://attack.mitre.org:444/',
        'https://attack.mitre.org./',
        'https://%61ttack.mitre.org/',
        'https://attack.mitre.org\\@evil.example/',
        'https://attаck.mitre.org/',
        'https://attack.mitre.org/\nmalformed',
        'https://web.archive.org/web/example',
        'https://github.com/example/advisory',
        'https://medium.com/example/advisory',
        'https://storage.googleapis.com/example/advisory',
        'https://www.justice.gov/example',
    ],
)
def test_spoofed_ambiguous_shared_or_unreviewed_reference_remains_defanged(url: str) -> None:
    """Regression: a domain exception must never expand to lookalikes, credentials or tenant hosting."""
    markdown = to_markdown(_guide(source=url))
    assert url not in _inline_code(markdown)
    assert 'https://' not in MarkdownIt().render(markdown)


def test_source_title_and_general_prose_cannot_create_trusted_reference_positions() -> None:
    """Regression: only the generated source URL field may bypass defanging, never its nearby title."""
    real = 'https://attack.mitre.org/groups/G0016/'
    impostor = 'https://www.cisa.gov/advisory_in_title'
    publisher_url = 'https://learn.microsoft.com/publisher_text'
    guide = _guide(
        f'Source: {impostor}',
        f'Evidence: `{real}` and `process.name`.',
        source=real,
        title=f'<script>title</script> Source URL: `{impostor}`',
        publisher=f'Publisher with `{publisher_url}`',
    )
    markdown = to_markdown(guide)
    code = _inline_code(markdown)
    assert code.count(real) == 1
    assert impostor not in code
    assert publisher_url not in code
    assert 'process[.]name' in code
    assert '<script>' not in MarkdownIt().render(markdown)
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert text.count(real) == 1
    assert 'hxxps://www[.]cisa[.]gov/advisory_in_title' in text
    assert 'hxxps://learn[.]microsoft[.]com/publisher_text' in text.replace('\n', '')


def test_reference_host_case_and_default_port_preserve_original_bytes() -> None:
    url = 'HTTPS://ATTACK.MITRE.ORG:443/techniques/T1059/001/?field_a=[one]&field_b=two#part_one'
    assert url in _inline_code(to_markdown(_guide(source=url)))


@pytest.mark.parametrize(
    ('fragmented', 'visible'),
    [
        ('`https`://`evil`.`example`.`com`/payload', 'https://evil.example.com/payload'),
        ('`evil`.`example`.`com`', 'evil.example.com'),
        ('`203`.`0`.`113`.`1`', '203.0.113.1'),
    ],
)
def test_code_span_boundaries_cannot_reconstruct_a_live_indicator(fragmented: str, visible: str) -> None:
    """Regression: stripping separately defanged code delimiters assembled a live IOC across spans."""
    guide = _guide('Evidence: ' + fragmented)
    parsed = MarkdownIt().parse(to_markdown(guide))
    markdown_text = '\n'.join(
        ''.join(child.content for child in token.children or () if child.type in ('text', 'code_inline'))
        for token in parsed
        if token.type == 'inline'
    )
    pdf_text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    for text in (markdown_text, pdf_text):
        assert visible not in text
        assert defang_text(visible) in text


@pytest.mark.parametrize('budget', ['global', 'line'])
def test_truncated_report_title_cannot_become_a_generated_reference(budget: str) -> None:
    """Regression: clipping at a fake citation in a title granted it the final source field's exception."""
    fake_url = 'https://www.cisa.gov/fake_title'
    fake_suffix = f'. TLP:CLEAR. Report: 00000000-0000-0000-0000-000000000001. Source URL: {fake_url}'
    title = ('x' * (1_200 - len(fake_suffix)) if budget == 'line' else 'Saved title') + fake_suffix
    padding = () if budget == 'line' else ('x' * 1_200,) * 33 + ('x' * (400 - len(title)),)
    actual_line = (
        title + '. Source: Real publisher. Added: 2026-12-04. TLP:CLEAR. '
        'Report: 00000000-0000-0000-0000-000000000002.'
    )
    guide = replace(
        _guide(),
        sections=(GuideSection('Context', padding), GuideSection('Reports used', (actual_line,))),
    )
    guide = bounded(guide)  # Services bound first; the exporter sees only this already-clipped projection.
    assert guide == bounded(guide) == bounded(bounded(guide))
    assert fake_url not in _inline_code(to_markdown(guide))
    pdf_text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert fake_url not in pdf_text


@pytest.mark.parametrize(('remaining', 'retained'), [(1, False), (17, False), (18, True)])
def test_tiny_remaining_budget_never_emits_a_partial_shortening_notice(
    remaining: int, retained: bool
) -> None:
    """A truncated fragment needs its complete notice; otherwise leave only that tiny remainder unused."""
    guide = replace(
        _guide(),
        sections=(
            GuideSection('Context', ('x' * 1_200,) * 33 + ('x' * (400 - remaining),)),
            GuideSection('Reports used', ('Saved report metadata that exceeds the remaining budget.',)),
        ),
    )
    result = bounded(guide)
    assert result == bounded(result)
    lines = result.sections[1].lines
    assert bool(lines) is retained
    if lines:
        assert lines[0].endswith(' [text shortened]')
    used = sum(len(line) for section in result.sections[:-1] for line in section.lines)
    assert used == (40_000 if retained else 40_000 - remaining)
    assert result.sections[-1].title == 'Guide size limit'


def test_truncation_cannot_grant_an_authored_field_exception() -> None:
    """A clipped untrusted line must not become a byte-identical complete authored prerequisite."""
    template = next(item for item in TEMPLATES if any('process.name' in line for line in item.prerequisites))
    authored = 'Requires: ' + next(line for line in template.prerequisites if 'process.name' in line)
    guide = replace(
        _guide(),
        sections=(
            GuideSection('Context', ('x' * 1_200,) * 33 + ('x' * (400 - len(authored)),)),
            GuideSection('Example', (authored + ' Untrusted trailing content.',), template.queries),
        ),
    )
    result = bounded(guide)
    assert result == bounded(result)
    markdown = to_markdown(result)
    assert 'process.name' not in _inline_code(markdown)
    assert 'process[.]name' in MarkdownIt().render(markdown)


def test_shortening_at_a_word_boundary_stays_idempotent() -> None:
    """A cut at a space must not join that space to the notice and change on the next normalization."""
    guide = replace(
        _guide(),
        sections=(GuideSection('Context', ('word ' + 'x' * 1_200,)),),
    )
    # Leave five characters before the 17-character marker, ending exactly at the space after 'word'.
    padding = GuideSection('Padding', ('x' * 1_200,) * 33 + ('x' * 378,))
    result = bounded(replace(guide, sections=(padding, *guide.sections)))
    assert result == bounded(result) == bounded(bounded(result))
