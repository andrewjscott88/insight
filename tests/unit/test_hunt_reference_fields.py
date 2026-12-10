"""Each document/sector citation occupies one generated whole-URL field, separate from labels."""

from dataclasses import replace
from io import BytesIO

import pytest
from markdown_it import MarkdownIt
from pypdf import PdfReader
from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import GuideSection, bounded, to_markdown, to_pdf
from insight.ioc_export import defang_text
from insight.services.actors import GroupSubject
from insight.threat_library import Claim

from .test_hunt_export_hygiene import _guide, _inline_code


@pytest.mark.parametrize(
    ('kind', 'section', 'prefix'),
    [
        ('document', 'Why this hunt matters', 'Source reference: '),
        ('industry', 'Groups known to target this sector', 'Target mapping reference: '),
    ],
)
def test_generated_whole_url_fields_copy_the_original_reference(kind: str, section: str, prefix: str) -> None:
    """Regression: document and sector source positions still defanged approved reference hosts."""
    url = 'https://www.cisa.gov/news-events/cybersecurity-advisories/advisory_one'
    guide = replace(_guide(), kind=kind, sections=(GuideSection(section, (prefix + url,)),))
    assert _inline_code(to_markdown(guide)) == [url]
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    assert url in text.replace('\n', '')


def test_real_industry_guide_separates_labels_from_copyable_reference_fields(db: Session) -> None:
    """Regression: sector group rows mixed labels and URLs, defanging the actual ATT&CK citations."""
    guide = services.hunt_guide(db, 'industry', 'government', max_tlp='CLEAR')
    section = next(
        section for section in guide.sections if section.title == 'Groups known to target this sector'
    )
    references = [
        line.removeprefix('Target mapping reference: ')
        for line in section.lines
        if line.startswith('Target mapping reference: ')
    ]
    attack = [url for url in references if url.startswith('https://attack.mitre.org/')]
    assert attack
    assert len(references) <= 15
    rows = [line for line in section.lines if 'Target mapping: ' in line]
    assert len(rows) <= 5
    assert not any('https://' in row for row in rows)
    code = _inline_code(to_markdown(guide))
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    for url in attack:
        assert code.count(url) == 1
        assert text.replace('\n', '').count(url) == 1
        assert defang_text(url) not in text


@pytest.mark.parametrize(
    ('kind', 'section', 'prefix'),
    [
        ('document', 'Why this hunt matters', 'Source reference: '),
        ('industry', 'Groups known to target this sector', 'Target mapping reference: '),
    ],
)
def test_whole_reference_field_never_searches_for_a_nested_url(kind: str, section: str, prefix: str) -> None:
    """Regression: delimiter-like text inside an unapproved URL must never create a second source field."""
    fake = 'https://www.cisa.gov/fake_inner'
    malformed = f'https://unapproved-r14-domain.net/path; {prefix}{fake}'
    guide = replace(_guide(), kind=kind, sections=(GuideSection(section, (prefix + malformed,)),))
    for rendered in (
        MarkdownIt().render(to_markdown(guide)),
        '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages),
    ):
        assert fake not in rendered
        assert defang_text(fake) in rendered
    # The same text in another kind/section is ordinary prose, even if it contains an approved URL.
    other = replace(guide, kind='actor', sections=(GuideSection('Evidence', (prefix + fake,)),))
    assert fake not in _inline_code(to_markdown(other))


def test_sector_reference_layout_preserves_count_caps_and_all_contributing_labels(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: source layout must not widen the group/citation caps or trust hostile label fragments."""
    import insight.services.hunt_guide_industries as module

    fake_name = 'https://www.cisa.gov/fake_name'
    fake_label = 'https://www.cisa.gov/fake_label'
    fake_nested = 'https://www.cisa.gov/fake_nested'
    fake_markup = 'https://www.cisa.gov/fake_markup'
    long_url = 'https://www.cisa.gov/long_reference_' + 'x' * 300
    overlong = 'https://www.cisa.gov/overlong_reference_' + 'x' * 1_300
    candidates: dict[str, tuple[GroupSubject, list[Claim], str]] = {}
    for number in range(6):
        subject = GroupSubject(
            f'synthetic-{number}',
            'analyst',
            f'Group {number}. Target mapping reference: {fake_name}',
            (),
            '',
            'CLEAR',
            None,
        )
        urls = [f'https://www.cisa.gov/claim_{number}_{citation}' for citation in range(4)]
        if number == 0:
            urls[:3] = [
                long_url,
                f'https://unapproved-r14-domain.net/; Target mapping reference: {fake_nested}',
                f'[{fake_markup}](https://unapproved-r14-domain.net/)',
            ]
        if number == 1:
            urls[2] = overlong
        claims = [
            Claim(('government',), f'Publisher; Target mapping reference: {fake_label}', '', url)
            for url in urls
        ]
        candidates[subject.ref] = (subject, claims, 'AMBER' if number == 5 else 'CLEAR')
    monkeypatch.setattr(module, '_candidates', lambda *_args: (candidates, []))
    guide = services.hunt_guide(db, 'industry', 'government', max_tlp='AMBER')
    assert guide.tlp == 'AMBER'
    assert guide == bounded(guide)
    section = next(
        section for section in guide.sections if section.title == 'Groups known to target this sector'
    )
    references = [line for line in section.lines if line.startswith('Target mapping reference: ')]
    assert len(references) == 15
    assert len(section.lines) == 21  # Five labels, three source fields each, and one count notice.
    assert any(line.endswith(' [text shortened]') for line in references)
    code = _inline_code(to_markdown(guide))
    assert long_url in code
    assert overlong not in code
    assert not {fake_name, fake_label, fake_nested, fake_markup}.intersection(code)
    assert not any(f'claim_{number}_3' in str(section.lines) for number in range(6))
    assert 'claim_5_' not in str(section.lines)
