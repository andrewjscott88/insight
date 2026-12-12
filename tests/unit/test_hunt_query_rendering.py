"""Reviewed example syntax survives every export; invalid examples are omitted whole."""

from dataclasses import replace
from io import BytesIO
from typing import Literal, cast

import pytest
from pypdf import PdfReader
from pypdf.generic import DictionaryObject

from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide, bounded, to_markdown, to_pdf
from insight.pdf_writer import MONO, WIDTH, code, width_of

QUERY = (
    'DeviceProcessEvents\n'
    '| where Timestamp > ago(7d)\n'
    '| where ProcessCommandLine contains @"C:\\Windows\\System32"\n'
    '    or ProcessCommandLine contains "https://example.org/a"\n'
    '\n'
    '| project Timestamp, DeviceName, ProcessCommandLine'
)


def sample(*queries: GuideQuery) -> HuntGuide:
    return HuntGuide(
        'actor',
        'G0069',
        'Synthetic actor hunt',
        'Check the evidence before running a search in your own tools.',
        'AMBER',
        '2026-12-04T16:00:00+00:00',
        (GuideSection('1. Check process chains', ('Evidence: https://example.org/a',), queries),),
    )


def test_query_code_is_preserved_while_evidence_stays_defanged() -> None:
    """Regression: prose escaping, defanging and whitespace cleanup must never alter runnable syntax."""
    query = GuideQuery('Defender example', 'kql', QUERY)
    guide = sample(query)
    assert bounded(guide).sections[0].queries == (query,)
    markdown = to_markdown(guide)
    assert f'```kql\n{QUERY}\n```' in markdown
    assert 'Evidence: hxxps://example\\[.\\]org/a' in markdown
    reader = PdfReader(BytesIO(to_pdf(guide)))
    text = '\n'.join(page.extract_text() for page in reader.pages)
    for line in QUERY.splitlines():
        assert line in text
    assert 'Evidence: hxxps://example[.]org/a' in text
    streams = b''
    for page in reader.pages:
        content = page.get_contents()
        assert content is not None
        streams += content.get_data()
    assert b'/Code <</MCID' in streams
    assert QUERY.encode('utf-16-be').hex().upper().encode() in streams
    resources = reader.pages[0]['/Resources']
    assert isinstance(resources, DictionaryObject)
    fonts = resources['/Font']
    assert isinstance(fonts, DictionaryObject)
    names = []
    for font in fonts.values():
        value = font.get_object()
        assert isinstance(value, DictionaryObject)
        names.append(str(value['/BaseFont']))
    assert '/Courier' in names
    assert to_pdf(guide) == to_pdf(guide)


def test_markdown_fence_cannot_be_closed_by_example_text() -> None:
    query = GuideQuery('Escaped <title>', 'spl', 'index=example\n| eval value="```"\n| table value')
    markdown = to_markdown(sample(query))
    assert f'````spl\n{query.text}\n````' in markdown
    assert '### Escaped &lt;title&gt;' in markdown


@pytest.mark.parametrize(
    'text',
    ['', ' ', 'x' * 101, ('x' * 99 + '\n') * 26, 'x\n' * 40, 'x\r\ny', 'x\ty', '日本語', 'x\x00y'],
)
def test_invalid_or_oversize_query_is_omitted_whole(text: str) -> None:
    valid = GuideQuery('Valid example', 'kql', QUERY)
    invalid = GuideQuery('Invalid example', 'spl', text)
    result = bounded(sample(invalid, valid))
    assert result.sections[0].queries == (valid,)
    assert any('example query was omitted' in line for line in result.sections[0].lines)
    assert 'Invalid example' not in to_markdown(result)
    assert result.tlp == 'AMBER'


def test_query_language_and_count_limits_preserve_old_section_contract() -> None:
    assert GuideSection('Old section', ('Old text',)).queries == ()
    wrong = GuideQuery('Unknown language', cast(Literal['kql', 'spl'], 'html'), 'x')
    assert not bounded(sample(wrong)).sections[0].queries
    query = GuideQuery('Example', 'kql', QUERY)
    guide = replace(sample(), sections=tuple(GuideSection(str(i), (), (query,) * 5) for i in range(8)))
    result = bounded(guide)
    assert [len(section.queries) for section in result.sections] == [4, 4, 4, 4, 4, 4, 0, 0]
    assert sum(len(section.queries) for section in result.sections) == 24
    assert any('omitted' in line for section in result.sections for line in section.lines)


def test_all_four_platforms_keep_exact_code_and_named_fences() -> None:
    queries = (
        GuideQuery('Microsoft Defender KQL', 'kql', QUERY),
        GuideQuery('Splunk SPL', 'spl', 'index=example\n| table host, process'),
        GuideQuery('Elastic EQL', 'elastic-eql', 'process where process.name == "powershell.exe"'),
        GuideQuery(
            'Security Onion Hunt (Lucene)', 'security-onion', 'event.category:process AND host.name:*'
        ),
    )
    guide = sample(*queries)
    assert bounded(guide).sections[0].queries == queries
    markdown = to_markdown(guide)
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages)
    for query in queries:
        assert f'```{query.language}\n{query.text}\n```' in markdown
        assert query.title in text
        assert all(line in text for line in query.text.splitlines())


def test_longest_supported_code_fits_and_multipage_guides_keep_labels() -> None:
    query = GuideQuery('Full-width example', 'spl', '| eval value="' + 'x' * 85 + '"\n| table value')
    block = code(query.text)
    assert block.size >= 8.4
    assert all(width_of(line, MONO, block.size) <= WIDTH + 1e-9 for line in query.text.splitlines())
    assert width_of('    x', MONO, 10) == 30
    guide = replace(
        sample(),
        sections=tuple(
            GuideSection(
                f'{i + 1}. Full playbook', tuple('Explanation. ' * 12 for _ in range(8)), (query,) * 4
            )
            for i in range(4)
        ),
    )
    reader = PdfReader(BytesIO(to_pdf(guide)))
    assert len(reader.pages) > 2
    for page in reader.pages:
        assert 'TLP:AMBER' in page.extract_text()
    assert '\n'.join(page.extract_text() for page in reader.pages).count(query.text.splitlines()[0]) == 16


def test_query_title_stays_with_its_complete_code_on_the_same_page() -> None:
    sections = tuple(
        GuideSection(
            f'{index + 1}. Review process chains',
            tuple('Review the parent process, command line, account and timing.' for _ in range(6)),
            tuple(
                GuideQuery(
                    f'Example {index}-{number}',
                    'kql',
                    f'// Example {index}-{number}\n{QUERY}',
                )
                for number in range(2)
            ),
        )
        for index in range(4)
    )
    reader = PdfReader(BytesIO(to_pdf(replace(sample(), sections=sections))))
    pages = [page.extract_text() for page in reader.pages]
    assert len(pages) > 1
    for section in sections:
        for query in section.queries:
            page = next(text for text in pages if f'{query.title} (KQL)' in text)
            assert query.text.splitlines()[0] in page
            assert query.text.splitlines()[-1] in page
