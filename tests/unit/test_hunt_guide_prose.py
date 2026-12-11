"""Guide reference and field copies survive Markdown while evidence stays defanged (R14)."""

from dataclasses import replace
from io import BytesIO

import pytest
from markdown_it import MarkdownIt
from pypdf import PdfReader

from insight.hunt_guide import GuideCatalogSource, GuideSection, HuntGuide, bounded, to_markdown, to_pdf
from insight.hunt_guide_plan import planning_sections
from insight.hunt_guide_prose import markdown_text, prose_line, reference_url
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_software import EMPTY_CATALOG, fallback_software, software_methods, software_ranking
from insight.hunt_guide_sources import sources_section
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.ioc_export import defang_text
from insight.threat_library import library

TECHNIQUE = 'https://attack.mitre.org/techniques/T1059/001/'
FIELD = 'process.command_line'


def guide(*sections: GuideSection) -> HuntGuide:
    return HuntGuide(
        'actor', 'G0016', 'Copy test', 'Review the evidence.', 'AMBER', '2026-12-10T00:00:00+00:00', sections
    )


def copies(markdown: str) -> tuple[list[str], list[str]]:
    # The locked CommonMark parser is independent of Insight's exporter. A reader copies these rendered
    # link targets and code contents, rather than the escaped Markdown source surrounding them.
    children = [child for token in MarkdownIt('commonmark').parse(markdown) for child in token.children or []]
    links: list[str] = []
    for child in children:
        if child.type == 'link_open':
            href = child.attrGet('href')
            assert isinstance(href, str)
            links.append(href)
    return links, [child.content for child in children if child.type == 'code_inline']


@pytest.mark.parametrize(
    'url',
    [
        TECHNIQUE,
        'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-001a',
        'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/'
        'about/about_powershell_exe?view=powershell-7.4&preserve-view=true',
        'https://www.elastic.co/docs/reference/ecs/ecs-process',
        'https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/tstats',
        'https://docs.securityonion.net/en/2.4/dashboards.html#oql',
        'https://www.microsoft.com/en-us/security/blog/2026/01/01/source/',
    ],
)
def test_regression_reference_and_code_copy_round_trip(url: str) -> None:
    """Regression: reference links were defanged and field underscores gained visible backslashes."""
    section = GuideSection(
        'Review',
        (f'Source: {url}', f'Check `{FIELD}` and process.name.'),
        reference_urls=(url,),
        code_identifiers=(FIELD, 'process.name'),
    )
    markdown = to_markdown(guide(section))
    links, code = copies(markdown)
    assert links == [url]
    assert code == [FIELD, 'process.name']
    assert f'`{FIELD}`' in markdown
    assert r'command\_line' not in markdown


def test_regression_evidence_on_a_reference_host_is_still_defanged() -> None:
    """Regression: reference exceptions must not make an IOC or user-supplied link live."""
    safe = GuideSection('References', (f'Source: {TECHNIQUE}',), reference_urls=(TECHNIQUE,))
    evidence = GuideSection(
        '<script>Evidence</script>',
        (f'[click]({TECHNIQUE}) bad-hunt-domain.net', f'User wrote `{FIELD}` <img src=x>'),
    )
    result = guide(safe, evidence)
    markdown = to_markdown(result)
    links, code = copies(markdown)
    assert links == [TECHNIQUE]
    assert code == []
    assert '<script>' not in markdown
    assert '<img' not in markdown
    assert 'hxxps://attack\\[.\\]mitre\\[.\\]org/techniques/T1059/001/' in markdown
    assert 'bad-hunt-domain\\[.\\]net' in markdown
    assert 'hxxps://attack[.]mitre[.]org' in defang_text(TECHNIQUE)
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(result))).pages)
    assert TECHNIQUE in text
    assert 'hxxps://attack[.]mitre[.]org/techniques/T1059/001/' in text
    assert 'bad-hunt-domain[.]net' in text
    assert 'TLP:AMBER' in text


@pytest.mark.parametrize(
    'url',
    [
        'http://attack.mitre.org/techniques/T1190/',
        'https://attack.mitre.org.evil.example/path',
        'https://attack.mitre.org@evil.example/path',
        'https://evil.example@attack.mitre.org/path',
        'https://attack.mitre.org:443/path',
        'https://attack.mitre.org./path',
        'https://attack.mitre.org%2e.evil.example/path',
        'https://ATTACK.MITRE.ORG\\@evil.example/path',
        'https://[invalid]/path',
        'https://attack.mitre.org/path\n',
        'https://attack.mitre.org/<script>',
        'https://attack.mitre.org/"onclick="x',
        'https://attack.mitre.org/`text`',
        'https://attack.mitre.org/' + 'x' * 1_200,
    ],
)
def test_reference_annotations_reject_host_confusion_and_markup(url: str) -> None:
    assert not reference_url(url)
    section = GuideSection('Reference', (f'Source: {url}',), reference_urls=(url,))
    assert section.reference_urls == ()
    assert copies(to_markdown(guide(section)))[0] == []


@pytest.mark.parametrize(
    'line',
    [
        f'https://evil.example/?next={TECHNIQUE}',
        f'{TECHNIQUE}evil',
        'https://evil.example/process.command_line',
        'ftp://process.command_line/path',
        'user@process.command_line',
        'long_process.command_line',
        'process.command_line.other',
        'process.command_line.1.example.com',
        '1process.command_line',
        'e\u0301process.command_line',
        'process.command_line\u0301',
        'process.command_lineé',
        'process.command_line。com',
        'process.command_line．com',
        'process.command_line\u200d.com',
        'process.command_line%31.com',
        'process.command_line\\path',
    ],
)
def test_annotations_never_preserve_partial_url_or_identifier_matches(line: str) -> None:
    """Regression: preserving a marked field prefix split a longer IOC and bypassed full defanging."""
    section = GuideSection('Review', (line,), reference_urls=(TECHNIQUE,), code_identifiers=(FIELD,))
    assert section.reference_urls == section.code_identifiers == ()
    assert copies(to_markdown(guide(section))) == ([], [])
    assert prose_line(line, (TECHNIQUE,), (FIELD,), defang=defang_text) == defang_text(line)
    assert prose_line(line, (TECHNIQUE,), (FIELD,), defang=defang_text, markdown=True) == markdown_text(
        defang_text(line)
    )


def test_caps_drop_annotations_with_their_omitted_text_without_lowering_tlp() -> None:
    section = GuideSection(
        'References',
        ('x' * 1_190 + f' {TECHNIQUE}', 'x' * 1_190 + f' {FIELD}'),
        reference_urls=(TECHNIQUE,),
        code_identifiers=(FIELD,),
    )
    original = replace(guide(section), tlp='RED')
    result = bounded(original)
    assert result.tlp == 'RED'
    assert result.sections[0].reference_urls == result.sections[0].code_identifiers == ()
    assert result.sections[-1].title == 'Guide size limit'
    assert copies(to_markdown(result)) == ([], [])
    empty = GuideSection('Old caller', ('No annotations.',))
    assert empty.reference_urls == empty.code_identifiers == ()


@pytest.mark.parametrize('field', ['process.name', 'source.ip'])
@pytest.mark.parametrize('suffix', ['.1.example.com', '。com', '．com', '\u200d.com', '%31.com'])
def test_regression_identifier_prefix_never_refangs_a_network_name(field: str, suffix: str) -> None:
    """Regression: a preserved field prefix left a longer domain live in the PDF prose."""
    value = field + suffix
    baseline = defang_text(value)
    if suffix == '.1.example.com':
        assert baseline != value
    assert prose_line(value, (), (field,), defang=defang_text) == baseline


def test_annotation_counts_are_bounded_and_duplicates_do_not_repeat_metadata() -> None:
    urls = tuple(f'https://attack.mitre.org/techniques/T{1_000 + number}/' for number in range(70))
    section = GuideSection('Sources', urls, reference_urls=urls)
    assert section.reference_urls == urls[:64]
    assert len(copies(to_markdown(guide(section)))[0]) == 64
    assert GuideSection('Source', (TECHNIQUE,), reference_urls=(TECHNIQUE,) * 64).reference_urls == (
        TECHNIQUE,
    )


def test_catalog_source_annotations_preserve_only_approved_exact_reference_hosts() -> None:
    """Regression: the catalog-source section must use the same explicit reference policy as planning."""
    sources = (
        GuideCatalogSource('attack:G0016', 'Catalog profile', TECHNIQUE),
        GuideCatalogSource('attack:G0016:reference:1', 'Unapproved host', 'https://source.example.org/a'),
        GuideCatalogSource(
            'attack:G0016:reference:2', 'Host lookalike', 'https://attack.mitre.org.evil.example/a'
        ),
    )
    sections = sources_section(sources, 0)
    assert sections[0].reference_urls == (TECHNIQUE,)
    markdown = to_markdown(guide(*sections))
    assert copies(markdown)[0] == [TECHNIQUE]
    assert 'hxxps://source\\[.\\]example\\[.\\]org/a' in markdown
    assert 'Not linked in this instance' in markdown


def test_static_playbook_and_planning_builders_mark_sources_without_changing_queries() -> None:
    """Regression: the actual builders must carry the reference annotations into downloads."""
    for template in TEMPLATES:
        assert all(reference_url(url) for url in template.sources)
        plan = actor_plan(template.technique_ids, {}, attack_version='20.1', templates=(template,))
        result = bounded(guide(*plan.sections))
        links, code = copies(to_markdown(result))
        assert set(template.sources) <= set(links)
        for query in template.queries:
            assert f'```{query.language}\n{query.text}\n```' in to_markdown(result)
        if any(FIELD in line for section in plan.sections for line in section.lines):
            assert FIELD in code
    shared = planning_sections(('T1059.001',))
    assert TECHNIQUE in copies(to_markdown(guide(*shared)))[0]


@pytest.mark.parametrize('ref', ['G0017', 'G0055', 'G0088', 'G1028'])
def test_software_fallback_keeps_source_copies_and_derived_provenance_together(ref: str) -> None:
    """Regression: integrating software planning must keep its exact sources without creating queries."""
    catalog = library()
    group = catalog.groups[ref]
    software = fallback_software(group, catalog)
    methods = software_methods(software)
    plan = actor_plan((), {}, attack_version=catalog.attack_version, software=software, empty_catalog=True)
    ranking = software_ranking(rank_techniques(plan.techniques, {}), software)
    result = replace(
        guide(*plan.sections, *planning_sections(plan.techniques, ranking=ranking)[1:]), techniques=ranking
    )
    assert result.sections[0].lines[0] == EMPTY_CATALOG
    assert not any(section.queries for section in result.sections)
    assert all(item.software_ids == methods[item.id] for item in result.techniques)
    links, _ = copies(to_markdown(result))
    assert {item.url for item in software} <= set(links)
    text = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(result))).pages)
    assert all(item.url in text for item in software)
    assert 'Software-derived methods are planning ideas' in text


def test_regression_unmarked_long_catalog_lines_skip_annotation_scanning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: unmarked catalog text must not enter the costly token scanner."""
    import insight.hunt_guide_prose as module

    def unexpected_scan(*_args: object) -> None:
        raise AssertionError('unmarked prose should not scan for annotated tokens')

    monkeypatch.setattr(module, '_spans', unexpected_scan)
    line = 'not-a-url-' * 5_000
    section = GuideSection('Catalog names', (line,))
    assert section.reference_urls == section.code_identifiers == ()
    assert module.prose_line(line, (), (), defang=defang_text) == defang_text(line)
    assert module.prose_line(line, (), (), defang=defang_text, markdown=True) == module.markdown_text(
        defang_text(line)
    )


@pytest.mark.parametrize('repeat', [40, 400, 4_000])
@pytest.mark.parametrize('part', ['not-a-url-', 'not+a+url+', 'name.with..gaps-'])
def test_regression_marked_catalog_runs_are_consumed_once(part: str, repeat: int) -> None:
    """Regression: a failed URL scheme rescanned overlapping suffixes before later annotations."""
    import insight.hunt_guide_prose as module

    catalog_name = part * repeat
    line = f'{catalog_name} {FIELD} {TECHNIQUE}'
    # Token count is independent of input length: the failed scheme is one complete token. This
    # catches overlapping suffix scans without a runner-dependent wall-clock threshold.
    assert [match.group() for match in module._TOKENS.finditer(line)] == [catalog_name, FIELD, TECHNIQUE]
    section = GuideSection('Catalog names', (line,), reference_urls=(TECHNIQUE,), code_identifiers=(FIELD,))
    assert section.reference_urls == (TECHNIQUE,)
    assert section.code_identifiers == (FIELD,)
    assert prose_line(line, (TECHNIQUE,), (FIELD,), defang=defang_text) == (
        f'{defang_text(catalog_name)} {FIELD} {TECHNIQUE}'
    )


@pytest.mark.parametrize('field', [FIELD, 'source.ip'])
@pytest.mark.parametrize('suffix', ['', '.', ', next', ')', '\nnext'])
def test_regression_complete_identifier_keeps_sentence_punctuation(field: str, suffix: str) -> None:
    """Regression: consuming whole token runs must retain a complete identifier before punctuation."""
    line = f'Check {field}{suffix}'
    assert prose_line(line, (), (field,), defang=defang_text) == line
    assert copies(prose_line(line, (), (field,), defang=defang_text, markdown=True)) == ([], [field])


@pytest.mark.parametrize(
    'prefix',
    ['not-a-url-' * 4_000, '1https', '_https', 'name_https'],
    ids=['long', 'numeric', 'leading_underscore', 'embedded_underscore'],
)
def test_regression_whole_url_keeps_embedded_identifiers_defanged(prefix: str) -> None:
    """Regression: consuming failed schemes must not expose a marked identifier inside a URL."""
    line = f'{prefix}://example.net/({FIELD})'
    assert prose_line(line, (TECHNIQUE,), (FIELD,), defang=defang_text) == defang_text(line)
    assert copies(prose_line(line, (TECHNIQUE,), (FIELD,), defang=defang_text, markdown=True)) == ([], [])
