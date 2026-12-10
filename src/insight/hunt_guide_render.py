"""Guide export text: explicit source positions and authored identifiers, never blanket IOC exemptions."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .ioc_export import defang_text

if TYPE_CHECKING:
    from .hunt_guide import GuideSection, HuntGuide

SHORTENED_LINE = ' [text shortened]'

# Exact publisher/documentation hosts only. No suffix wildcard or shared-hosting exception.
REFERENCE_HOSTS = frozenset(
    {
        'attack.mitre.org',
        'cisa.gov',
        'www.cisa.gov',
        'us-cert.cisa.gov',
        'learn.microsoft.com',
        'www.microsoft.com',
        'msrc.microsoft.com',
        'help.splunk.com',
        'docs.splunk.com',
        'docs.securityonion.net',
        'www.elastic.co',
        'securelist.com',
        'www.mandiant.com',
        'cloud.google.com',
        'www.crowdstrike.com',
        'www.secureworks.com',
        'www.welivesecurity.com',
        'blog.talosintelligence.com',
        'www.proofpoint.com',
        'unit42.paloaltonetworks.com',
        'researchcenter.paloaltonetworks.com',
        'research.checkpoint.com',
        'www.trendmicro.com',
        'documents.trendmicro.com',
        'blog.trendmicro.com',
        'www.fireeye.com',
        'www.symantec.com',
        'www.security.com',
        'symantec-enterprise-blogs.security.com',
        'www.sentinelone.com',
        'www.cybereason.com',
        'www.group-ib.com',
        'www.recordedfuture.com',
        'www.clearskysec.com',
    }
)
_IDENTIFIER = re.compile(
    r'(?<![\w./:@-])(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+|[A-Za-z_]\w*_\w+)'
    r'(?![\w/:-]|\.[A-Za-z0-9_])'
)
_REPORT_SOURCE = re.compile(
    r'.*\. TLP:(?:CLEAR|GREEN|AMBER(?:\+STRICT)?|RED)\. Report: [a-f0-9-]{36}\.'
    r' Source URL: (?P<url>\S+)$'
)
_CLAIM_SOURCE = re.compile(
    r'Source id: industry-claim:[a-f0-9-]{36}\. '
    r'(?:Analyst sector mapping|Sector mapping excluded): [^.]+\. Reference: (?P<url>\S+)\.$'
)


def reference_url(url: str) -> bool:
    """Allow only an exact reviewed authority, without credentials, parser ambiguity or unusual ports."""
    if not url or any(not '!' <= char <= '~' or char in '\\<>"\'`' for char in url):
        return False
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme in ('http', 'https')
            and parsed.hostname in REFERENCE_HOSTS
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 80 if parsed.scheme == 'http' else 443)
            and parsed.netloc.lower() in (parsed.hostname, f'{parsed.hostname}:{parsed.port}')
        )
    except ValueError:
        return False


@lru_cache(maxsize=1)
def _authored() -> tuple[frozenset[str], frozenset[str]]:
    # Resolve after DTO initialization; these modules use GuideQuery/GuideSection themselves.
    from .hunt_playbooks import _security_onion_workflow
    from .hunt_queries import TEMPLATES
    from .hunt_query_elastic import ECS_DLL, ECS_PROCESS, ECS_REGISTRY, EQL_SYNTAX, LUCENE_SYNTAX, ONION_HUNT

    technical = set(_security_onion_workflow().lines)
    references = {ECS_DLL, ECS_PROCESS, ECS_REGISTRY, EQL_SYNTAX, LUCENE_SYNTAX, ONION_HUNT}
    for template in TEMPLATES:
        for prefix, values in (
            ('Requires: ', template.prerequisites),
            ('Other possible cause: ', template.false_positives),
            ('Review a match: ', template.triage),
            ('Limits: ', (template.limits,)),
        ):
            technical.update(prefix + value for value in values)
        technical.update(f'Step {number}. {step}' for number, step in enumerate(template.steps, 1))
        references.update(template.sources)
    references.update(line[8:] for line in technical if line.startswith('Source: '))
    return frozenset(technical), frozenset(references)


def _source_span(guide: HuntGuide, section: GuideSection, line: str) -> tuple[int, int] | None:
    from .hunt_guide_sources import source_line
    from .threat_library import library

    url = ''
    end = len(line)
    if (
        guide.kind == 'document'
        and section.title == 'Why this hunt matters'
        and line.startswith('Source reference: ')
    ):
        url = line.removeprefix('Source reference: ')
    elif (
        guide.kind == 'industry'
        and section.title == 'Groups known to target this sector'
        and line.startswith('Target mapping reference: ')
    ):
        url = line.removeprefix('Target mapping reference: ')
    elif section.title == 'Catalog sources':
        url = next((source.url for source in guide.catalog_sources if line == source_line(source)), '')
    elif section.title == 'Techniques and sources':
        url = next(
            (
                item.source_url
                for item in guide.techniques
                if line.startswith(f'{item.id}: ') and line.endswith(f' Source: {item.source_url}')
            ),
            '',
        )
    elif section.title == 'Behaviours to check' and (
        match := re.fullmatch(r'(T\d{4}(?:\.\d{3})?): Review .* Source: (\S+)', line)
    ):
        catalog = library()
        context = catalog.techniques.get(match[1])
        if (context is None or not context.detections) and '.' in match[1]:
            context = catalog.techniques.get(match[1].split('.')[0])
        if context and any(item.url == match[2] for item in context.detections):
            url = match[2]
    elif section.title in ('Reports used', 'Why this hunt matters'):
        pattern = _REPORT_SOURCE if section.title == 'Reports used' else _CLAIM_SOURCE
        unambiguous = section.title != 'Reports used' or line.count(' Source URL: ') == 1
        if unambiguous and (match := pattern.fullmatch(line)):
            url, end = match['url'], match.end('url')
    elif (
        line.startswith('Source: ')
        and line[8:] in _authored()[1]
        and (
            bool(section.queries)
            or section.title in ('Query language and field references', 'Follow a lead in Security Onion 2.4')
        )
    ):
        url = line[8:]
    elif section.queries and line.startswith(('Software source: ', 'Group source: ')):
        candidate = line.partition(': ')[2]
        catalog = library()
        sources = catalog.software.values() if line.startswith('Software') else catalog.groups.values()
        if any(item.url == candidate for item in sources):
            url = candidate
    return (end - len(url), end) if reference_url(url) else None


def _escape(text: str) -> str:
    escaped = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return re.sub(r'([\\`*_{}\[\]()#+!|~])', r'\\\1', escaped).replace('\n', ' ')


def _code(text: str, markdown: bool) -> str:
    if not markdown:
        return text
    fence = '`' * (1 + max((len(run) for run in re.findall(r'`+', text)), default=0))
    pad = (
        ' '
        if (
            text.startswith('`')
            or text.endswith('`')
            or (text.startswith(' ') and text.endswith(' ') and text.strip())
        )
        else ''
    )
    return fence + pad + text + pad + fence


def _plain(text: str, *, markdown: bool, technical: bool) -> str:
    parts = []
    position = 0
    for match in _IDENTIFIER.finditer(text) if technical else ():
        before = defang_text(text[position : match.start()])
        parts.append(_escape(before) if markdown else before)
        parts.append(_code(match.group(), markdown))
        position = match.end()
    remaining = defang_text(text[position:])
    parts.append(_escape(remaining) if markdown else remaining)
    return ''.join(parts)


def prose(text: str, *, markdown: bool, technical: bool = False) -> str:
    """Support literal inline code only; arbitrary prose and code-span IOCs remain defanged."""
    runs = list(re.finditer(r'`+', text))
    pieces: list[tuple[bool, str]] = []
    position, index = 0, 0
    while index < len(runs):
        opening = runs[index]
        closing = next(
            (offset for offset in range(index + 1, len(runs)) if runs[offset].group() == opening.group()),
            None,
        )
        if closing is None:
            index += 1
            continue
        pieces.append((False, text[position : opening.start()]))
        pieces.append((True, text[opening.end() : runs[closing].start()]))
        position, index = runs[closing].end(), closing + 1
    pieces.append((False, text[position:]))
    visible = ''.join(value for _, value in pieces)
    if not technical and ''.join(defang_text(value) for _, value in pieces) != defang_text(visible):
        # Code boundaries may hide a URL/domain from separate token checks. Preserve the safely
        # defanged visible line as plain text instead of assembling a live indicator after formatting.
        return _plain(visible, markdown=markdown, technical=False)
    return ''.join(
        _code(value if technical else defang_text(value), markdown)
        if is_code
        else _plain(value, markdown=markdown, technical=technical)
        for is_code, value in pieces
    )


def section_line(guide: HuntGuide, section: GuideSection, line: str, *, markdown: bool) -> str:
    """Only generated source fields and exact authored guidance can grant formatting exceptions."""
    if line.endswith(SHORTENED_LINE):
        return prose(line, markdown=markdown)
    if span := _source_span(guide, section, line):
        start, end = span
        return (
            prose(line[:start], markdown=markdown)
            + _code(line[start:end], markdown)
            + prose(line[end:], markdown=markdown)
        )
    technical = line in _authored()[0] and (
        bool(section.queries) or section.title == 'Follow a lead in Security Onion 2.4'
    )
    return prose(line, markdown=markdown, technical=technical)
