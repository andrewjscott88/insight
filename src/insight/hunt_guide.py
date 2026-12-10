"""A hunt plan to read or download. Plain text in; no model, queries or rule execution."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Literal

from .hunt_guide_prose import bounded_annotations, markdown_text, prose_line
from .ioc_export import defang_text
from .pdf_writer import BOLD, Block, code, heading, paragraph, printable, render


@dataclass(frozen=True, slots=True)
class GuideQuery:
    """A reviewed static example, never built from report text or interpolated indicators."""

    title: str
    language: Literal['kql', 'spl', 'elastic-eql', 'security-onion']
    text: str


@dataclass(frozen=True, slots=True)
class GuideSection:
    title: str
    lines: tuple[str, ...]
    queries: tuple[GuideQuery, ...] = ()
    reference_urls: tuple[str, ...] = ()
    code_identifiers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        references, identifiers = bounded_annotations(self.lines, self.reference_urls, self.code_identifiers)
        object.__setattr__(self, 'reference_urls', references)
        object.__setattr__(self, 'code_identifiers', identifiers)


@dataclass(frozen=True, slots=True)
class GuideTechnique:
    """One ranked exact technique, with its visible evidence and reproducible selection inputs."""

    id: str
    name: str
    tactics: tuple[str, ...]
    report_ids: tuple[str, ...]
    evidence_kind: str
    has_playbook: bool
    catalog_groups: int
    catalog_group_total: int
    reason: str
    source_url: str
    software_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GuideCatalogSource:
    """Public catalog metadata; linked is scoped to the reader's current visible associations."""

    source_id: str
    title: str
    url: str
    publisher: str = ''
    published_at: str = ''
    linked: bool = False


@dataclass(frozen=True, slots=True)
class HuntGuide:
    kind: str
    ref: str
    title: str
    summary: str
    tlp: str
    created_at: str
    sections: tuple[GuideSection, ...]
    techniques: tuple[GuideTechnique, ...] = ()
    catalog_sources: tuple[GuideCatalogSource, ...] = ()
    id: str = ''
    schema_version: str = 'insight-hunt-guide-1'
    content_hash: str = ''
    build_commit: str = 'unknown'
    attack_release: str = ''
    valid_until: str = ''


_SIZE_LIMIT = GuideSection(
    'Guide size limit',
    ('Some text was shortened to keep this guide small. Open the source report or profile for more.',),
)


def bounded(guide: HuntGuide) -> HuntGuide:
    """Cap all feed-derived text and the full plan; keep the label even when evidence is shortened."""
    # Rendering may bound an already-bounded guide. Only our exact generated notice is outside the budget.
    source_sections = tuple(section for section in guide.sections if section != _SIZE_LIMIT)
    remaining, shortened = 40_000, len(source_sections) != len(guide.sections)
    priority = (
        {'Techniques and sources', 'Additional report techniques', 'Gaps and limits', 'Evidence selection'}
        if guide.techniques
        else set()
    )
    if guide.catalog_sources:
        priority.add('Catalog sources')
    reserved = sum(
        min(1_200, len(' '.join(line.split())))
        for section in source_sections[:24]
        if section.title in priority
        for line in section.lines[:150]
    )
    sections = []
    query_count = 0
    query_sections = 0
    for section in source_sections[:24]:
        lines = []
        for line in section.lines[:150]:
            clean = ' '.join(line.split())
            budget = remaining if section.title in priority else max(0, remaining - reserved)
            capped = clean[: min(1_200, budget)]
            if section.title in priority:
                reserved -= min(1_200, len(clean))
            shortened |= len(capped) != len(clean)
            if capped:
                lines.append(capped)
                remaining -= len(capped)
        shortened |= len(section.lines) > 150
        queries = []
        omitted = len(section.queries) > 4
        for query in section.queries[:4]:
            if query_sections == 4 or query_count == 16 or not _valid_query(query):
                omitted = True
            else:
                queries.append(query)
                query_count += 1
        if queries:
            query_sections += 1
        if omitted:
            lines.insert(0, 'An example query was omitted because it exceeds the supported size or format.')
        references, identifiers = bounded_annotations(
            tuple(lines), section.reference_urls, section.code_identifiers
        )
        sections.append(
            GuideSection(section.title[:120], tuple(lines), tuple(queries), references, identifiers)
        )
    shortened |= len(source_sections) > 24 or len(guide.title) > 300 or len(guide.summary) > 1_200
    if shortened:
        sections.append(_SIZE_LIMIT)
    return replace(guide, title=guide.title[:300], summary=guide.summary[:1_200], sections=tuple(sections))


def _valid_query(query: GuideQuery) -> bool:
    """Bound code without rewriting whitespace, string literals or operators into different queries."""
    return (
        query.language in ('kql', 'spl', 'elastic-eql', 'security-onion')
        and 0 < len(query.title) <= 120
        and 0 < len(query.text) <= 2_500
        and bool(query.text.strip())
        and all(char == '\n' or ' ' <= char <= '~' for char in query.text)
        and len(query.text.split('\n')) <= 40
        and all(len(line) <= 100 for line in query.text.split('\n'))
    )


def query_languages(sections: tuple[GuideSection, ...]) -> frozenset[str]:
    """Languages that survive the same query validation and section caps as the rendered guide."""
    languages: set[str] = set()
    query_sections = 0
    for section in sections[:24]:
        found = {query.language for query in section.queries[:4] if _valid_query(query)}
        if found:
            languages.update(found)
            query_sections += 1
            if query_sections == 4:
                break
    return frozenset(languages)


def _markdown(text: str) -> str:
    return markdown_text(text)


def to_markdown(guide: HuntGuide) -> str:
    guide = bounded(guide)
    lines = [
        f'# {_markdown(defang_text(guide.title))}',
        '',
        f'TLP:{guide.tlp} | Created: {_markdown(guide.created_at)}',
        '',
        _markdown(defang_text(guide.summary)),
    ]
    if guide.content_hash:
        lines += [
            '',
            f'Guide ID: `{guide.id}` | Schema: `{guide.schema_version}`',
            f'Content SHA-256: `{guide.content_hash}`',
            f'Build commit: `{guide.build_commit}` | ATT&CK release: {_markdown(guide.attack_release)}',
            f'Review again by: {_markdown(guide.valid_until)}. Downloads always recheck current access.',
        ]
    for section in guide.sections:
        lines += ['', f'## {_markdown(defang_text(section.title))}', '']
        lines += [
            '- '
            + prose_line(
                line, section.reference_urls, section.code_identifiers, defang=defang_text, markdown=True
            )
            for line in section.lines
        ]
        for query in section.queries:
            fence = '`' * max(3, 1 + max((len(run) for run in re.findall(r'`+', query.text)), default=0))
            lines += [
                '',
                f'### {_markdown(query.title)}',
                '',
                fence + query.language,
                query.text,
                fence,
            ]
    lines += ['', 'Built by Insight from saved intelligence and fixed guidance. No AI wrote this guide.', '']
    return '\n'.join(lines)


def to_pdf(guide: HuntGuide) -> bytes:
    guide = bounded(guide)
    blocks = [
        Block('H1', [(BOLD, defang_text(guide.title))], size=18, leading=23, before=0),
        paragraph(f'Created: {guide.created_at} | TLP:{guide.tlp}', grey=True),
        paragraph(defang_text(guide.summary)),
        paragraph(
            'Evidence indicators use [.] and hxxp so they are not opened by mistake. '
            + ('Example queries keep their original syntax. ' if query_languages(guide.sections) else '')
            + 'Built by Insight from saved intelligence and fixed guidance. No AI wrote this guide.',
            size=9,
            leading=12,
            before=4,
            grey=True,
        ),
    ]
    if guide.content_hash:
        blocks += [
            paragraph(f'Guide ID: {guide.id} | Schema: {guide.schema_version}', size=9, leading=12),
            paragraph(f'Content SHA-256: {guide.content_hash}', size=9, leading=12),
            paragraph(
                f'Build commit: {guide.build_commit} | ATT&CK release: {guide.attack_release}',
                size=9,
                leading=12,
            ),
            paragraph(f'Review again by: {guide.valid_until}', size=9, leading=12),
        ]
    for section in guide.sections:
        blocks.append(heading(defang_text(section.title)))
        blocks += [
            paragraph(
                prose_line(line, section.reference_urls, section.code_identifiers, defang=defang_text),
                before=4,
                leading=14,
            )
            for line in section.lines
        ]
        for query in section.queries:
            example = code(query.text)
            blocks.append(
                paragraph(
                    f'{query.title} ({query.language.upper()})',
                    before=8,
                    keep_with_next=example.before + len(query.text.split('\n')) * example.leading,
                )
            )
            blocks.append(example)
    if not all(printable(text) for block in blocks for _, text in block.runs):
        blocks.insert(
            4,
            paragraph(
                'Some characters cannot be shown here and print as "?". The Markdown keeps them.',
                size=9,
                leading=12,
                before=4,
                grey=True,
            ),
        )
    return render(
        blocks,
        title=defang_text(guide.title),
        subject=f'Threat hunt guide, TLP:{guide.tlp}',
        tlp=guide.tlp,
        when=guide.created_at,
    )
