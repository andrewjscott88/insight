"""A hunt plan to read or download. Plain text in; no model, queries or rule execution."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from .hunt_guide_hunts import PlannedHunt
from .hunt_guide_prose import bounded_annotations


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
class PlaybookSection(GuideSection):
    """Internal provenance for a generated template section; exported fields stay unchanged."""


@dataclass(frozen=True, slots=True)
class LegacyPlaybookSection(PlaybookSection):
    """A compatibility copy whose authoritative facts have moved to typed hunts."""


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
    schema_version: str = 'insight-hunt-guide-2'
    content_hash: str = ''
    build_commit: str = 'unknown'
    attack_release: str = ''
    valid_until: str = ''
    hunts: tuple[PlannedHunt, ...] = ()


_SIZE_LIMIT = GuideSection(
    'Guide size limit',
    ('Some text was shortened to keep this guide small. Open the source report or profile for more.',),
)


def bounded(guide: HuntGuide, *, text_budget: int = 40_000) -> HuntGuide:
    """Cap all feed-derived text and the full plan; keep the label even when evidence is shortened."""
    # Rendering may bound an already-bounded guide. Only our exact generated notice is outside the budget.
    source_sections = tuple(section for section in guide.sections if section != _SIZE_LIMIT)
    remaining, shortened = min(40_000, max(0, text_budget)), len(source_sections) != len(guide.sections)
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
            capped = clean[: min(1_200, budget)].rstrip()
            # An indicator and its date/age/use guidance form one unit, including in reconstructed v2
            # displays. Never leave a value printed without its required context at a budget boundary.
            if section.title == 'Reviewed indicators to check' and len(capped) != len(clean):
                capped = ''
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
            if query_sections == 6 or query_count == 24 or not _valid_query(query):
                omitted = True
            else:
                queries.append(query)
                query_count += 1
        if queries:
            query_sections += 1
        if omitted:
            shortened |= len(lines) > 149
            lines = lines[:149]
            lines.insert(0, 'An example query was omitted because it exceeds the supported size or format.')
        references, identifiers = bounded_annotations(
            tuple(lines), section.reference_urls, section.code_identifiers
        )
        sections.append(
            replace(
                section,
                title=section.title[:120],
                lines=tuple(lines),
                queries=tuple(queries),
                reference_urls=references,
                code_identifiers=identifiers,
            )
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
            if query_sections == 6:
                break
    return frozenset(languages)


def to_markdown(guide: HuntGuide) -> str:
    """Project current facts once, then render the self-contained v2 document."""
    from .hunt_guide_payload import to_document
    from .hunt_guide_render import to_markdown as render_markdown

    return render_markdown(to_document(guide))


def to_pdf(guide: HuntGuide) -> bytes:
    """Render only a supplied v2 projection; no source lookup occurs during PDF creation."""
    from .hunt_guide_payload import to_document
    from .hunt_guide_render import to_pdf as render_pdf

    return render_pdf(to_document(guide))
