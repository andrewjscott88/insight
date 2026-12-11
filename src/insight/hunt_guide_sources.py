"""Bounded catalog references, without fetching a source or inferring missing publication facts."""

from __future__ import annotations

from urllib.parse import urlsplit

from .hunt_guide import GuideCatalogSource, GuideSection
from .threat_library import Library

MAX_SOURCES = 25
MAX_SOURCE_TEXT = 10_000


def _text(value: str, limit: int) -> str:
    value = ' '.join(value.split())
    return value if len(value) <= limit else value[: limit - 17] + ' [text shortened]'


def _usable_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        _ = parsed.port  # Reject malformed and out-of-range ports without opening the URL.
        return (
            0 < len(url) <= 600
            and not any(char.isspace() or ord(char) < 32 for char in url)
            and parsed.scheme in ('http', 'https')
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        return False


def source_line(source: GuideCatalogSource) -> str:
    """One shared plain-text representation for preview, Markdown and PDF."""
    state = (
        'Linked to a current report in this instance.'
        if source.linked
        else 'Not linked in this instance (within your sharing limit).'
    )
    return (
        f'[{source.source_id}] {source.title}. '
        f'Publisher: {source.publisher or "Not supplied by catalog"}. '
        f'Publication date: {source.published_at or "Not supplied by catalog"}. '
        f'{state} Source URL: {source.url}'
    )


def catalog_sources(catalog: Library, kind: str, ref: str) -> tuple[tuple[GuideCatalogSource, ...], int]:
    """The profile plus original catalog citations, in catalog order; local reference IDs are scoped.

    A citation's catalog name is its display title, not a reconstructed publisher article title.
    Unknown publisher and date stay empty. Record modification dates never become publication dates.
    """
    candidates = []
    if kind == 'actor' and (group := catalog.groups.get(ref)):
        candidates.append(GuideCatalogSource(f'attack:{ref}', group.name, group.url, 'MITRE ATT&CK'))
        candidates.extend(
            GuideCatalogSource(
                f'attack:{ref}:reference:{number}',
                citation.name,
                citation.url,
                citation.publisher,
                citation.published_at,
            )
            for number, citation in enumerate(group.references, 1)
        )
    elif kind == 'software' and (software := catalog.software.get(ref)):
        candidates.append(GuideCatalogSource(f'attack:{ref}', software.name, software.url, 'MITRE ATT&CK'))
    sources: list[GuideCatalogSource] = []
    remaining = MAX_SOURCE_TEXT
    for source in candidates:
        if (
            len(sources) == MAX_SOURCES
            or len(source.source_id) > 80
            or not all('!' <= char <= '~' for char in source.source_id)
            or not _usable_url(source.url)
        ):
            continue
        source = GuideCatalogSource(
            source.source_id,
            _text(source.title, 160),
            source.url,
            _text(source.publisher, 100),
            _text(source.published_at, 32),
        )
        size = len(source_line(source))
        if size <= remaining:
            sources.append(source)
            remaining -= size
    return tuple(sources), len(candidates) - len(sources)


def sources_section(sources: tuple[GuideCatalogSource, ...], omitted: int) -> tuple[GuideSection, ...]:
    if not sources and not omitted:
        return ()
    lines = [
        'These public catalog references are separate from the analyst-linked reports above. '
        'A catalog citation is context, not a report imported or reviewed in this instance.',
        *(source_line(source) for source in sources),
    ]
    if omitted:
        lines.append(
            f'{omitted} catalog sources were omitted because of the source count, text or URL limit. '
            'Open the catalog profile for the complete references.'
        )
    return (
        GuideSection('Catalog sources', tuple(lines), reference_urls=tuple(source.url for source in sources)),
    )
