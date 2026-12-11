"""Label software-derived planning without adding direct actor mappings or query matches (R13)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace

from .attack import technique
from .hunt_guide import GuideSection, GuideTechnique
from .threat_library import Group, Library, Software

EMPTY_CATALOG = 'No direct techniques are mapped to this group in the ATT&CK catalog.'
SOFTWARE_LIMIT = (
    'Software-derived methods are planning ideas, not direct group mappings or proof of activity.'
)


def fallback_software(group: Group | None, catalog: Library) -> tuple[Software, ...]:
    """Only a catalog group with no direct mappings may use its exact, loaded software links."""
    if group is None or group.techniques:
        return ()
    return tuple(catalog.software[sid] for sid in sorted(set(group.software)) if sid in catalog.software)


def software_methods(software: Iterable[Software]) -> dict[str, tuple[str, ...]]:
    """Keep exact known technique IDs and their software sources; never expand parent techniques."""
    sources: dict[str, set[str]] = {}
    for item in software:
        for tid in item.techniques:
            if technique(tid) is not None:
                sources.setdefault(tid, set()).add(item.id)
    return {tid: tuple(sorted(ids)) for tid, ids in sorted(sources.items())}


def software_ranking(
    ranking: tuple[GuideTechnique, ...], software: Iterable[Software]
) -> tuple[GuideTechnique, ...]:
    """Annotate existing ranked candidates without changing their order or report evidence."""
    sources = software_methods(software)
    ranked = []
    for item in ranking:
        ids = sources.get(item.id, ())
        if ids:
            shown = ', '.join(ids[:12])
            extra = f' and {len(ids) - 12} more software records' if len(ids) > 12 else ''
            item = replace(
                item,
                software_ids=ids,
                reason=f'Software-derived from {shown}{extra}; not a direct group mapping. {item.reason}',
            )
        ranked.append(item)
    return tuple(ranked)


def software_section(software: tuple[Software, ...], attack_version: str) -> GuideSection:
    """Keep catalog software provenance separate from imported reports and query selection."""
    methods = software_methods(software)
    lines = [
        SOFTWARE_LIMIT,
        'Only direct software links in the loaded catalog supply these methods. '
        'They add technique and log guidance, not actor query examples. '
        'Current linked report tags can still select an existing example.',
        f'ATT&CK {attack_version}: {len(methods)} known method IDs from '
        f'{len(software)} loaded linked software records.',
    ]
    if not methods:
        lines.append('No known technique IDs are available from the linked software for this group.')
    lines.extend(
        f'Source id: attack:{item.id}. Linked software: {item.name} ({item.id}). Source: {item.url}'
        for item in software
    )
    return GuideSection(
        'Software-derived planning', tuple(lines), reference_urls=tuple(item.url for item in software)
    )
