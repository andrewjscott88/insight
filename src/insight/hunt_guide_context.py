"""Bounded, sourced catalog context for hunt guides; no attribution or activity inference."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import date

from .industries import BY_KEY
from .threat_library import SOURCE_NAMES, Group, Library, Software

MAX_CONTEXT_LINES = 80
MAX_CONTEXT_CHARACTERS = 12_000
MAX_LINE_CHARACTERS = 1_200
_SHORTENED = ' [Text shortened; open the source record for the rest.]'


@dataclass(frozen=True, slots=True)
class SectorDecision:
    """Only visible decision metadata: private reasons and publisher text never enter this projection."""

    id: str
    industry: str
    decision: str
    reference: str = ''


def _line(text: str, source_id: str) -> str:
    if len(source_id) > 160 or not all(' ' <= character <= '~' for character in source_id):
        source_id = 'unavailable'
    prefix = f'Source id: {source_id}. '
    clean = ' '.join(text.split())
    available = MAX_LINE_CHARACTERS - len(prefix)
    if len(clean) > available:
        clean = clean[: available - len(_SHORTENED)].rstrip() + _SHORTENED
    return prefix + clean


def _bounded(lines: Iterable[str], source_id: str) -> tuple[str, ...]:
    notice = _line(
        'Further context was omitted to keep this guide small; open the source records.', source_id
    )
    out: list[str] = []
    remaining = MAX_CONTEXT_CHARACTERS
    for line in lines:
        if len(out) == MAX_CONTEXT_LINES - 1 or len(line) + len(notice) > remaining:
            out.append(notice)
            break
        out.append(line)
        remaining -= len(line)
    return tuple(out)


def _date(value: str) -> str:
    """Only a complete supported catalog date is a date; missing and malformed values stay unknown."""
    if len(value) != 10:
        return 'unknown'
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return 'unknown'
    return value if parsed.isoformat() == value else 'unknown'


def _sectors(group: Group, removed: frozenset[str]) -> Iterator[str]:
    sources: dict[str, set[str]] = {}
    for claim in group.claims:
        kept = {key for key in claim.industries if key in BY_KEY and key not in removed}
        if kept:
            sources.setdefault(claim.source, set()).update(kept)
    for source, sectors in sorted(sources.items()):
        names = ', '.join(BY_KEY[key].name for key in BY_KEY if key in sectors)
        provider = SOURCE_NAMES.get(source, source)
        yield _line(f'Catalog sector claims ({provider}): {names}.', f'{source}:{group.id}')
    if not sources:
        yield _line('No catalog sector claims are shown.', f'attack:{group.id}')


def _decisions(decisions: tuple[SectorDecision, ...]) -> Iterator[str]:
    for decision in sorted(decisions, key=lambda item: (item.industry, item.id)):
        if decision.industry not in BY_KEY or decision.decision not in ('added', 'removed'):
            continue
        sector = BY_KEY[decision.industry].name
        action = 'Analyst sector mapping' if decision.decision == 'added' else 'Sector mapping excluded'
        reference = f' Reference: {decision.reference}.' if decision.reference else ''
        yield _line(f'{action}: {sector}.{reference}', f'industry-claim:{decision.id}')


def _group(group: Group, catalog: Library, removed: frozenset[str]) -> Iterator[str]:
    source = f'attack:{group.id}'
    yield _line(f'Catalog description: {group.description or "not recorded"}', source)
    yield from _sectors(group, removed)
    if group.campaigns:
        for campaign in sorted(group.campaigns, key=lambda item: (item.last_seen, item.id), reverse=True):
            campaign_source = f'attack:{campaign.id}' if campaign.id else source
            yield _line(
                f'Catalog campaign attributed to {group.id}: {campaign.id or "ID unavailable"} '
                f'{campaign.name}. Campaign first seen: {_date(campaign.first_seen)}; '
                f'last seen: {_date(campaign.last_seen)}.',
                campaign_source,
            )
    else:
        yield _line('No attributed campaign records or campaign activity dates are recorded.', source)
    if group.software:
        for ref in sorted(set(group.software)):
            software = catalog.software.get(ref)
            label = f'{ref} {software.name} ({software.type})' if software else f'{ref} (name not available)'
            software_source = f'{source}, attack:{ref}' if software else source
            yield _line(
                f'Catalog linked software: {label}; direct uses link from {group.id}.', software_source
            )
    else:
        yield _line('No linked software is recorded.', source)
    yield _line(f'Catalog record updated: {_date(group.modified)} (record date).', source)


def actor_context(
    catalog: Library,
    *,
    ref: str,
    description: str,
    group: Group | None,
    decisions: tuple[SectorDecision, ...] = (),
) -> tuple[str, ...]:
    """Source-tagged catalog background and separately labelled, already-visible analyst metadata.

    A visible removal filters catalog sector mappings. Callers must retain every decision's effective
    TLP even if its only effect is an exclusion, and must never supply a hidden actor or private reason.
    Campaign dates stay with their campaign; a catalog update date never becomes an activity date.
    """
    primary = f'attack:{ref}' if group is not None and ref == group.id else f'actor:{ref}'
    removed = frozenset(item.industry for item in decisions if item.decision == 'removed')

    def lines() -> Iterator[str]:
        if group is None or ref != group.id:
            yield _line(f'Actor profile description: {description or "not recorded"}', primary)
            if group is not None:
                yield _line(f'An analyst linked this profile to catalog group {group.id}.', primary)
        if group is not None:
            yield from _group(group, catalog, removed)
        yield from _decisions(decisions)

    return _bounded(lines(), primary)


def software_context(software: Software, catalog: Library) -> tuple[str, ...]:
    """Direct software fields only; related actors never lend it their sectors, campaigns or dates."""
    source = f'attack:{software.id}'

    def lines() -> Iterator[str]:
        yield _line(f'Catalog description: {software.description or "not recorded"}', source)
        yield _line(f'Catalog platforms: {", ".join(software.platforms) or "not recorded"}.', source)
        yield _line('Direct software sector and campaign history: not recorded in this catalog.', source)
        yield _line('Software first seen: unknown; last seen: unknown.', source)
        if software.groups:
            for ref in sorted(set(software.groups)):
                group = catalog.groups.get(ref)
                label = f'{ref} {group.name}' if group else f'{ref} (name not available)'
                group_source = f'{source}, attack:{ref}' if group else source
                yield _line(f'Catalog group uses link: {label}.', group_source)
        else:
            yield _line('No direct group uses links are recorded.', source)

    return _bounded(lines(), source)
