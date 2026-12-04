"""Shared digest inputs and dated vulnerability context, using cached facts only."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta

from .brief_facts import RELEASE_LINE, _day, _source, _time, count_of, is_demo
from .cve_scores import CveScores
from .digest_provenance import source_profile
from .digest_types import DigestEpss, DigestEvidence, DigestKev, DigestVulnerabilityContext
from .services.brief import KEV_SOURCE, BriefDocument, BriefKev

EPSS_CAVEAT = (
    "EPSS is FIRST's estimate of the chance that a published flaw will be exploited in the wild "
    'in the next 30 days. It is not a measure of your exposure or a chance that your business will be hacked.'
)
EPSS_MAX_AGE = timedelta(days=2)


@dataclass(frozen=True)
class DigestData:
    documents: tuple[BriefDocument, ...]
    labels: dict[str, str]
    themes: dict[str, set[str]]
    mentions: dict[str, set[str]]
    kev: tuple[BriefKev, ...]
    scores: dict[str, CveScores]
    source_checks: tuple[tuple[str, str, str, str, str], ...]
    first_received: str
    truncated: bool = False
    history_source: tuple[str, str] | None = None
    previous_cutoff: str | None = None


def _clean(value: str, cap: int) -> str:
    return ' '.join(value.split())[:cap]


def _product_name(kev: BriefKev) -> str:
    """Keep a catalog's product wording when it already starts with the complete vendor name."""
    vendor, product = (' '.join(value.split()) for value in (kev.vendor, kev.product))
    if vendor and (
        product.casefold() == vendor.casefold() or product.casefold().startswith(vendor.casefold() + ' ')
    ):
        return product
    return ' '.join(part for part in (vendor, product) if part) or 'Unknown product'


def _dates(doc: BriefDocument) -> tuple[str | None, str | None, bool]:
    """Trust only stored KEV catalog dates and the CSAF connector's complete Released line.

    Titles and arbitrary report bodies are never date metadata. Ambiguous or malformed trusted lines
    are refused rather than silently converted to a recent collection date.
    """
    if doc.source_key == KEV_SOURCE:
        return None, doc.published or None, bool(doc.published and _day(doc.published) is None)
    if doc.source_key != 'cisa-csaf':
        return None, None, False
    lines = re.findall(r'^Released .*$', doc.body, re.M)
    matches = RELEASE_LINE.findall(doc.body)
    if not lines:
        return None, None, False
    if len(lines) != 1 or len(matches) != 1 or any(value and _day(value) is None for value in matches[0]):
        return None, None, True
    return matches[0][0], None, False


def _publisher_date(doc: BriefDocument) -> str | None:
    return _dates(doc)[0]


def _known_date(doc: BriefDocument) -> str | None:
    published, catalog, _ = _dates(doc)
    return published or catalog


def _documents(data: DigestData, start: datetime, end: datetime) -> dict[str, BriefDocument]:
    result = {}
    for doc in data.documents:
        received = _time(doc.created_at)
        published, catalog, invalid = _dates(doc)
        day = _day(published or catalog or '')
        if is_demo(doc) or received is None or received >= end or invalid:
            continue
        if day is not None and datetime.combine(day, time(), UTC) >= end:
            continue
        # Dates have no hour: include the UTC calendar dates touched, and disclose that precision.
        if (day is not None and day >= start.date()) or (day is None and received >= start):
            result[doc.id] = doc
    return result


def _context_documents(data: DigestData, start: datetime, end: datetime) -> dict[str, BriefDocument]:
    """Secondary watch includes late arrivals, always retaining their older source date."""
    valid = _documents(data, datetime.min.replace(tzinfo=UTC), end)
    return {
        key: doc
        for key, doc in valid.items()
        if (_time(doc.created_at) or end) >= start or ((_known_date(doc) or '') >= start.date().isoformat())
    }


def _evidence(
    docs: list[BriefDocument], start: datetime | None = None, *, continuing: bool = False
) -> tuple[DigestEvidence, ...]:
    unique = {doc.id: doc for doc in docs}
    ordered = sorted(unique.values(), key=lambda doc: (doc.created_at, doc.id), reverse=True)
    first_by_family: dict[str, BriefDocument] = {}
    for doc in ordered:
        first_by_family.setdefault(source_profile(doc).publisher_family or _source(doc), doc)
    diverse = list(first_by_family.values())
    chosen = {doc.id for doc in diverse}
    ordered = diverse + [doc for doc in ordered if doc.id not in chosen]
    return tuple(
        DigestEvidence(
            document_id=doc.id,
            title=_clean(doc.title, 300),
            source_name=_clean(doc.source_name, 160),
            source_kind=source_profile(doc).source_kind,
            publisher_family=source_profile(doc).publisher_family,
            collected_at=doc.created_at,
            published_on=_publisher_date(doc),
            catalog_added_on=_dates(doc)[1],
            timing=(
                'continuing'
                if continuing
                else 'catch-up'
                if start is not None and (known := _known_date(doc)) and known < start.date().isoformat()
                else 'dated-in-window'
                if _known_date(doc)
                else 'date-unknown'
            ),
        )
        for doc in ordered[:5]
    )


def _epss(cve: str, score: CveScores | None, end: datetime) -> DigestEpss:
    checked = score.epss_checked_at if score else ''
    found = score.epss if score else None
    if found is None:
        return DigestEpss(cve=cve, checked_at=checked[:40], status='missing')
    day, fetched = _day(found.date), _time(checked)
    if (
        day is None
        or fetched is None
        or not math.isfinite(found.probability)
        or not 0 <= found.probability <= 1
    ):
        return DigestEpss(cve=cve, score_date=found.date[:10], checked_at=checked[:40], status='invalid')
    dated = datetime.combine(day, time(), UTC)
    if dated >= end or fetched >= end:
        return DigestEpss(cve=cve, score_date=found.date, checked_at=checked, status='future')
    stale = end - dated > EPSS_MAX_AGE or end - fetched > EPSS_MAX_AGE
    return DigestEpss(
        cve=cve,
        probability=found.probability,
        score_date=found.date,
        checked_at=checked,
        status='stale' if stale else 'current',
    )


def _vulnerabilities(
    data: DigestData,
    current: dict[str, BriefDocument],
    start: datetime,
    end: datetime,
) -> DigestVulnerabilityContext:
    mentioned = {cve for cve, ids in data.mentions.items() if ids & current.keys()}
    known, added = [], set()
    for kev in data.kev:
        day = _day(kev.date_added)
        if day is None or datetime.combine(day, time(), UTC) >= end:
            continue
        # KEV has day precision, so state the touched calendar dates rather than inventing an hour.
        recent = day >= start.date()
        if not recent and kev.cve not in mentioned:
            continue
        if recent:
            added.add(kev.cve)
        docs = [doc for doc in current.values() if doc.id in data.mentions.get(kev.cve, set())]
        known.append(
            DigestKev(
                cve=kev.cve,
                product=_clean(_product_name(kev), 300),
                date_added=kev.date_added,
                ransomware=kev.ransomware,
                evidence=_evidence(docs, start),
            )
        )
    known.sort(
        key=lambda item: (not bool(item.evidence), not item.ransomware, item.cve not in added, item.cve)
    )
    scores = [_epss(cve, data.scores.get(cve), end) for cve in sorted(mentioned | {k.cve for k in known})]
    order = {'current': 0, 'stale': 1, 'future': 2, 'invalid': 3, 'missing': 4}
    scores.sort(key=lambda item: (order[item.status], -(item.probability or 0), item.cve))
    counts = Counter(score.status for score in scores)
    ransomware = sum(item.ransomware for item in known)
    summary = [
        f'{count_of(len(known), "flaw")} in this digest {"is" if len(known) == 1 else "are"} '
        f"on CISA's saved known exploited list; {ransomware} {'has' if ransomware == 1 else 'have'} "
        'its known ransomware-use flag.',
        f'{count_of(len(added), "CISA addition")} {"falls" if len(added) == 1 else "fall"} '
        'on the calendar dates covered by this window.',
        f'EPSS: {counts["current"]} current, {counts["stale"]} stale and {counts["missing"]} missing '
        f'estimates; {counts["future"] + counts["invalid"]} cannot be used at the cutoff.',
    ]
    return DigestVulnerabilityContext(
        known_exploited=len(known),
        new_kev=len(added),
        ransomware=ransomware,
        kev_items=tuple(known[:5]),
        epss_items=tuple(scores[:5]),
        current_scores=counts['current'],
        stale_scores=counts['stale'],
        missing_scores=counts['missing'],
        unusable_scores=counts['future'] + counts['invalid'],
        summary=tuple(summary),
        caveat='CISA records known use, not attacks today. An absent ransomware flag does not rule out use. '
        + EPSS_CAVEAT,
    )
