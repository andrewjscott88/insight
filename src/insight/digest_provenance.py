"""Conservative source classification and origin grouping; neither verifies a publisher's claims."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

if TYPE_CHECKING:
    from .services.brief import BriefDocument


@dataclass(frozen=True, slots=True)
class SourceProfile:
    source_kind: str
    publisher_family: str
    priority: int = 0


_UNKNOWN = SourceProfile('Unclassified report', '', 1)
_CISA = SourceProfile('Government advisory', 'CISA')
_NCSC = SourceProfile('Government advisory', 'UK NCSC')
_CISCO = SourceProfile('Technical research', 'Cisco')
_MICROSOFT = SourceProfile('Technical research', 'Microsoft')
_ESET = SourceProfile('Technical research', 'ESET')
_KASPERSKY = SourceProfile('Technical research', 'Kaspersky')
_DFIR = SourceProfile('Technical research', 'The DFIR Report')
_SANS = SourceProfile('Community analysis', 'SANS ISC')
_RECORD = SourceProfile('News context', 'Recorded Future', 2)
_ABUSE = SourceProfile('Community analysis', 'abuse.ch')
_OTX = SourceProfile('Community analysis', 'OTX community')
_KEYS = {
    'cisa-kev': _CISA,
    'cisa-csaf': _CISA,
    'ncsc': _NCSC,
    'uk-ncsc': _NCSC,
    'talos': _CISCO,
    'cisco-talos': _CISCO,
    'microsoft-ti': _MICROSOFT,
    'microsoft-threat-intelligence': _MICROSOFT,
    'eset': _ESET,
    'welivesecurity': _ESET,
    'securelist': _KASPERSKY,
    'kaspersky': _KASPERSKY,
    'dfir-report': _DFIR,
    'the-dfir-report': _DFIR,
    'sans-isc': _SANS,
    'the-record': _RECORD,
    'urlhaus': _ABUSE,
    'threatfox': _ABUSE,
    'malwarebazaar': _ABUSE,
    'alienvault-otx': _OTX,
}
_HOSTS = {
    'cisa.gov': _CISA,
    'ncsc.gov.uk': _NCSC,
    'talosintelligence.com': _CISCO,
    'microsoft.com': _MICROSOFT,
    'welivesecurity.com': _ESET,
    'eset.com': _ESET,
    'securelist.com': _KASPERSKY,
    'kaspersky.com': _KASPERSKY,
    'thedfirreport.com': _DFIR,
    'isc.sans.edu': _SANS,
    'dshield.org': _SANS,
    'therecord.media': _RECORD,
}
_NEWS_NAMES = {'the record', 'the record recorded future news', 'recorded future news'}


def _words(value: str) -> str:
    return ' '.join(re.findall(r'\w+', unicodedata.normalize('NFKC', value).casefold()))


def _host(url: str) -> str:
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ('http', 'https') or parts.username or parts.password:
            return ''
        return (parts.hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def source_profile(doc: BriefDocument) -> SourceProfile:
    """Describe a known source model, not verified truth; names alone never promote unknown material."""
    key = (doc.source_key or '').strip().casefold().replace('_', '-')
    hostname = _host(doc.source_url)
    host_profile = next(
        (profile for host, profile in _HOSTS.items() if hostname == host or hostname.endswith('.' + host)),
        _UNKNOWN,
    )
    # A copied news item must not become primary evidence through a different feed key or import route.
    if key == 'the-record' or host_profile == _RECORD or _words(doc.source_name) in _NEWS_NAMES:
        return _RECORD
    return _KEYS.get(key, host_profile)


def is_news(doc: BriefDocument) -> bool:
    return source_profile(doc).source_kind == 'News context'


def priority_documents(docs: Iterable[BriefDocument]) -> tuple[BriefDocument, ...]:
    """Known non-news source models precede unclassified reports; stable ties prefer recent collection."""
    recent = sorted(
        (doc for doc in docs if not is_news(doc)), key=lambda d: (d.created_at, d.id), reverse=True
    )
    return tuple(sorted(recent, key=lambda doc: source_profile(doc).priority))


def _canonical_url(url: str) -> str:
    hostname = _host(url)
    if not hostname:
        return ''
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ''
    host = hostname.removeprefix('www.')
    if port and port != (443 if parts.scheme.lower() == 'https' else 80):
        host += f':{port}'
    parameters = sorted(
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if not key.casefold().startswith('utm_')
        and key.casefold() not in {'fbclid', 'gclid', 'mc_cid', 'mc_eid'}
    )
    return urlunsplit(('https', host, parts.path.rstrip('/') or '/', urlencode(parameters), ''))


def _groups(
    docs: Iterable[BriefDocument], provenance: Mapping[str, str] | None, *, families: bool
) -> tuple[tuple[str, ...], ...]:
    documents = {doc.id: doc for doc in docs}
    parent = {identifier: identifier for identifier in documents}

    def find(identifier: str) -> str:
        while parent[identifier] != identifier:
            parent[identifier] = parent[parent[identifier]]
            identifier = parent[identifier]
        return identifier

    seen: dict[tuple[str, str], str] = {}
    for identifier, doc in sorted(documents.items()):
        profile = source_profile(doc)
        signals = [('family', profile.publisher_family)] if families and profile.publisher_family else []
        title = _words(doc.title)
        if len(title) >= 24 and len(title.split()) >= 4:
            signals.append(('title', title))
        url = _canonical_url(provenance.get(identifier, doc.source_url) if provenance else doc.source_url)
        shared_catalog = 'known_exploited_vulnerabilities' in url or 'known-exploited-vulnerabilities' in url
        if url and not shared_catalog and (doc.source_key or '').casefold() != 'cisa-kev':
            signals.append(('url', url))
        for signal in signals:
            if signal in seen:
                parent[find(identifier)] = find(seen[signal])
            else:
                seen[signal] = identifier
    groups: dict[str, list[str]] = {}
    for identifier in sorted(documents):
        groups.setdefault(find(identifier), []).append(identifier)
    return tuple(sorted(tuple(group) for group in groups.values()))


def evidence_groups(
    docs: Iterable[BriefDocument], provenance: Mapping[str, str] | None = None
) -> tuple[tuple[str, ...], ...]:
    """Group likely shared origins, not incidents or proven independent findings.

    Every known publisher family counts at most once. Identical substantive titles or report URLs can
    merge different families, but different titles and URLs never establish independence. Unknown names
    do not create a known family. The KEV catalog is shared by many CVEs and is not a report identity.
    """
    return _groups(docs, provenance, families=True)


def report_groups(docs: Iterable[BriefDocument]) -> tuple[tuple[str, ...], ...]:
    """Likely copies by title or report URL only; different reports from one publisher remain distinct."""
    return _groups(docs, None, families=False)
