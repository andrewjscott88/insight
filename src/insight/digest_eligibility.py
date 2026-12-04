"""Conservative article selection from bounded saved metadata, not verification of source claims."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

from .digest_provenance import is_news

if TYPE_CHECKING:
    from .services.brief import BriefDocument


@dataclass(frozen=True, slots=True)
class ArticleEligibility:
    eligible: bool
    reason: str


_RSS_HOSTS = {
    'talos': ('talosintelligence.com',),
    'cisco-talos': ('talosintelligence.com',),
    'microsoft-ti': ('microsoft.com',),
    'microsoft-threat-intelligence': ('microsoft.com',),
    'eset': ('welivesecurity.com', 'eset.com'),
    'welivesecurity': ('welivesecurity.com', 'eset.com'),
    'securelist': ('securelist.com', 'kaspersky.com'),
    'kaspersky': ('securelist.com', 'kaspersky.com'),
    'dfir-report': ('thedfirreport.com',),
    'the-dfir-report': ('thedfirreport.com',),
    'sans-isc': ('isc.sans.edu', 'dshield.org'),
    'ncsc': ('ncsc.gov.uk',),
    'uk-ncsc': ('ncsc.gov.uk',),
}
_EXCLUDED = re.compile(
    r'\b(?:podcasts?|stormcast|newsletters?|threat source|beers with talos|talos takes|'
    r'opinion|commentary|editorial|interviews?|webinars?|workshops?|conferences?|'
    r'marketing|sponsored|press release|predictions?|forecast|thought leadership|'
    r'week in (?:security|infosec)|round[ -]?ups?|(?:year|month|week) in review)\b',
    re.I,
)
_CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
_ADVISORY = re.compile(
    r'\b(?:discovered|identified|fixed|patched|released|published|issued|addresses|resolves)\b', re.I
)
_VULNERABILITY = re.compile(r'\b(?:vulnerabilit(?:y|ies)|security (?:advisory|update)|patch(?:es)?)\b', re.I)
_TECHNICAL = re.compile(
    r'\b(?:malware|ransomware|backdoors?|trojans?|rootkits?|botnets?|loaders?|infostealers?|'
    r'phishing|intrusions?|exploits?|exploitation|threat actors?|attackers?|'
    r'credential (?:theft|attacks?)|(?:ssh|login) passwords?|attack activity|remote access trojans?|rat)\b',
    re.I,
)
_OBSERVATION = re.compile(
    r'\b(?:observed|identified|discovered|detected|uncovered|tracked|investigated|'
    r'analy[sz]ed|documented|found|revealed|reconstructed|seen in the wild)\b',
    re.I,
)
_ATTACK_ACTION = re.compile(
    r'\b(?:began targeting|has been abused|have been abused|was abused|were abused|'
    r'has been used|have been used|was used|were used|deployed|compromised|'
    r'exfiltrated|stole|exploited|delivered|infected|attacks? accelerated|'
    r'(?:have|has) been trying|(?:are|is) (?:targeting|exploiting|delivering|deploying|guessing))\b',
    re.I,
)
_UNCERTAIN = re.compile(
    r'\b(?:can(?:not)?|could|may|might|would|should|will|hypothetical|potentially|'
    r'not|never|no|little evidence|insufficient evidence|unconfirmed|unverified|'
    r'suspected|reportedly|allegedly|simulation|simulated|exercise|proposed|proposal|'
    r'conceptual|unable|whether|unclear|unproven|laboratory|testbed|lab[ -]only)\b',
    re.I,
)
_NEGATIVE_CONTRACTION = re.compile(r"\b[a-z]+n['’]t\b", re.I)
_ANALYSIS = re.compile(r'\b(?:break down|examines?|analy[sz]es?|investigates?)\b', re.I)
_ARTIFACT = re.compile(r'\b(?:architecture|plugins?|loaders?|attack chains?|tampered installers?)\b', re.I)


def _official_url(key: str, url: str) -> bool:
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').casefold().rstrip('.')
        if parsed.scheme.casefold() != 'https' or parsed.username or parsed.password:
            return False
        if parsed.port not in (None, 443):
            return False
    except ValueError:
        return False
    return any(host == allowed or host.endswith('.' + allowed) for allowed in _RSS_HOSTS.get(key, ()))


def _saved_summary(doc: BriefDocument) -> str:
    summary = unicodedata.normalize('NFKC', doc.summary[:1_000]).strip()
    # Defend direct callers as well as the service projection against a repeated title as evidence.
    if summary.startswith(doc.title + '\n\n'):
        summary = summary[len(doc.title) + 2 :].strip()
    if summary == doc.title:
        summary = ''
    return re.sub(r'\bThe post\b.*\bappeared first on\b.*', '', summary, flags=re.I | re.S).strip()


def finding_clauses(doc: BriefDocument) -> tuple[tuple[str, str], ...]:
    """Return affirmative technical clauses for internal matching only; never copy them into a digest."""
    clauses = []
    # Guidance can follow a concrete finding in the same sentence; its modal does not negate the finding.
    for sentence in re.split(r'[.!?\n]+|,\s+and how\b', _saved_summary(doc), flags=re.I):
        if _UNCERTAIN.search(sentence) or _NEGATIVE_CONTRACTION.search(sentence):
            continue
        if _CVE.search(sentence) and _VULNERABILITY.search(sentence) and _ADVISORY.search(sentence):
            clauses.append(('vulnerability-advisory', sentence))
        elif _TECHNICAL.search(sentence) and (
            _OBSERVATION.search(sentence)
            or _ATTACK_ACTION.search(sentence)
            or (_ANALYSIS.search(sentence) and _ARTIFACT.search(sentence))
        ):
            clauses.append(('technical-observation', sentence))
    return tuple(clauses)


def article_eligibility(doc: BriefDocument) -> ArticleEligibility:
    """Select concrete publisher findings; known feed and host plus affirmative summary are required."""
    key = (doc.source_key or '').strip().casefold().replace('_', '-')
    if is_news(doc):
        return ArticleEligibility(False, 'excluded-genre')
    if key in ('cisa-kev', 'cisa-csaf'):
        return ArticleEligibility(True, 'structured-advisory')
    if not _official_url(key, doc.source_url):
        return ArticleEligibility(False, 'untrusted-source')
    genre = ' '.join(
        (doc.title[:300], unquote(doc.source_url[:2_048]).replace('-', ' '), _saved_summary(doc))
    )
    if _EXCLUDED.search(genre):
        return ArticleEligibility(False, 'excluded-genre')
    clauses = finding_clauses(doc)
    if clauses:
        return ArticleEligibility(True, clauses[0][0])
    return ArticleEligibility(False, 'insufficient-evidence')


def eligible_documents(docs: Iterable[BriefDocument]) -> tuple[BriefDocument, ...]:
    """Keep eligible articles in caller order, without fetching or changing any stored evidence."""
    return tuple(doc for doc in docs if article_eligibility(doc).eligible)
