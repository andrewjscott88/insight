"""Reviewed operational labels keyed only by ATT&CK group ID (ADR 0060).

This module validates static analyst-edited data. It does not classify text, resolve aliases,
download sources, select hunts or establish query verification.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

FORMAT = 'insight-actor-archetypes-1'
UNCLASSIFIED = 'unclassified_no_mapping'
_GROUP = re.compile(r'G[0-9]{4}')
_TAG = re.compile(r'[a-z]+(?:-[a-z]+)*')
_TECHNIQUE = re.compile(r'T[0-9]{4}(?:\.[0-9]{3})?')
_SOFTWARE = re.compile(r'S[0-9]{4}')
_SHA256 = re.compile(r'[0-9a-f]{64}')


@dataclass(frozen=True, slots=True)
class ArchetypeReference:
    name: str
    url: str
    section: str


@dataclass(frozen=True, slots=True)
class ArchetypeLabel:
    tag: str
    evidence: str
    references: tuple[ArchetypeReference, ...]
    techniques: tuple[str, ...]
    software: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ArchetypeCatalog:
    version: str
    reviewed_on: str
    notice: str
    attack_version: str
    attack_url: str
    attack_sha256: str
    bundled_catalog_sha256: str
    definitions: Mapping[str, str]
    groups: Mapping[str, tuple[ArchetypeLabel, ...]]
    sha256: str

    def for_group(self, group_id: str) -> tuple[ArchetypeLabel, ...]:
        """An exact stable-ID match; unknown IDs remain unclassified, even with a familiar name."""
        return self.groups.get(group_id, ())


def _text(value: Any, limit: int = 1000) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or len(value) > limit:
        raise ValueError('Archetype text must be nonempty, trimmed and bounded')
    if any(ord(char) < 32 for char in value):
        raise ValueError('Archetype text cannot contain control characters')
    return value


def _url(value: Any) -> str:
    url = _text(value, 2048)
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Archetype references need HTTPS URLs without credentials')
    return url


def _items(value: Any, maximum: int, minimum: int = 0) -> list[Any]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ValueError('Archetype lists must have a bounded number of entries')
    return value


def _ids(value: Any, pattern: re.Pattern[str]) -> tuple[str, ...]:
    result = tuple(_text(item, 16) for item in _items(value, 8))
    if len(set(result)) != len(result) or any(not pattern.fullmatch(item) for item in result):
        raise ValueError('Archetype evidence IDs must be unique ATT&CK identifiers')
    return result


def _label(raw: dict[str, Any], definitions: Mapping[str, str]) -> ArchetypeLabel:
    tag = _text(raw['tag'], 64)
    if tag not in definitions:
        raise ValueError('Archetype labels must use a defined tag')
    refs = tuple(
        ArchetypeReference(_text(ref['name'], 200), _url(ref['url']), _text(ref['section'], 300))
        for ref in _items(raw['references'], 4, 1)
    )
    if len({(ref.url, ref.section) for ref in refs}) != len(refs):
        raise ValueError('Archetype references must be distinct')
    return ArchetypeLabel(
        tag,
        _text(raw['evidence']),
        refs,
        _ids(raw['techniques'], _TECHNIQUE),
        _ids(raw['software'], _SOFTWARE),
    )


def parse(raw: dict[str, Any], *, sha256: str = '') -> ArchetypeCatalog:
    """Reject incomplete or ambiguous curation; a parser cannot establish that a citation is true."""
    try:
        if raw['format'] != FORMAT:
            raise ValueError('Unknown actor archetype format')
        definitions: dict[str, str] = {}
        for entry in _items(raw['taxonomy'], 32, 1):
            tag = _text(entry['tag'], 64)
            if not _TAG.fullmatch(tag) or tag in definitions:
                raise ValueError('Archetype definitions need distinct stable tag keys')
            definitions[tag] = _text(entry['definition'])
        groups: dict[str, tuple[ArchetypeLabel, ...]] = {}
        for group in _items(raw['groups'], 4096, 1):
            group_id = _text(group['id'], 5)
            if not _GROUP.fullmatch(group_id) or group_id in groups:
                raise ValueError('Archetype groups need distinct ATT&CK IDs')
            _text(group['name'], 200)  # Human review aid only; never a lookup key.
            labels = tuple(_label(entry, definitions) for entry in _items(group['labels'], 3, 1))
            if len({label.tag for label in labels}) != len(labels):
                raise ValueError('An actor cannot carry duplicate archetype tags')
            groups[group_id] = tuple(sorted(labels, key=lambda label: label.tag))
        reviewed = _text(raw['reviewed_on'], 10)
        if date.fromisoformat(reviewed).isoformat() != reviewed:
            raise ValueError('Archetype review date needs ISO YYYY-MM-DD format')
        source = raw['sources']['attack']
        source_sha = _text(source['sha256'], 64)
        bundled_sha = _text(raw['sources']['bundled_catalog_sha256'], 64)
        if not _SHA256.fullmatch(source_sha) or not _SHA256.fullmatch(bundled_sha):
            raise ValueError('Archetype source snapshots need SHA-256 digests')
        return ArchetypeCatalog(
            _text(raw['version'], 64),
            reviewed,
            _text(raw['notice'], 2000),
            _text(source['version'], 32),
            _url(source['url']),
            source_sha,
            bundled_sha,
            MappingProxyType(dict(sorted(definitions.items()))),
            MappingProxyType(groups),
            sha256,
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('Malformed actor archetype data') from exc


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON keys in actor archetype data')
        result[key] = value
    return result


@cache
def catalog() -> ArchetypeCatalog:
    """Read the packaged, reviewable mapping once. Library reload also clears this cache."""
    with files('insight').joinpath('data/actor_archetypes.json').open('rb') as stream:
        content = stream.read(1_000_001)
    if len(content) > 1_000_000:
        raise ValueError('Actor archetype data exceeds the one-megabyte bound')
    raw = json.loads(content, object_pairs_hook=_unique_object)
    return parse(raw, sha256=hashlib.sha256(content).hexdigest())
