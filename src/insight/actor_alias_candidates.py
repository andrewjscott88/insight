"""Reviewed catalog clauses seed names for human review, never active aliases (ADR 0076).

Each small recipe requires its exact source clause and named references. Catalog changes fail closed;
similar wording, shared tools and free-form report text do not produce candidates.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Literal
from urllib.parse import urlsplit

AliasRelation = Literal['same-cluster', 'partial-overlap']


@dataclass(frozen=True, slots=True)
class AliasCitation:
    name: str
    url: str


@dataclass(frozen=True, slots=True)
class AliasCandidate:
    id: str
    name: str
    relation: AliasRelation
    evidence: str
    sources: tuple[AliasCitation, ...]


@dataclass(frozen=True, slots=True)
class _Recipe:
    group: str
    names: tuple[str, ...]
    relation: AliasRelation
    evidence: str
    references: tuple[str, ...]


_RECIPES = (
    _Recipe(
        'G1045',
        ('OPERATOR PANDA', 'RedMike', 'GhostEmperor', 'UNC5807'),
        'partial-overlap',
        'Salt Typhoon has been publicly associated with activities resembling other security industry '
        'reported activity groups to include OPERATOR PANDA, RedMike, GhostEmperor, and UNC5807.',
        ('Cisco Salt Typhoon FEB 2025', 'CISA_AA25-239ASaltTyphoon_Sept2025'),
    ),
    _Recipe(
        'G1051',
        ('Spearwing', 'Medusa Actors'),
        'same-cluster',
        'Public sources have also referred to the group as “Spearwing” or “Medusa Actors.”',
        (
            'CISA Medusa Group Medusa Ransomware March 2025',
            'Broadcom Medusa Ransomware Medusa Group March 2025',
        ),
    ),
    _Recipe(
        'G1042',
        ('APT41',),
        'partial-overlap',
        'RedEcho overlaps with various other PRC-linked threat groups, such as APT41, and is linked to '
        'ShadowPad malware use through shared infrastructure.',
        ('RecordedFuture RedEcho 2021', 'RecordedFuture RedEcho 2022'),
    ),
)


def _https(value: str) -> bool:
    if len(value) > 2_000 or any(char.isspace() or ord(char) < 32 for char in value):
        return False
    try:
        parsed = urlsplit(value)
        return bool(
            parsed.scheme == 'https'
            and parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
        )
    except ValueError:
        return False


def seed_alias_candidates(
    group_ref: str,
    description: str,
    references: Iterable[tuple[str, str]],
    existing_names: Iterable[str],
) -> tuple[AliasCandidate, ...]:
    """Source-backed candidates; no guesswork, network, database or approval is involved."""
    refs = dict(references)
    existing = {name.casefold() for name in existing_names}
    candidates = []
    for recipe in _RECIPES:
        if recipe.group != group_ref or recipe.evidence not in description:
            continue
        if not all(name in refs and _https(refs[name]) for name in recipe.references):
            continue
        sources = (
            AliasCitation(
                'MITRE ATT&CK catalog description', f'https://attack.mitre.org/groups/{group_ref}/'
            ),
            *(AliasCitation(name, refs[name]) for name in recipe.references),
        )
        for name in recipe.names:
            if name.casefold() in existing:
                continue
            material = {
                'group': group_ref,
                'name': name,
                'relation': recipe.relation,
                'evidence': recipe.evidence,
                'sources': [asdict(source) for source in sources],
            }
            digest = hashlib.sha256(
                json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
            ).hexdigest()
            candidates.append(AliasCandidate(digest, name, recipe.relation, recipe.evidence, sources))
    return tuple(sorted(candidates, key=lambda candidate: (candidate.name.casefold(), candidate.id)))
