"""Content identity and preview checks for bounded guides, with no database or snapshot store."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from .build_info import BUILD_COMMIT
from .hunt_guide import HuntGuide, bounded

SCHEMA_VERSION = 'insight-hunt-guide-1'
PREVIEW_LIFETIME = timedelta(hours=1)
_VOLATILE = frozenset({'id', 'content_hash', 'created_at', 'valid_until'})


def content_hash(guide: HuntGuide) -> str:
    """Hash the bounded content, source edition and build; clock-only fields do not create a revision."""
    content = {key: value for key, value in asdict(bounded(guide)).items() if key not in _VOLATILE}
    encoded = json.dumps(content, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(b'insight-hunt-guide-content-v1\0' + encoded.encode('utf-8')).hexdigest()


def identify(guide: HuntGuide, *, attack_release: str, build_commit: str = BUILD_COMMIT) -> HuntGuide:
    """Give the current service result a stable subject ID, content digest and a bounded review window."""
    when = datetime.fromisoformat(guide.created_at)
    if when.tzinfo is None:
        raise ValueError('A guide build time needs a time zone')
    identified = replace(
        bounded(guide),
        id=str(uuid5(NAMESPACE_URL, f'insight:hunt-guide:{guide.kind}:{guide.ref}')),
        schema_version=SCHEMA_VERSION,
        build_commit=build_commit,
        attack_release=attack_release,
        valid_until=(when.astimezone(UTC) + PREVIEW_LIFETIME).isoformat(),
    )
    return replace(identified, content_hash=content_hash(identified))


def changes(previous: HuntGuide, current: HuntGuide) -> tuple[str, ...]:
    """Report changed categories only; never replay removed report names, IDs, indicators or prose."""
    changed: list[str] = []
    if previous.tlp != current.tlp:
        changed.append('Sharing label changed.')
    if previous.techniques != current.techniques:
        changed.append('Technique selection changed.')
    before = {section.title: section for section in previous.sections}
    after = {section.title: section for section in current.sections}
    categories = {
        'Reports used': 'Report selection changed.',
        'Reviewed indicators to check': 'Indicator selection changed.',
        'Catalog sources': 'Catalog references changed.',
    }
    for title, message in categories.items():
        if before.get(title) != after.get(title):
            changed.append(message)
    if any(
        before.get(title) != after.get(title)
        for title in before.keys() | after.keys()
        if title not in categories
    ):
        changed.append('Planning guidance changed.')
    if previous.build_commit != current.build_commit or previous.attack_release != current.attack_release:
        changed.append('The software or catalog edition changed.')
    return tuple(changed) or ('Current evidence changed.',)


def checked_preview(
    previous: HuntGuide, current: HuntGuide, *, now: datetime | None = None
) -> tuple[HuntGuide, tuple[str, ...]]:
    """Use freshly authorized content, preserving only preview times when its content still matches.

    Callers must first rebuild under current permissions and limits. A digest is an integrity reference,
    never a credential. Changed or expired previews require another review before a file is sent.
    """
    if content_hash(previous) != content_hash(current):
        return current, changes(previous, current)
    when = now or datetime.now(UTC)
    if previous.valid_until and datetime.fromisoformat(previous.valid_until) <= when:
        return current, ('The preview review window ended.',)
    return replace(current, created_at=previous.created_at, valid_until=previous.valid_until), ()
