"""Explicit versioned projections and canonical digests of already-authorized guide facts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, replace
from typing import Any

from .hunt_guide import HuntGuide, bounded
from .hunt_guide_hunts import hunt_narrative_characters
from .hunt_guide_schema import HuntGuideV2, validate_document

LEGACY_FIELDS = (
    'kind',
    'ref',
    'title',
    'summary',
    'tlp',
    'created_at',
    'sections',
    'techniques',
    'catalog_sources',
    'id',
    'schema_version',
    'content_hash',
    'build_commit',
    'attack_release',
    'valid_until',
)
_VOLATILE = frozenset({'id', 'content_hash', 'created_at', 'valid_until'})


def payload_hash(payload: dict[str, Any], *, version: int) -> str:
    """Hash semantic fields in a separate domain for each published representation."""
    content = {key: value for key, value in payload.items() if key not in _VOLATILE}
    encoded = json.dumps(content, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(f'insight-hunt-guide-content-v{version}\0'.encode() + encoded.encode()).hexdigest()


def v2_payload(guide: HuntGuide) -> dict[str, Any]:
    """Reserve the shared text budget for typed facts and omit their old prose copy.

    Existing sections remain the v1 compatibility representation. In v2, every selected starter is
    rendered from its typed hunt; a caller cannot change its hypothesis in JSON while retaining an
    independently authored hypothesis in the printed guide.
    """
    guide = bounded(guide)
    derived_titles = {
        f'Playbook {number}: {hunt.title}'
        for number, hunt in enumerate(guide.hunts, 1)
        if hunt.template_id
    }
    context = replace(guide, sections=tuple(s for s in guide.sections if s.title not in derived_titles))
    context = bounded(context, text_budget=40_000 - hunt_narrative_characters(guide.hunts))
    return asdict(context)


def to_document(guide: HuntGuide) -> HuntGuideV2:
    """Validate the bounded document before an API or renderer exposes it."""
    return validate_document(v2_payload(guide))


def legacy_payload(guide: HuntGuide) -> dict[str, Any]:
    """Keep the exact prior top-level and nested JSON shapes for one transition release."""
    content = asdict(bounded(guide))
    legacy = {key: content[key] for key in LEGACY_FIELDS}
    legacy['schema_version'] = 'insight-hunt-guide-1'
    legacy['content_hash'] = payload_hash(legacy, version=1)
    return legacy
