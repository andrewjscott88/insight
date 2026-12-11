"""Load data-only hunt templates from packaged YAML 1.2 JSON-subset files (ADR 0078)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from functools import cache
from importlib.resources import files
from typing import Any

from .hunt_guide import GuideQuery
from .hunt_template_schema import HuntTemplateRecord, QueryLanguage
from .hunt_template_sources import SigmaDraft, TemplateFixtures

MAX_TEMPLATE_BYTES = 64_000
MAX_CATALOG_BYTES = 1_000_000
MAX_TEMPLATES = 64
QUERY_LANGUAGES: tuple[QueryLanguage, ...] = ('kql', 'spl', 'elastic-eql', 'security-onion')


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate keys in hunt template')
        result[key] = value
    return result


def _nonfinite(value: str) -> None:
    raise ValueError(f'Non-finite value in hunt template: {value}')


def _decode(content: bytes) -> Any:
    if len(content) > MAX_TEMPLATE_BYTES:
        raise ValueError('Hunt template exceeds the 64,000-byte bound')
    try:
        return json.loads(content.decode('utf-8'), object_pairs_hook=_unique_keys, parse_constant=_nonfinite)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError('Hunt template must be bounded UTF-8 JSON-subset YAML') from exc


def parse_template(content: bytes) -> HuntTemplateRecord:
    """Validate a bounded JSON-subset YAML record; aliases, tags and YAML coercion are not supported."""
    raw = _decode(content)
    return HuntTemplateRecord.model_validate(raw)


def _attack_links(records: tuple[HuntTemplateRecord, ...]) -> None:
    # Always the shipped, pinned snapshot, never the operator's synced catalog or a remote request.
    resource = files('insight').joinpath('data/actors.json')
    raw: dict[str, Any] = json.loads(resource.read_text(encoding='utf-8'))
    source = raw['sources']['attack']
    for record in records:
        if record.attack_source.model_dump() != {key: source[key] for key in ('version', 'url', 'sha256')}:
            raise ValueError('Hunt template ATT&CK source does not match the bundled snapshot')
        for component in record.data_components:
            if raw['data_components'].get(component.id) != component.name:
                raise ValueError('Unknown or misnamed hunt template data component')
        for technique_id in record.technique_ids:
            context = raw['techniques'].get(technique_id)
            if not context:
                raise ValueError('Unknown hunt template technique in bundled ATT&CK')
            for component in record.data_components:
                matches = [
                    detection
                    for detection in context['detections']
                    if component.id in detection['components']
                ]
                platforms = {platform for detection in matches for platform in detection['platforms']}
                if not matches or not set(record.platforms) <= platforms:
                    raise ValueError('Hunt template component/platform lacks a bundled detection witness')


def source_material(record: HuntTemplateRecord) -> tuple[SigmaDraft, TemplateFixtures]:
    """Read authored inputs for later conversion/verification; this function does not evaluate them."""
    paths = (record.sigma_source.path, record.fixtures.path)
    if paths != (f'sigma/{record.id}.yml', f'fixtures/{record.id}.json'):
        raise ValueError('Hunt template material paths must match their template ID')
    root = files('insight').joinpath('hunt_templates')
    payloads = []
    for path, expected in zip(paths, (record.sigma_source.sha256, record.fixtures.sha256), strict=True):
        with root.joinpath(path).open('rb') as stream:
            content = stream.read(MAX_TEMPLATE_BYTES + 1)
        value = _decode(content)
        if hashlib.sha256(content).hexdigest() != expected:
            raise ValueError('Hunt template source or fixture hash does not match its packaged bytes')
        payloads.append(value)
    source = SigmaDraft.model_validate(payloads[0])
    fixtures = TemplateFixtures.model_validate(payloads[1])
    if source.id != record.sigma_source.rule_id or fixtures.sigma_rule_id != source.id:
        raise ValueError('Hunt template Sigma identities do not agree')
    if fixtures.template_id != record.id:
        raise ValueError('Hunt fixture template identity does not agree')
    tags = {tag for tag in source.tags if tag.startswith('attack.t') and tag[8:9].isdigit()}
    if tags != {'attack.' + tid.lower() for tid in record.technique_ids}:
        raise ValueError('Hunt template Sigma technique tags do not agree')
    used_fields = {
        field.split('|')[0]
        for selection in source.detection.values()
        if isinstance(selection, dict)
        for field in selection
    }
    if not used_fields <= set(source.fields):
        raise ValueError('Hunt template Sigma fields omit a selection field')
    if any(not set(case.event) <= set(source.fields) for case in fixtures.cases):
        raise ValueError('Hunt fixture uses an undeclared Sigma field')
    return source, fixtures


def parse_catalog(contents: Iterable[tuple[str, bytes]]) -> tuple[HuntTemplateRecord, ...]:
    """Validate the complete finite catalog before any template becomes available to guide builders."""
    records: list[HuntTemplateRecord] = []
    total = 0
    for name, content in contents:
        if len(records) == MAX_TEMPLATES:
            raise ValueError('Hunt template catalog exceeds the 64-template bound')
        total += len(content)
        if total > MAX_CATALOG_BYTES:
            raise ValueError('Hunt template catalog exceeds the one-megabyte bound')
        record = parse_template(content)
        if name != f'{record.id}.yml':
            raise ValueError('Hunt template filename must equal its stable ID plus .yml')
        records.append(record)
    if not records:
        raise ValueError('Hunt template catalog must contain at least one template')
    if len({record.id for record in records}) != len(records):
        raise ValueError('Duplicate hunt template IDs')
    if len({record.order for record in records}) != len(records):
        raise ValueError('Duplicate hunt template ordering values')
    result = tuple(sorted(records, key=lambda record: (record.order, record.id)))
    _attack_links(result)
    for record in result:
        source_material(record)
    return result


@cache
def catalog() -> tuple[HuntTemplateRecord, ...]:
    """Read immutable package resources once; an invalid catalog fails explicitly, with no fallback."""
    root = files('insight').joinpath('hunt_templates')

    def contents() -> Iterable[tuple[str, bytes]]:
        for entry in sorted(root.iterdir(), key=lambda entry: entry.name):
            if entry.name.endswith('.yml') and entry.is_file():
                with entry.open('rb') as stream:
                    yield entry.name, stream.read(MAX_TEMPLATE_BYTES + 1)

    return parse_catalog(contents())


def catalog_sha256() -> str:
    """A reproducible identity for the complete validated catalog, separate from guide content hashes."""
    payload = json.dumps(
        [record.model_dump(mode='json') for record in catalog()],
        sort_keys=True,
        ensure_ascii=False,
        separators=(',', ':'),
    )
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def query_pairs(
    languages: tuple[QueryLanguage, ...] = QUERY_LANGUAGES,
) -> dict[str, tuple[GuideQuery, ...]]:
    """Compatibility projection: fixed query bytes from data, never interpolation or conversion."""
    return {
        record.id: tuple(
            GuideQuery(override.title, override.language, override.text)
            for override in record.backend_overrides
            if override.language in languages
        )
        for record in catalog()
    }
