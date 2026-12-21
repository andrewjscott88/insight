"""Verification evidence and tiers for packaged hunt templates (R21, ADR 0087).

Tiers apply to a whole template (a hunt), because a guide prints all of its reviewed queries together:

- **bronze**: proposed. Staged in the catalog, never printed.
- **silver**: every printed query passes the closed-subset syntax check and every field it uses exists in the
  pinned schema profile it declares (``hunt_verify_syntax``).
- **gold**: silver, every synthetic fixture case gives its expected outcome in the Sigma-subset emulator
  below, and a named reviewer recorded the promotion.

The tier is only as good as its evidence. ``hunt_events`` binds each tier to the SHA-256 of the evidence it
was granted on; when templates, drafts, fixtures, profiles or checkers change, the tier stops counting until
the log records a re-verification.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import cache
from importlib.resources import files
from typing import Any, Literal

from .hunt_template_catalog import catalog, source_material
from .hunt_template_schema import HuntTemplateRecord
from .hunt_template_sources import SigmaDraft, TemplateFixtures
from .hunt_verify_syntax import CHECKER_VERSION, CHECKERS

Tier = Literal['bronze', 'silver', 'gold']
TIERS: tuple[Tier, ...] = ('bronze', 'silver', 'gold')
PRINTABLE: frozenset[str] = frozenset({'silver', 'gold'})
EMULATOR_VERSION = 'insight-sigma-subset-emulator-1'
PROFILES_RESOURCE = 'data/hunt-schema-profiles.json'


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')


@cache
def _profiles() -> tuple[dict[str, Any], str]:
    content = files('insight').joinpath(PROFILES_RESOURCE).read_bytes()
    raw = json.loads(content)
    if raw.get('format') != 'insight-hunt-schema-profiles-1':
        raise ValueError('Unknown hunt schema profile format')
    return raw['profiles'], hashlib.sha256(content).hexdigest()


def profile(name: str) -> dict[str, Any]:
    profiles, _ = _profiles()
    if name not in profiles:
        raise ValueError(f'Unknown schema profile: {name}')
    result: dict[str, Any] = profiles[name]
    return result


def _matches(modifiers: list[str], value: str, pattern: str) -> bool:
    if not modifiers:
        return value.lower() == pattern.lower()
    if modifiers == ['endswith']:
        return value.lower().endswith(pattern.lower())
    if modifiers == ['contains']:
        return pattern.lower() in value.lower()
    if modifiers in (['re'], ['re', 'i']):
        return re.search(pattern, value, re.IGNORECASE if modifiers == ['re', 'i'] else 0) is not None
    raise ValueError(f'Modifier outside the emulated Sigma subset: {"|".join(modifiers)}')


def emulate(source: SigmaDraft, event: dict[str, str]) -> bool:
    """Sigma semantics for the closed draft subset: plain, ``endswith`` and ``contains`` compare without case;
    ``re`` searches case-sensitively and ``re|i`` without case; a list matches if any value does; a selection
    needs every field; a missing field never matches; the condition is an OR of every selection."""
    for name, selection in source.detection.items():
        if name == 'condition' or not isinstance(selection, dict):
            continue
        satisfied = True
        for key, expected in selection.items():
            field, *modifiers = key.split('|')
            values = expected if isinstance(expected, tuple) else (expected,)
            if field not in event or not any(_matches(modifiers, event[field], item) for item in values):
                satisfied = False
                break
        if satisfied:
            return True
    return False


def _template_sha256(record: HuntTemplateRecord) -> str:
    return hashlib.sha256(_canonical(record.model_dump(mode='json', exclude={'tier'}))).hexdigest()


def evidence(record: HuntTemplateRecord) -> dict[str, Any]:
    """Everything a tier depends on, as one canonical document. Its hash is what events bind to."""
    source, fixtures = source_material(record)
    queries = []
    for override in record.backend_overrides:
        result = CHECKERS[override.language](override.text, profile(override.schema_profile))
        queries.append({
            'language': override.language,
            'schema_profile': override.schema_profile,
            'sha256': override.sha256,
            'problems': result.problems,
            'fields': sorted(result.fields),
        })  # fmt: skip
    cases = [_case(source, fixtures, index) for index in range(len(fixtures.cases))]
    return {
        'format': 'insight-hunt-evidence-1',
        'template_id': record.id,
        'template_sha256': _template_sha256(record),
        'sigma_sha256': record.sigma_source.sha256,
        'fixtures_sha256': record.fixtures.sha256,
        'profiles_sha256': _profiles()[1],
        'checker': CHECKER_VERSION,
        'emulator': EMULATOR_VERSION,
        'queries': queries,
        'fixture_cases': cases,
        'syntax_and_fields_pass': all(not query['problems'] for query in queries),
        'fixtures_pass': all(case['expected'] == case['observed'] for case in cases),
    }


def _case(source: SigmaDraft, fixtures: TemplateFixtures, index: int) -> dict[str, str]:
    case = fixtures.cases[index]
    observed = 'candidate' if emulate(source, dict(case.event)) else 'no_candidate'
    return {'id': case.id, 'expected': case.expected, 'observed': observed}


def evidence_sha256(document: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(document)).hexdigest()


def eligible(document: dict[str, Any]) -> Tier:
    """The highest tier the evidence supports. Gold additionally needs a named reviewer's event."""
    if not document['syntax_and_fields_pass']:
        return 'bronze'
    return 'gold' if document['fixtures_pass'] else 'silver'


@cache
def current_evidence() -> dict[str, dict[str, Any]]:
    return {record.id: evidence(record) for record in catalog()}
