"""Fixed R04 inputs and a narrow guide projection, with desired coverage separate from observations."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypedDict, cast
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide import HuntGuide
from insight.hunt_queries import TEMPLATES
from insight.models import AuditEvent, Document, DocumentTechnique, Entity, Observation
from insight.themes import THEMES_BY_KEY
from insight.threat_library import Library

from .fixture_db import FIXED_NOW, fixture_db

GOLDENS = Path(__file__).resolve().parents[1] / 'fixtures' / 'hunt_guide_archetypes.json'
SUBJECT_TECHNIQUES = {'cve': ('T1190',), 'document': ('T1059.001', 'T1003.001')}
CVE = 'CVE-2099-99999'


class FamilyExpectation(TypedDict):
    family: str
    domain: str
    technique_ids: list[str]
    roadmap: list[str]


class GoldenCase(TypedDict):
    name: str
    kind: str
    ref: str
    archetypes: list[str]
    sources: list[str]
    expected_hunt_families: list[FamilyExpectation]
    baseline: dict[str, Any]


def golden_id(label: str) -> str:
    return str(uuid5(NAMESPACE_URL, f'insight-guide-goldens-1:{label}'))


def load_goldens() -> tuple[GoldenCase, ...]:
    manifest = json.loads(GOLDENS.read_text())
    assert manifest['format'] == 'insight-guide-goldens-1'
    assert manifest['acceptance'] == 'baseline_only_missing_families'
    return tuple(cast(list[GoldenCase], manifest['cases']))


def available_techniques(case: GoldenCase, catalog: Library) -> set[str]:
    """Source denominators are uncapped and do not infer actor methods from campaign or software prose."""
    kind, ref = case['kind'], case['ref']
    if kind == 'actor':
        return set(catalog.groups[ref].techniques)
    if kind == 'theme':
        return set(THEMES_BY_KEY[ref].techniques)
    if kind == 'industry':
        return {tid for group in catalog.groups_for(ref) for tid in group.techniques}
    return set(SUBJECT_TECHNIQUES[kind])


def _seed_subject(db: Session, kind: str) -> None:
    """Only the two saved-subject cases get data; no synthetic report is linked to a real actor."""
    when = FIXED_NOW.isoformat()
    document_id = golden_id(kind)
    body = ' '.join(
        (
            'Synthetic R04 fixture only; no real activity or attribution.',
            CVE if kind == 'cve' else 'Synthetic endpoint report.',
            *SUBJECT_TECHNIQUES[kind],
        )
    )
    digest = hashlib.sha256(body.encode()).hexdigest()
    db.add(
        Document(
            id=document_id,
            title=f'Synthetic golden {kind} report',
            body=body,
            fingerprint=digest,
            content_hash=digest,
            source_name='Synthetic R04 fixture',
            source_url=f'https://goldens.example.com/{kind}',
            tlp='CLEAR',
            created_at=when,
            search_text=services.fold(body),
        )
    )
    db.flush()
    for tid in SUBJECT_TECHNIQUES[kind]:
        db.add(
            DocumentTechnique(
                id=golden_id(f'{kind}:{tid}'),
                document_id=document_id,
                technique_id=tid,
                source='report',
                status='tagged',
                evidence=tid,
                actor='test:goldens',
                created_at=when,
            )
        )
    if kind == 'cve':
        entity_id = golden_id('cve-entity')
        db.add(Entity(id=entity_id, kind='cve', value=CVE))
        db.flush()
        start = body.index(CVE)
        db.add(
            Observation(
                id=golden_id('cve-observation'),
                document_id=document_id,
                entity_id=entity_id,
                start_offset=start,
                end_offset=start + len(CVE),
                evidence=CVE,
                review_status='accepted',
                reviewed_at=when,
            )
        )
    db.add(
        AuditEvent(
            id=golden_id(f'{kind}:audit'),
            action='quality.golden_fixture',
            object_id=document_id,
            detail='Synthetic in-memory R04 input; no actor attribution',
            actor='test:goldens',
            created_at=when,
        )
    )
    db.flush()


@contextmanager
def golden_db(case: GoldenCase, catalog: Library) -> Iterator[Session]:
    with fixture_db(catalog, seeded=False, now=FIXED_NOW) as db:
        if case['kind'] in SUBJECT_TECHNIQUES:
            _seed_subject(db, case['kind'])
        yield db


def family_snapshot(guide: HuntGuide, case: GoldenCase) -> dict[str, Any]:
    """Observe whole static query bundles without claiming execution or full family coverage."""
    templates = {template.queries: template for template in TEMPLATES}
    selected = []
    example_ids: set[str] = set()
    for section in guide.sections:
        if not section.queries:
            continue
        template = templates.get(section.queries)
        assert template is not None, f'{case["name"]}: unknown or incomplete static query bundle'
        hunt = next(hunt for hunt in guide.hunts if hunt.template_id == template.key)
        technique_ids = list(hunt.technique_ids)
        assert {match.technique_id for match in hunt.template_matches} == set(technique_ids)
        assert {match.template_technique_id for match in hunt.template_matches} <= set(template.technique_ids)
        example_ids.update(technique_ids)
        selected.append(
            {
                'template': template.key,
                'family': template.family,
                'telemetry_family': template.telemetry_family,
                'technique_ids': technique_ids,
                'matches': [
                    {
                        'technique_id': match.technique_id,
                        'template_technique_id': match.template_technique_id,
                        'relation': match.relation,
                        'components': list(match.component_ids),
                        'detections': list(match.detection_ids),
                    }
                    for match in hunt.template_matches
                ],
                'languages': [query.language for query in section.queries],
            }
        )
    coverage = []
    for expected in case['expected_hunt_families']:
        ids = set(expected['technique_ids'])
        coverage.append(
            {
                'family': expected['family'],
                'domain': expected['domain'],
                'example_techniques_present': sorted(ids & example_ids),
                'example_techniques_missing': sorted(ids - example_ids),
            }
        )
    return {
        'kind': guide.kind,
        'ref': guide.ref,
        'tlp': guide.tlp,
        'created_at': guide.created_at,
        'selected_playbooks': selected,
        'unrated_query_examples': sum(len(section.queries) for section in guide.sections),
        'expected_family_examples': coverage,
        'unrepresented_families': [
            row['family'] for row in coverage if not row['example_techniques_present']
        ],
    }
