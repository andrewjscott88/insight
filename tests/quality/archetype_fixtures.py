"""Fixed R04 inputs and a narrow guide projection, with desired coverage separate from observations."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypedDict, cast
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy.orm import Session

from insight import services
from insight.hunt_events import effective_tier
from insight.hunt_guide import HuntGuide
from insight.hunt_queries import TEMPLATES, HuntTemplate
from insight.hunt_verify import PRINTABLE
from insight.models import AuditEvent, Document, DocumentTechnique, Entity, Observation
from insight.themes import THEMES_BY_KEY
from insight.threat_library import Library

from .fixture_db import FIXED_NOW, fixture_db

GOLDENS = Path(__file__).resolve().parents[1] / 'fixtures' / 'hunt_guide_archetypes.json'
SUBJECT_TECHNIQUES = {'cve': ('T1190',), 'document': ('T1059.001', 'T1003.001')}
CVE = 'CVE-2099-99999'
COVERAGE_CONTRACT = 'insight-golden-coverage-1'  # represented / partial / missing, exact vs inferred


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
    assert manifest['coverage_contract'] == COVERAGE_CONTRACT
    assert manifest['acceptance'] in {'baseline_only_missing_families', 'complete'}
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
    return {
        'kind': guide.kind,
        'ref': guide.ref,
        'tlp': guide.tlp,
        'created_at': guide.created_at,
        'selected_playbooks': selected,
        'unrated_query_examples': sum(len(section.queries) for section in guide.sections),
        **family_coverage(selected, case),
    }


def family_coverage(
    selected: list[dict[str, Any]],
    case: GoldenCase,
    templates: tuple[HuntTemplate, ...] = TEMPLATES,
    tier: Callable[[str], str] = effective_tier,
) -> dict[str, Any]:
    """Classify each desired family from printed hunts only; planning hunts and inferred matches never count
    as exact coverage.

    ``represented``: every example technique is printed through an exact template match. ``partial``: some
    are, or any is printed only through a parent or sub-technique inference. ``missing``: none is printed.
    A missing technique names the printable template that could cover it but was not selected, or the
    roadmap items that must supply a verified template.
    """
    exact: set[str] = set()
    inferred: set[str] = set()
    printed_families = {p['telemetry_family']: p['template'] for p in selected}
    for playbook in selected:
        for match in playbook['matches']:
            if match['relation'] == 'exact':
                exact.add(match['technique_id'])
            else:
                inferred.update((match['technique_id'], match['template_technique_id']))
    inferred -= exact
    rows = []
    for expected in case['expected_hunt_families']:
        ids = expected['technique_ids']
        exact_ids = sorted(set(ids) & exact)
        inferred_ids = sorted(set(ids) & inferred)
        missing_ids = sorted(set(ids) - exact - inferred)
        if len(exact_ids) == len(set(ids)):
            status = 'represented'
        elif exact_ids or inferred_ids:
            status = 'partial'
        else:
            status = 'missing'
        reasons: dict[str, dict[str, Any]] = {}
        for tid in missing_ids:
            # Only a template that prints today (R21 silver or gold) counts as verified; bronze is planning.
            template = next(
                (t for t in templates if tid in t.technique_ids and tier(t.key) in PRINTABLE), None
            )
            if template is None:
                reasons[tid] = {'reason': 'no_verified_template', 'roadmap': list(expected['roadmap'])}
            else:
                reasons[tid] = {
                    'reason': 'verified_template_not_selected',
                    'template': template.key,
                    'telemetry_family': template.telemetry_family,
                    'family_held_by': printed_families.get(template.telemetry_family),
                }
        rows.append(
            {
                'family': expected['family'],
                'domain': expected['domain'],
                'status': status,
                'exact_techniques': exact_ids,
                'inferred_techniques': inferred_ids,
                'missing_techniques': missing_ids,
                'missing_reasons': reasons,
                'example_techniques_present': sorted(set(exact_ids) | set(inferred_ids)),
                'example_techniques_missing': missing_ids,
            }
        )
    return {
        'expected_family_examples': rows,
        'unrepresented_families': [row['family'] for row in rows if row['status'] == 'missing'],
    }


def golden_snapshots() -> list[tuple[GoldenCase, dict[str, Any]]]:
    """Fresh snapshots of every golden case, built as the golden tests build them (shared with R03)."""
    from .fixture_db import isolated_catalog

    result = []
    with isolated_catalog() as catalog:
        for case in load_goldens():
            with golden_db(case, catalog) as db:
                guide = services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW)
            result.append((case, family_snapshot(guide, case)))
    return result


STATUS_RANK = {'missing': 0, 'partial': 1, 'represented': 2}


def coverage_regressions(case: GoldenCase, previous: dict[str, Any], observed: dict[str, Any]) -> list[str]:
    """Actionable losses against the reviewed snapshot; improvements and tier changes are not regressions."""
    subject = f'{case["name"]} ({case["kind"]} {case["ref"]}; archetypes {", ".join(case["archetypes"])})'
    now_templates = [p['template'] for p in observed['selected_playbooks']]
    shown = ', '.join(now_templates) or 'none'
    problems = []
    before = {p['template']: p for p in previous['selected_playbooks']}
    for key, playbook in before.items():
        if key not in now_templates:
            problems.append(
                f'{subject}: lost template {key} (techniques {", ".join(playbook["technique_ids"])}); '
                f'observed templates: {shown}'
            )
    current = {row['family']: row for row in observed['expected_family_examples']}
    for row in previous['expected_family_examples']:
        now = current.get(row['family'])
        if now is None:
            problems.append(f'{subject}: expected family {row["family"]} is no longer measured')
            continue
        lost = sorted(set(row['exact_techniques']) - set(now['exact_techniques']))
        if lost or STATUS_RANK[now['status']] < STATUS_RANK[row['status']]:
            exact_now = ', '.join(now['exact_techniques']) or 'none'
            inferred_now = ', '.join(now['inferred_techniques']) or 'none'
            problems.append(
                f'{subject}: family {row["family"]} went {row["status"]} -> {now["status"]}; lost exact '
                f'techniques {", ".join(lost) or "none"}; observed exact {exact_now}, '
                f'inferred {inferred_now}; observed templates: {shown}'
            )
    return problems
