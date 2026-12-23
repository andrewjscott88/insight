"""Evidence-based Guide Quality Score, policy ``guide-quality-evidence-2`` (R02 completion, ADR 0088).

Actionability, context and telemetry are unchanged from ``guide-quality-documentation-1``. Verification,
relevance and freshness now read structured, query-bound evidence:

- **Verification** uses the R21 event log *as of the measurement date*, bound to the SHA-256 of each
  printed query. Gold earns full credit and silver half; bronze, missing, stale, future-dated or mismatched
  evidence earns nothing. Gold eligibility without a reviewer's event is silver.
- **Relevance** uses the typed template matches and the hunt's own typed evidence. An exact match backed by
  direct subject evidence earns full credit; one inference step earns half; two earn nothing.
- **Freshness** ages the verification date recorded in the event log, never a guide, report or catalog date.

The unit for all three is one distinct printed template hunt. Extra languages, repeated examples and
duplicate hunts cannot add credit, and a zero denominator scores zero. No score is a query run on real data.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from fractions import Fraction
from typing import Any

from insight.hunt_events import HuntEvent, events
from insight.hunt_template_catalog import catalog
from insight.hunt_verify import PRINTABLE, TIERS, current_evidence, eligible, evidence_sha256
from scripts.guide_quality import DISPLAY_SCALE, WEIGHTS, _exact, _fraction, _units
from scripts.guide_quality import score_guide as score_documentation

POLICY = 'guide-quality-evidence-2'
#: Credit per printed template hunt. Silver is automated static checking (syntax and schema-profile fields);
#: gold adds behavioural fixture emulation and a named human reviewer, so it earns twice silver's credit.
TIER_CREDIT = {'silver': Fraction(1, 2), 'gold': Fraction(1)}
VERIFICATION_SCALE = 2  # integer credited units per hunt: silver 1, gold 2
RELEVANCE_SCALE = 2  # direct 2, one inference step 1, unsupported 0
FRESH_DAYS = 90  # full freshness credit through this many whole days after verification
STALE_DAYS = 365  # no freshness credit from this many days on; linear decay in between
FRESHNESS_SCALE = STALE_DAYS - FRESH_DAYS  # 275 integer units per hunt keep the decay exact
DIRECT_KINDS = ('catalog_mapping', 'report_tag', 'software_relationship')
DOCUMENTATION = ('actionability', 'context', 'telemetry')


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    """What the event log established for one template on or before the measurement date."""

    template_id: str
    tier: str  # bronze when nothing printable was established by the measurement date
    verified_on: str | None  # date of the event that established the counted tier
    query_sha256: frozenset[tuple[str, str]]  # (language, sha256) of problem-free reviewed queries
    reason: str | None  # why no credit, when tier is bronze
    future_events: int  # events recorded after the measurement date, ignored


def _as_of(log: Iterable[HuntEvent], template_id: str, day: date) -> tuple[HuntEvent | None, int]:
    known, future = None, 0
    for event in log:
        if event.template_id != template_id:
            continue
        if date.fromisoformat(event.recorded) > day:
            future += 1
        else:
            known = event
    return known, future


def verification_records(
    now: datetime,
    *,
    log: Iterable[HuntEvent] | None = None,
    documents: Mapping[str, dict[str, Any]] | None = None,
) -> dict[str, VerificationRecord]:
    """Replay the append-only log up to ``now``; a tier counts only while bound to current evidence."""
    day = now.date()
    entries = tuple(events() if log is None else log)
    evidence = current_evidence() if documents is None else documents
    records: dict[str, VerificationRecord] = {}
    for template_id in sorted(evidence):
        document = evidence[template_id]
        hashes = frozenset(
            (query['language'], query['sha256']) for query in document['queries'] if not query['problems']
        )
        event, future = _as_of(entries, template_id, day)
        tier, reason = 'bronze', None
        if event is None or event.to_tier == 'bronze':
            reason = 'verification_after_measurement_date' if future and event is None else 'bronze'
        elif event.evidence_sha256 != evidence_sha256(document):
            reason = 'stale_evidence'
        elif TIERS.index(event.to_tier) > TIERS.index(eligible(document)):
            reason = 'evidence_no_longer_supports_tier'
        else:
            tier = event.to_tier
        records[template_id] = VerificationRecord(
            template_id=template_id,
            tier=tier,
            verified_on=event.recorded if tier in PRINTABLE and event else None,
            query_sha256=hashes,
            reason=reason,
            future_events=future,
        )
    return records


def current_records(now: datetime) -> dict[str, VerificationRecord]:
    """Records for the packaged catalog, log and evidence."""
    records = verification_records(now)
    if set(records) != {record.id for record in catalog()}:
        raise RuntimeError('Verification records must cover the packaged template catalog exactly')
    return records


def freshness_units(verified_on: str | None, now: datetime) -> tuple[int, str | None, int | None]:
    """Integer freshness units out of FRESHNESS_SCALE, the missing-credit reason and the age in days."""
    if verified_on is None:
        return 0, 'missing_verification_date', None
    age = (now.date() - date.fromisoformat(verified_on)).days
    if age < 0:
        return 0, 'future_dated_verification', age
    if age <= FRESH_DAYS:
        return FRESHNESS_SCALE, None, age
    if age >= STALE_DAYS:
        return 0, 'stale_verification', age
    return STALE_DAYS - age, 'aging_verification', age


def _strength(
    evidence: Iterable[Mapping[str, Any]], technique_id: str, subject_ref: str
) -> tuple[int, set[str]]:
    """2 for direct subject evidence of the subject-side technique, 1 for indirect, 0 for none."""
    direct: set[str] = set()
    indirect: set[str] = set()
    for item in evidence:
        if item.get('technique_id') != technique_id or item['kind'] not in DIRECT_KINDS:
            continue
        bound = {
            'catalog_mapping': item.get('subject_ref') == subject_ref,
            'report_tag': True,  # a report the guide may show for this subject, under the caller's TLP
            'software_relationship': item.get('software_id') == subject_ref,
        }[item['kind']]
        (direct if bound else indirect).add(item['id'])
    if direct:
        return 2, direct
    return (1, indirect) if indirect else (0, set())


def relevance_units(hunt: Mapping[str, Any], subject_ref: str) -> tuple[int, str]:
    """Units out of RELEVANCE_SCALE for the best match that every printed query cites as support."""
    if not hunt['template_matches']:
        return 0, 'no_structured_template_match'
    candidates: dict[int, set[str]] = {}
    for match in hunt['template_matches']:
        strength, ids = _strength(hunt['evidence'], match['technique_id'], subject_ref)
        units = max(strength - (0 if match['relation'] == 'exact' else 1), 0)
        if units:
            candidates.setdefault(units, set()).update(ids)
    if not candidates:
        return 0, 'match_without_subject_evidence'
    cited = [set(detection['evidence_ids']) for detection in hunt['detections']]
    for units in sorted(candidates, reverse=True):
        if all(candidates[units] & ids for ids in cited):
            return units, 'direct_exact' if units == 2 else 'inferred_one_step'
    return 0, 'printed_query_not_linked_to_relevance_evidence'


def verification_units(hunt: Mapping[str, Any], record: VerificationRecord | None) -> tuple[int, str]:
    if record is None:
        return 0, 'missing_verification_record'
    if record.tier not in PRINTABLE:
        return 0, record.reason or 'bronze'
    for detection in hunt['detections']:
        digest = hashlib.sha256(detection['text'].encode('ascii')).hexdigest()
        if (detection['language'], digest) not in record.query_sha256:
            return 0, 'printed_query_not_covered_by_evidence'
    note = 'gold' if record.tier == 'gold' else 'silver_half_credit_needs_gold_review'
    return int(TIER_CREDIT[record.tier] * VERIFICATION_SCALE), note


def _component(
    name: str, numerator: int, denominator: int, *, basis: str, reasons: list[str], details: Any
) -> dict[str, Any]:
    points = Fraction(WEIGHTS[name] * numerator, denominator) if denominator else Fraction(0)
    return {
        'weight': WEIGHTS[name],
        'numerator': numerator,
        'denominator': denominator,
        'score': _units(points) / DISPLAY_SCALE,
        'score_units': _units(points),
        'score_exact': _exact(points),
        'status': 'measured_evidence' if denominator else 'no_examples',
        'basis': basis,
        'reasons': sorted(set(reasons)),
        'details': details,
    }


def _template_hunts(guide: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """One unit per distinct printed template; a repeated template keeps its weakest copy's evidence."""
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for hunt in guide.get('hunts', ()):
        if hunt['template_id'] and hunt['detections']:
            groups.setdefault(hunt['template_id'], []).append(hunt)
    return [groups[key][0] if len(groups[key]) == 1 else _weakest(groups[key]) for key in sorted(groups)]


def _weakest(copies: list[Mapping[str, Any]]) -> Mapping[str, Any]:
    """Duplicates cannot add units; merging them could only hide an unlinked or unverified copy."""
    return {
        **copies[0],
        'detections': [detection for hunt in copies for detection in hunt['detections']],
        'template_matches': [
            m for m in copies[0]['template_matches'] if all(m in h['template_matches'] for h in copies)
        ],
    }


BASIS = {
    'verification': 'R21 event log as of the measurement date, bound to current evidence and to the SHA-256 '
    'of every printed query; gold 1, silver 1/2 per distinct template hunt.',
    'relevance': "Typed template matches and the hunt's typed subject evidence: exact match with direct "
    'subject evidence 1, one inference step 1/2, otherwise 0; every printed query must cite the support.',
    'freshness': f'Age of the verifying event date: full through {FRESH_DAYS} days, linear to zero at '
    f'{STALE_DAYS} days; only verified hunts; future, missing or stale dates earn nothing.',
    'documentation': 'Unchanged guide-quality-documentation-1 slot measurement of the printed sections.',
}


def score_guide(
    guide: Mapping[str, Any],
    *,
    now: datetime,
    records: Mapping[str, VerificationRecord],
) -> dict[str, Any]:
    """Score one guide (``dataclasses.asdict`` of a HuntGuide) under ``guide-quality-evidence-2``."""
    documentation = score_documentation(guide)
    components: dict[str, Any] = {
        name: {**documentation['components'][name], 'basis': BASIS['documentation']} for name in DOCUMENTATION
    }
    hunts = _template_hunts(guide)
    count = len(hunts)
    verify, relevant, fresh, details = 0, 0, 0, []
    reasons: dict[str, list[str]] = {'verification': [], 'relevance': [], 'freshness': []}
    for hunt in hunts:
        record = records.get(hunt['template_id'])
        v_units, v_note = verification_units(hunt, record)
        r_units, r_note = relevance_units(hunt, guide['ref'])
        f_units, f_note, age = (
            freshness_units(record.verified_on, now)
            if v_units and record
            else (0, 'no_verification_credit', None)
        )
        verify, relevant, fresh = verify + v_units, relevant + r_units, fresh + f_units
        for name, units, note, top in (
            ('verification', v_units, v_note, VERIFICATION_SCALE),
            ('relevance', r_units, r_note, RELEVANCE_SCALE),
            ('freshness', f_units, f_note, FRESHNESS_SCALE),
        ):
            if units < top:
                reasons[name].append(note or 'partial_credit')
        details.append({
            'template_id': hunt['template_id'],
            'verification': v_note,
            'verification_units': v_units,
            'relevance': r_note,
            'relevance_units': r_units,
            'verified_on': record.verified_on if record else None,
            'age_days': age,
            'freshness_units': f_units,
        })  # fmt: skip
    absent = [] if count else ['no_printed_template_hunts']
    for name, units, scale in (
        ('verification', verify, VERIFICATION_SCALE),
        ('relevance', relevant, RELEVANCE_SCALE),
        ('freshness', fresh, FRESHNESS_SCALE),
    ):
        components[name] = _component(
            name, units, scale * count, basis=BASIS[name], reasons=reasons[name] + absent, details=details
        )
    total = sum((_fraction(item['score_exact']) for item in components.values()), Fraction(0))
    units_total = sum(item['score_units'] for item in components.values())
    return {
        'policy': POLICY,
        'status': 'scored',
        'score': units_total / DISPLAY_SCALE,
        'score_units': units_total,
        'score_exact': _exact(total),
        'components': {name: components[name] for name in WEIGHTS},
        'inputs': {**documentation['inputs'], 'distinct_template_hunts': count},
        'measured_at': now.isoformat(),
    }
