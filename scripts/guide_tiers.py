"""Count printed hunts by their current R21 tier for the guide census (R01 completion, ADR 0087).

The census counts what a guide actually prints. A printed hunt that names a template is counted under that
template's effective tier at census time; a planning hunt without a template has no query and no tier.
Hidden templates (bronze, stale or no-longer-supported evidence) are listed with the reason. A tier is not
query execution: silver is closed-subset syntax and schema-profile field checks, and gold adds fixture
emulation and a named reviewer.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from insight.hunt_events import effective_tier, events, latest
from insight.hunt_guide import HuntGuide
from insight.hunt_queries import TEMPLATES
from insight.hunt_template_catalog import catalog
from insight.hunt_verify import PRINTABLE, TIERS, current_evidence, eligible, evidence_sha256

BASIS = (
    'R21 effective tier at census time. Silver: every printed query passes closed-subset syntax and '
    'schema-profile field checks. Gold: silver plus fixture emulation and a named reviewer. Neither is a '
    'query run on real data.'
)


def _hidden_reason(template_id: str, metadata_tier: str, effective: str) -> str | None:
    if effective in PRINTABLE:
        return None if metadata_tier in PRINTABLE else 'metadata_not_printable'
    event = latest(template_id)
    if event is None or event.to_tier == 'bronze':
        return 'bronze'
    document = current_evidence()[template_id]
    if event.evidence_sha256 != evidence_sha256(document):
        return 'stale_evidence'
    return 'evidence_no_longer_supports_tier'


def template_tiers() -> dict[str, Any]:
    """Every catalog template's tier state, and whether the guide projection prints it right now."""
    printed = {template.key for template in TEMPLATES}
    templates: dict[str, dict[str, Any]] = {}
    for record in catalog():
        effective = effective_tier(record.id)
        event = latest(record.id)
        document = current_evidence()[record.id]
        templates[record.id] = {
            'metadata_tier': record.tier,
            'recorded_tier': event.to_tier if event else 'bronze',
            'effective_tier': effective,
            'eligible_tier': eligible(document),
            'printed': record.id in printed,
            'hidden_reason': _hidden_reason(record.id, record.tier, effective),
            'evidence_sha256': evidence_sha256(document),
        }
        if templates[record.id]['printed'] != (templates[record.id]['hidden_reason'] is None):
            raise RuntimeError(f'Printed templates disagree with current R21 tiers for {record.id}')
    effective_counts = dict.fromkeys(TIERS, 0)
    for item in templates.values():
        effective_counts[item['effective_tier']] += 1
    return {
        'basis': BASIS,
        'log_events': len(events()),
        'templates': templates,
        'effective': effective_counts,
        'printed_templates': sorted(printed),
        'hidden_templates': sorted(name for name, item in templates.items() if not item['printed']),
    }


def hunt_tiers(guide: HuntGuide, tiers: Mapping[str, str]) -> dict[str, Any]:
    """Count this guide's printed hunts and query examples by tier; refuse a hunt without a current tier."""
    counts = dict.fromkeys(sorted(PRINTABLE), 0)
    examples = dict.fromkeys(sorted(PRINTABLE), 0)
    template_ids: dict[str, list[str]] = {tier: [] for tier in sorted(PRINTABLE)}
    planning = 0
    for hunt in guide.hunts:
        if not hunt.template_id:  # PlannedHunt already refuses query examples without a template identity
            planning += 1
            continue
        tier = tiers.get(hunt.template_id)
        if tier not in PRINTABLE:
            raise RuntimeError(f'Hunt {hunt.id} printed without a current silver or gold tier ({tier})')
        counts[tier] += 1
        examples[tier] += len(hunt.detections)
        template_ids[tier].append(hunt.template_id)
    printed_examples = sum(len(section.queries) for section in guide.sections)
    return {
        'status': 'r21_effective_tier',
        'printed_hunts': len(guide.hunts),
        'template_hunts': sum(counts.values()),
        'planning_only_hunts': planning,
        'silver': counts['silver'],
        'gold': counts['gold'],
        'silver_examples': examples['silver'],
        'gold_examples': examples['gold'],
        'silver_template_ids': sorted(template_ids['silver']),
        'gold_template_ids': sorted(template_ids['gold']),
        'unrated_examples': printed_examples - sum(examples.values()),
        'queries_executed': False,
    }


_TOTALS = (
    'printed_hunts',
    'template_hunts',
    'planning_only_hunts',
    'silver',
    'gold',
    'silver_examples',
    'gold_examples',
    'unrated_examples',
)


def pooled(blocks: list[dict[str, Any]]) -> dict[str, Any]:
    """Sum per-guide tier blocks; guides with silver or gold hunts are counted once."""
    return {
        'status': 'r21_effective_tier',
        'guides': len(blocks),
        'guides_with_tiered_hunts': sum(block['template_hunts'] > 0 for block in blocks),
        **{key: sum(block[key] for block in blocks) for key in _TOTALS},
        'queries_executed': False,
    }


def summarize_tiers(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Tier totals per dataset and guide kind, over built guides only."""
    result: dict[str, Any] = {}
    for dataset in ('empty', 'seeded'):
        built = [row for row in rows if row['dataset'] == dataset and row['status'] == 'built']
        kinds = sorted({row['kind'] for row in rows})
        result[dataset] = {
            'all': pooled([row['metrics']['runnable_hunts_by_tier'] for row in built]),
            'by_kind': {
                kind: pooled([r['metrics']['runnable_hunts_by_tier'] for r in built if r['kind'] == kind])
                for kind in kinds
            },
        }
    return result
