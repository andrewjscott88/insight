"""Developer summary of R04 golden archetype coverage (ADR 0092).

Reads the reviewed snapshots in ``tests/fixtures/hunt_guide_archetypes.json`` by default, or rebuilds them
offline with ``--measure``. For each archetype it shows the expected hunt families, whether each one is
represented, partial or missing, which techniques match exactly or only by inference, the current R21 tier of
every printed template, and the roadmap items that must supply a missing family. Output is deterministic, so
it can be diffed across processes and commits. It reports; it never scores, selects or writes fixtures.

    python scripts/golden_coverage.py              # Markdown table from the reviewed snapshots
    python scripts/golden_coverage.py --measure    # rebuild snapshots first (offline, isolated database)
    python scripts/golden_coverage.py --json       # machine-readable summary
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # run as a script from any directory, like guide_quality_gate.py
    sys.path.insert(0, str(ROOT))

FORMAT = 'insight-golden-coverage-summary-1'


def summarize(pairs: Iterable[tuple[Any, dict[str, Any]]]) -> dict[str, Any]:
    """Summarize (case, snapshot) pairs; tiers come from current R21 evidence, not from the snapshot."""
    from insight.hunt_events import effective_tier

    cases = []
    status: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    roadmap: Counter[str] = Counter()
    tiers: Counter[str] = Counter()
    for case, snapshot in pairs:
        printed = [
            {'template': p['template'], 'tier': effective_tier(p['template'])}
            for p in snapshot['selected_playbooks']
        ]
        tiers.update(p['tier'] for p in printed)
        families = []
        for row in snapshot['expected_family_examples']:
            status[row['status']] += 1
            items: set[str] = set()
            not_selected = []
            for tid, why in sorted(row['missing_reasons'].items()):
                reasons[why['reason']] += 1
                if why['reason'] == 'no_verified_template':
                    items.update(why['roadmap'])
                else:
                    not_selected.append(f'{tid}->{why["template"]}')
            roadmap.update(items)
            families.append(
                {
                    'family': row['family'],
                    'status': row['status'],
                    'exact': row['exact_techniques'],
                    'inferred': row['inferred_techniques'],
                    'not_selected': not_selected,
                    'needs': sorted(items),
                }
            )
        cases.append(
            {
                'name': case['name'],
                'kind': case['kind'],
                'ref': case['ref'],
                'archetypes': list(case['archetypes']),
                'printed': printed,
                'families': families,
            }
        )
    return {
        'format': FORMAT,
        'cases': cases,
        'totals': {
            'fixtures': len(cases),
            'expected_families': sum(status.values()),
            'status': dict(sorted(status.items())),
            'missing_technique_reasons': dict(sorted(reasons.items())),
            'families_needing_roadmap_item': dict(sorted(roadmap.items())),
            'printed_template_hunts': sum(tiers.values()),
            'printed_tiers': dict(sorted(tiers.items())),
            'fixtures_without_printed_hunts': sum(1 for c in cases if not c['printed']),
        },
    }


def _ids(values: Sequence[str]) -> str:
    return ', '.join(values) or '-'


def markdown(summary: dict[str, Any]) -> str:
    lines = [
        '| Archetype | Subject | Printed (tier) | Family | Status | Exact | Inferred | Not selected '
        '| Needs |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
    ]
    for case in summary['cases']:
        printed = _ids([f'{p["template"]} ({p["tier"]})' for p in case['printed']])
        for i, family in enumerate(case['families']):
            first = i == 0
            lines.append(
                '| '
                + ' | '.join(
                    [
                        ', '.join(case['archetypes']) if first else '',
                        f'{case["name"]} ({case["kind"]} {case["ref"]})' if first else '',
                        printed if first else '',
                        family['family'],
                        family['status'],
                        _ids(family['exact']),
                        _ids(family['inferred']),
                        _ids(family['not_selected']),
                        _ids(family['needs']),
                    ]
                )
                + ' |'
            )
    totals = summary['totals']
    lines += ['', '```json', json.dumps(totals, indent=2, sort_keys=True), '```']
    return '\n'.join(lines) + '\n'


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--measure', action='store_true', help='rebuild snapshots instead of reading them')
    parser.add_argument('--json', action='store_true', help='print JSON instead of Markdown')
    args = parser.parse_args(argv)
    from tests.quality.archetype_fixtures import golden_snapshots, load_goldens

    pairs = golden_snapshots() if args.measure else [(case, case['baseline']) for case in load_goldens()]
    summary = summarize(pairs)
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + '\n' if args.json else markdown(summary))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
