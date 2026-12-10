"""Gate partial hunt-guide documentation and existing examples (partial roadmap R03).

Run with the locked development dependencies. No network request or query execution occurs. R21's
verified runnable/gold shares and full R02 quality remain explicitly unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.quality.archetype_fixtures import family_snapshot, golden_db, load_goldens
from tests.quality.fixture_db import FIXED_NOW, isolated_catalog, subjects

from insight import services
from scripts.guide_quality_gate_data import UNAVAILABLE, snapshot
from scripts.guide_quality_gate_policy import BASELINE_PATH, compare, load_baseline, review_baseline
from scripts.measure_hunt_guides import census

ROOT = Path(__file__).resolve().parents[1]


def measure() -> dict[str, Any]:
    """Measure actual production guide projections, including all thirteen distinct golden inputs."""
    result = census()
    goldens: dict[str, dict[str, Any]] = {}
    with isolated_catalog() as catalog:
        expected = {(subject.kind, subject.ref) for subject in subjects(catalog)}
        for case in load_goldens():
            name = case['name']
            if name in goldens:
                raise ValueError('Golden case names must be unique')
            with golden_db(case, catalog) as db:
                guide = services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW)
                observed = family_snapshot(guide, case)
            projection: dict[str, Any] = {}
            for playbook in observed['selected_playbooks']:
                key = playbook['template']
                if key in projection:
                    raise ValueError('A named golden case cannot repeat a template')
                projection[key] = {
                    'techniques': sorted(playbook['technique_ids']),
                    'languages': sorted(playbook['languages']),
                }
            goldens[name] = projection
    return snapshot(result, expected, goldens)


def render(result: dict[str, Any]) -> str:
    lines = [
        '# Hunt-guide regression gate (partial R03)',
        '',
        f'**Result: {result["status"]}.**',
        '',
        'Checks: complete subject populations and build states, exact per-kind documentation means',
        '(maximum drop 0.5 points), unrated actor playbook share, and existing named golden playbooks.',
        '',
        f'Baseline edit check: `{result["baseline_review"]}`.',
        f'Baseline SHA-256: `{result["baseline_sha256"]}`.',
        '',
        '## Unavailable acceptance criteria',
        '',
    ]
    lines.extend(f'- `{name}`: `{reason}`.' for name, reason in UNAVAILABLE.items())
    lines.extend(('', 'Passing available checks does not complete R03, verify queries or assign tiers.'))
    if result['failures']:
        lines.extend(('', '## Failures', ''))
        lines.extend(f'- {failure}' for failure in result['failures'])
    return '\n'.join(lines) + '\n'


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, default=ROOT / BASELINE_PATH)
    parser.add_argument('--base-ref', default=os.environ.get('GUIDE_GATE_BASE_SHA') or None)
    parser.add_argument('--output', type=Path, help='JSON evidence, including the measured snapshot')
    parser.add_argument('--report', type=Path, help='Human-readable Markdown report')
    args = parser.parse_args(argv)
    result: dict[str, Any] = {
        'format': 'insight-guide-quality-gate-1',
        'status': 'failed',
        'baseline_review': 'not_completed',
        'baseline_sha256': None,
        'unavailable': UNAVAILABLE.copy(),
        'failures': [],
        'snapshot': None,
    }
    try:
        content = args.baseline.read_text(encoding='utf-8')
        result['baseline_sha256'] = hashlib.sha256(content.encode()).hexdigest()
        baseline = load_baseline(content)
        review, failures = review_baseline(ROOT, baseline, args.base_ref)
        result['baseline_review'] = review
        observed = measure()
        result['snapshot'] = observed
        result['failures'] = [*failures, *compare(observed, baseline['snapshot'], tolerance=Fraction(1, 2))]
        if not result['failures']:
            result['status'] = 'available_checks_passed_acceptance_partial'
    except (
        AssertionError,
        KeyError,
        TypeError,
        ValueError,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        result['failures'].append(
            f'Invalid or incomplete guide quality evidence: {type(error).__name__}: {error}'
        )
    report = render(result)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    if args.report:
        args.report.write_text(report, encoding='utf-8')
    print(report, end='')
    return int(bool(result['failures']))


if __name__ == '__main__':
    raise SystemExit(main())
