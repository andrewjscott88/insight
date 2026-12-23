"""CI regression gate on hunt-guide quality (R03, ADR 0090).

Compares current measurements with the reviewed ``tests/quality/baseline.json`` and fails when:

1. the share of ATT&CK groups (built actor guides) with at least one printed silver or gold hunt drops;
2. the gold share drops: gold template hunts over all printed template hunts, all kinds pooled;
3. any guide kind's exact mean Guide Quality Score drops by more than 1/2 point;
4. any R04 golden fixture loses a template it printed before, even if another template replaces it.

Measurements reuse the census (``measure_hunt_guides``), its scoring (``guide_quality_evidence``) and tiers
(``guide_tiers``) on the fixed census clock, and the R04 golden fixture builder. Nothing here scores, tiers
or selects hunts itself, and CI never writes the baseline.

    python scripts/guide_quality_gate.py check                    # measure and compare (CI)
    python scripts/guide_quality_gate.py measure --output FILE    # write current metrics only
    python scripts/guide_quality_gate.py check --measurements FILE
    python scripts/guide_quality_gate.py baseline-change --base OLD.json   # reductions need an ADR
    python scripts/guide_quality_gate.py propose --output FILE    # a reviewed, manual baseline draft
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # run as a script from any directory, like measure_hunt_guides.py
    sys.path.insert(0, str(ROOT))
BASELINE = ROOT / 'tests' / 'quality' / 'baseline.json'
FORMAT = 'insight-guide-quality-baseline-1'
MEASUREMENT_FORMAT = 'insight-guide-quality-measurements-1'
CENSUS_FORMAT = 'insight-guide-census-5'
POLICY = 'guide-quality-evidence-2'
GOLDENS_FORMAT = 'insight-guide-goldens-1'
GQS_TOLERANCE = Fraction(1, 2)
DATASETS = ('empty', 'seeded')
KINDS = ('actor', 'campaign', 'cve', 'document', 'exploit', 'indicator', 'industry', 'software', 'theme')
NOT_BUILT = 'not_built'  # a kind with no built guide (missing subjects), never a zero score
GOLDEN_COUNT = 13


class GateError(ValueError):
    """Missing, corrupt or incompatible gate data. Always a failure, never a pass."""


@dataclass(frozen=True, slots=True)
class Finding:
    metric: str
    scope: str
    previous: str
    current: str
    difference: str
    message: str

    def render(self) -> str:
        return (
            f'FAIL {self.metric} [{self.scope}]: {self.message}. previous={self.previous} '
            f'current={self.current} difference={self.difference}'
        )


def _ratio(value: Fraction) -> str:
    return f'{value.numerator}/{value.denominator}'


def _parse(value: object, metric: str) -> Fraction:
    if not isinstance(value, str) or value.count('/') != 1:
        raise GateError(f'{metric}: expected an exact "numerator/denominator" string, got {value!r}')
    try:
        numerator, denominator = (int(part) for part in value.split('/'))
        if numerator == denominator == 0:
            return Fraction(0)  # nothing to measure (for example no printed template hunt): a zero share
        return Fraction(numerator, denominator)
    except (ValueError, ZeroDivisionError) as exc:
        raise GateError(f'{metric}: invalid exact fraction {value!r}') from exc


def _share(part: int, whole: int) -> str:
    """A share kept as counts, so 0/0 means "nothing to measure" rather than a zero share."""
    return f'{part}/{whole}'


def metrics_from_census(census: Mapping[str, Any]) -> dict[str, Any]:
    """Gate metrics for both databases, read from one census result."""
    if census.get('format') != CENSUS_FORMAT:
        raise GateError(f'census format {census.get("format")!r} is not {CENSUS_FORMAT}')
    if census['quality_summary']['policy'] != POLICY:
        raise GateError(f'census policy {census["quality_summary"]["policy"]!r} is not {POLICY}')
    result: dict[str, Any] = {}
    for dataset in DATASETS:
        tiers = census['tier_summary'][dataset]
        actor = tiers['by_kind']['actor']
        pooled = tiers['all']
        result[f'{dataset}.runnable_group_share'] = _share(actor['guides_with_tiered_hunts'], actor['guides'])
        result[f'{dataset}.gold_share'] = _share(pooled['gold'], pooled['template_hunts'])
        quality = census['quality_summary']['by_dataset'][dataset]['by_kind']
        for kind in KINDS:
            group = quality.get(kind)
            if group is None:
                raise GateError(f'census has no {dataset}/{kind} quality group')
            mean = group['mean_exact']
            result[f'{dataset}.gqs_mean.{kind}'] = NOT_BUILT if mean is None else _share(
                mean['numerator'], mean['denominator']
            )  # fmt: skip
    return result


def golden_templates() -> dict[str, list[str]]:
    """Template IDs each R04 golden fixture prints, built exactly as the golden fixture tests build them."""
    from tests.quality.archetype_fixtures import family_snapshot, golden_db, load_goldens
    from tests.quality.fixture_db import FIXED_NOW, isolated_catalog

    from insight import services

    result: dict[str, list[str]] = {}
    with isolated_catalog() as catalog:
        for case in load_goldens():
            with golden_db(case, catalog) as db:
                guide = services.hunt_guide(db, case['kind'], case['ref'], max_tlp='CLEAR', now=FIXED_NOW)
            snapshot = family_snapshot(guide, case)
            result[f'{case["name"]} ({case["kind"]} {case["ref"]})'] = sorted(
                {playbook['template'] for playbook in snapshot['selected_playbooks']}
            )
    if len(result) != GOLDEN_COUNT:
        raise GateError(f'expected {GOLDEN_COUNT} golden fixtures, measured {len(result)}')
    return result


def measure() -> dict[str, Any]:
    """Run the census on its fixed clock and the golden fixtures once; return comparable metrics."""
    from scripts import measure_hunt_guides

    census = measure_hunt_guides.census()
    return {
        'format': MEASUREMENT_FORMAT,
        'census_format': census['format'],
        'census_now': census['now'],
        'policy': census['quality_summary']['policy'],
        'goldens_format': GOLDENS_FORMAT,
        'metrics': metrics_from_census(census),
        'golden_templates': golden_templates(),
    }


def _compatible(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> None:
    if baseline.get('format') != FORMAT:
        raise GateError(f'baseline format {baseline.get("format")!r} is not {FORMAT}')
    if current.get('format') != MEASUREMENT_FORMAT:
        raise GateError(f'measurement format {current.get("format")!r} is not {MEASUREMENT_FORMAT}')
    for key in ('census_format', 'census_now', 'policy', 'goldens_format'):
        if baseline.get(key) != current.get(key):
            raise GateError(
                f'incompatible baseline: {key} is {baseline.get(key)!r} but measurements use '
                f'{current.get(key)!r}. '
                'A census, clock or policy change needs a reviewed baseline update (docs/TESTING.md).'
            )
    if _parse(baseline.get('gqs_tolerance'), 'gqs_tolerance') != GQS_TOLERANCE:
        raise GateError('baseline gqs_tolerance must stay 1/2 (R03 acceptance)')
    expected = {f'{d}.{m}' for d in DATASETS for m in ('runnable_group_share', 'gold_share')} | {
        f'{d}.gqs_mean.{k}' for d in DATASETS for k in KINDS
    }
    for name, values in (('baseline', baseline.get('metrics')), ('measurements', current.get('metrics'))):
        if not isinstance(values, dict) or set(values) != expected:
            missing = sorted(expected - set(values or {}))
            extra = sorted(set(values or {}) - expected)
            raise GateError(f'{name} metrics are incomplete or unknown: missing={missing} extra={extra}')
    goldens = baseline.get('golden_templates')
    if not isinstance(goldens, dict) or len(goldens) != GOLDEN_COUNT:
        raise GateError(f'baseline must list all {GOLDEN_COUNT} golden fixtures')


def compare(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> list[Finding]:
    """Every regression against the baseline; an empty list means the gate passes."""
    _compatible(baseline, current)
    findings: list[Finding] = []
    old, new = baseline['metrics'], current['metrics']
    for name in sorted(old):
        dataset, metric = name.split('.', 1)
        if metric.startswith('gqs_mean.'):
            kind = metric.split('.', 1)[1]
            findings.extend(_gqs(name, f'{dataset} / {kind}', old[name], new[name]))
            continue
        before, after = _parse(old[name], name), _parse(new[name], name)
        if after < before:
            label = 'groups with a silver or gold hunt' if metric == 'runnable_group_share' else 'gold hunts'
            findings.append(
                Finding(name, dataset, old[name], new[name], _ratio(after - before),
                        f'share of {label} decreased ({float(before):.4f} -> {float(after):.4f})')
            )  # fmt: skip
    present = current['golden_templates']
    for fixture, templates in sorted(baseline['golden_templates'].items()):
        if fixture not in present:
            findings.append(Finding('golden', fixture, ','.join(templates), 'missing', 'fixture missing',
                                    'golden fixture is no longer measured'))  # fmt: skip
            continue
        lost = sorted(set(templates) - set(present[fixture]))
        if lost:
            findings.append(
                Finding('golden', fixture, ','.join(templates), ','.join(present[fixture]) or 'none',
                        'lost ' + ','.join(lost), 'golden fixture lost a previously available hunt')
            )  # fmt: skip
    return findings


def _gqs(name: str, scope: str, old: str, new: str) -> list[Finding]:
    if old == NOT_BUILT:
        return []  # nothing was measured before; a newly built kind is not a regression
    if new == NOT_BUILT:
        return [Finding(name, scope, old, NOT_BUILT, 'not measurable', 'kind has no built guide any more')]
    before, after = _parse(old, name), _parse(new, name)
    drop = before - after
    if drop > GQS_TOLERANCE:
        return [
            Finding(name, scope, f'{old} (={float(before):.4f})', f'{new} (={float(after):.4f})',
                    f'-{_ratio(drop)} (={float(drop):.4f})',
                    'mean Guide Quality Score dropped by more than 0.5')
        ]  # fmt: skip
    return []


METRIC_KEYS = ('metrics', 'golden_templates')


def _lowered(name: str, value: str, new: str | None) -> bool:
    if new is None:
        return True
    if value == NOT_BUILT:
        return False
    return new == NOT_BUILT or _parse(new, name) < _parse(value, name)


def baseline_change(base: Mapping[str, Any], head: Mapping[str, Any], root: Path = ROOT) -> list[str]:
    """Problems with a proposed baseline: any reduction against the base branch needs an ADR entry."""
    problems: list[str] = []
    if base.get('format') != FORMAT:
        return []  # no comparable base baseline (first introduction); `check` still validates the head
    justified = {item.get('metric'): item for item in head.get('reductions', []) if isinstance(item, dict)}
    reduced: list[str] = []
    for name, value in base.get('metrics', {}).items():
        new = head.get('metrics', {}).get(name)
        if _lowered(name, value, new):
            reduced.append(name)
    for fixture, templates in base.get('golden_templates', {}).items():
        if set(templates) - set(head.get('golden_templates', {}).get(fixture, [])):
            reduced.append(f'golden:{fixture}')
    if _parse(head.get('gqs_tolerance', '0/1'), 'gqs_tolerance') > _parse(base.get('gqs_tolerance'), 'tol'):
        reduced.append('gqs_tolerance')
    for name in reduced:
        entry = justified.get(name)
        adr = root / str(entry.get('adr', '')) if entry else None
        if (
            entry is None
            or adr is None
            or not adr.is_file()
            or not str(entry.get('adr', '')).startswith('docs/adr/')
        ):
            problems.append(f'{name}: lowered without a reductions entry citing an existing docs/adr/ file')
        elif name not in adr.read_text(encoding='utf-8'):
            problems.append(f'{name}: {entry["adr"]} does not name this metric')
    return problems


def render_baseline(measurements: Mapping[str, Any], reductions: Sequence[Mapping[str, str]] = ()) -> str:
    """One metric per line, so raising a metric is a one-line, reviewable change."""
    lines = ['{', f'  "format": "{FORMAT}",']
    lines += [
        f'  "{key}": {json.dumps(measurements[key])},'
        for key in ('census_format', 'census_now', 'policy', 'goldens_format')
    ]
    lines.append(f'  "gqs_tolerance": "{_ratio(GQS_TOLERANCE)}",')
    lines.append('  "metrics": {')
    items = sorted(measurements['metrics'].items())
    lines += [
        f'    {json.dumps(k)}: {json.dumps(v)}{"," if i < len(items) - 1 else ""}'
        for i, (k, v) in enumerate(items)
    ]
    lines.append('  },')
    lines.append('  "golden_templates": {')
    goldens = sorted(measurements['golden_templates'].items())
    lines += [
        f'    {json.dumps(k)}: {json.dumps(v)}{"," if i < len(goldens) - 1 else ""}'
        for i, (k, v) in enumerate(goldens)
    ]
    lines.append('  },')
    lines.append(f'  "reductions": {json.dumps(list(reductions))}')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def load(path: Path, what: str) -> dict[str, Any]:
    if not path.is_file():
        raise GateError(f'{what} not found: {path}')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateError(f'{what} is not valid JSON: {path}: {exc}') from exc
    if not isinstance(data, dict):
        raise GateError(f'{what} must be a JSON object: {path}')
    return data


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check')
    check.add_argument('--baseline', type=Path, default=BASELINE)
    check.add_argument('--measurements', type=Path)
    out = sub.add_parser('measure')
    out.add_argument('--output', type=Path, required=True)
    change = sub.add_parser('baseline-change')
    change.add_argument('--base', type=Path, required=True)
    change.add_argument('--head', type=Path, default=BASELINE)
    propose = sub.add_parser('propose')
    propose.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'measure':
            args.output.write_text(json.dumps(measure(), indent=2, sort_keys=True) + '\n', encoding='utf-8')
            return 0
        if args.command == 'propose':
            if args.output.resolve() == BASELINE.resolve():
                raise GateError('write the draft elsewhere and review each line before copying it')
            args.output.write_text(render_baseline(measure()), encoding='utf-8')
            return 0
        if args.command == 'baseline-change':
            base = load(args.base, 'base baseline') if args.base.stat().st_size else {}
            problems = baseline_change(base, load(args.head, 'baseline'))
            for problem in problems:
                print(f'FAIL baseline-change: {problem}', file=sys.stderr)
            return 1 if problems else 0
        baseline = load(args.baseline, 'baseline')
        current = load(args.measurements, 'measurements') if args.measurements else measure()
        findings = compare(baseline, current)
    except GateError as exc:
        print(f'FAIL gate data: {exc}', file=sys.stderr)
        return 2
    for finding in findings:
        print(finding.render(), file=sys.stderr)
    if findings:
        print(f'{len(findings)} guide-quality regression(s); see docs/TESTING.md#guide-quality-gate-r03',
              file=sys.stderr)  # fmt: skip
        return 1
    print('Guide-quality gate passed: no regression against tests/quality/baseline.json')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
