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
    python scripts/guide_quality_gate.py baseline-change --base-commit SHA  # reductions need a new ADR note
    python scripts/guide_quality_gate.py propose --output FILE    # a reviewed, manual baseline draft
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # run as a script from any directory, like measure_hunt_guides.py
    sys.path.insert(0, str(ROOT))
BASELINE_PATH = 'tests/quality/baseline.json'
BASELINE = ROOT / BASELINE_PATH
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
        if numerator == denominator == 0 and metric.endswith('.gold_share'):
            return Fraction(0)  # no printed template hunts
        if denominator <= 0 or numerator < 0:
            raise ValueError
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


def _validate_values(data: Mapping[str, Any], name: str) -> None:
    expected = {f'{d}.{m}' for d in DATASETS for m in ('runnable_group_share', 'gold_share')} | {
        f'{d}.gqs_mean.{k}' for d in DATASETS for k in KINDS
    }
    values = data.get('metrics')
    if not isinstance(values, dict) or set(values) != expected:
        keys = set(values) if isinstance(values, dict) else set()
        raise GateError(
            f'{name} metrics are incomplete or unknown: missing={sorted(expected - keys)} '
            f'extra={sorted(keys - expected)}'
        )
    for key, value in values.items():
        score = '.gqs_mean.' in key
        if score and value == NOT_BUILT:
            continue
        if _parse(value, key) > (100 if score else 1):
            raise GateError(f'{key}: value outside the allowed range')
    goldens = data.get('golden_templates')
    if not isinstance(goldens, dict) or (name == 'baseline' and len(goldens) != GOLDEN_COUNT):
        raise GateError(f'baseline must list all {GOLDEN_COUNT} golden fixtures')
    for fixture, templates in goldens.items():
        if (
            not fixture
            or not isinstance(templates, list)
            or not all(isinstance(t, str) and t for t in templates)
            or len(templates) != len(set(templates))
            or (name == 'baseline' and templates != sorted(templates))
        ):
            raise GateError(f'{name}: invalid template IDs for {fixture}')


def _validate_baseline(data: Mapping[str, Any]) -> None:
    if data.get('format') != FORMAT:
        raise GateError(f'baseline format {data.get("format")!r} is not {FORMAT}')
    if _parse(data.get('gqs_tolerance'), 'gqs_tolerance') != GQS_TOLERANCE:
        raise GateError('baseline gqs_tolerance must stay 1/2 (R03 acceptance)')
    _validate_values(data, 'baseline')
    entries = data.get('reductions')
    if not isinstance(entries, list) or not all(
        isinstance(item, dict)
        and set(item) == {'metric', 'from', 'to', 'adr'}
        and isinstance(item['metric'], str)
        and isinstance(item['adr'], str)
        for item in entries
    ):
        raise GateError('Invalid reductions list. Each decision needs metric, from, to and adr.')


def _compatible(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> None:
    _validate_baseline(baseline)
    if current.get('format') != MEASUREMENT_FORMAT:
        raise GateError(f'measurement format {current.get("format")!r} is not {MEASUREMENT_FORMAT}')
    for key in ('census_format', 'census_now', 'policy', 'goldens_format'):
        if not baseline.get(key) or baseline[key] != current.get(key):
            raise GateError(
                f'incompatible baseline: {key} is {baseline.get(key)!r} but measurements use '
                f'{current.get(key)!r}. '
                'A census, clock or policy change needs a reviewed baseline update (docs/TESTING.md).'
            )
    _validate_values(current, 'measurements')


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


def _at_commit(root: Path, commit: str, path: str) -> str | None:
    """Only a successful tree lookup can establish absence, including on the first baseline PR."""
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise GateError('Expected the full base commit SHA')

    def git(*args: str) -> str:
        try:
            return subprocess.run(
                ['git', *args], cwd=root, check=True, capture_output=True, encoding='utf-8'
            ).stdout
        except (OSError, subprocess.CalledProcessError, UnicodeError) as exc:
            raise GateError(f'Cannot read {path} at base commit {commit}') from exc

    if not git('ls-tree', '--name-only', commit, '--', path):
        return None
    return git('show', f'{commit}:{path}')


def _decision_note(root: Path, adr: str, metric: str, base_commit: str | None) -> bool:
    """A new note can be added to an existing ADR. A reference to unchanged text is insufficient."""
    if not re.fullmatch(r'docs/adr/[0-9]{4}-[a-z0-9][a-z0-9-]*\.md', adr):
        return False
    path = root.resolve() / adr
    if not path.is_file() or path.resolve() != path:
        return False
    previous = _at_commit(root, base_commit, adr) if base_commit else None
    added = set(path.read_text(encoding='utf-8').splitlines()) - set((previous or '').splitlines())
    pattern = re.compile(rf'(?<![\w.-]){re.escape(metric)}(?![\w-]|\.\w)')
    return any(pattern.search(line) for line in added)


def baseline_change(
    base: Mapping[str, Any] | None,
    head: Mapping[str, Any],
    root: Path = ROOT,
    *,
    base_commit: str | None = None,
) -> list[str]:
    """Each reduction needs its own new decision for exactly this change, even for a repeated metric."""
    _validate_baseline(head)
    if base is None:
        return ['An initial baseline cannot contain reductions'] if head['reductions'] else []
    _validate_baseline(base)
    history = base['reductions']
    if head['reductions'][: len(history)] != history:
        return ['Preserve previous reduction decisions and append new ones']
    changes: dict[str, tuple[object, object]] = {}
    for name, old in base['metrics'].items():
        new = head['metrics'][name]
        if old != NOT_BUILT and (new == NOT_BUILT or _parse(new, name) < _parse(old, name)):
            changes[name] = old, new
    for fixture, templates in base['golden_templates'].items():
        current = head['golden_templates'].get(fixture, [])
        if set(templates) - set(current):
            changes[f'golden:{fixture}'] = templates, current

    problems: list[str] = []
    for entry in head['reductions'][len(history) :]:
        name = entry['metric']
        if changes.get(name) != (entry['from'], entry['to']):
            problems.append(f'{name}: decision does not match a pending reduction')
        elif not _decision_note(root, entry['adr'], name, base_commit):
            problems.append(f'{name}: expected a new note naming this metric in a numbered docs/adr/ file')
        else:
            del changes[name]
    for name, (before, after) in changes.items():
        problems.append(f'{name}: lowered without a matching new decision ({before} -> {after})')
    return problems


def render_baseline(measurements: Mapping[str, Any], reductions: Sequence[Mapping[str, Any]] = ()) -> str:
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


def _decode(text: str, what: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise GateError(f'{what} is not valid JSON: {exc}') from exc
    if not isinstance(data, dict):
        raise GateError(f'{what} must be a JSON object')
    return data


def load(path: Path, what: str) -> dict[str, Any]:
    if not path.is_file():
        raise GateError(f'{what} not found: {path}')
    return _decode(path.read_text(encoding='utf-8'), what)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check')
    check.add_argument('--baseline', type=Path, default=BASELINE)
    check.add_argument('--measurements', type=Path)
    out = sub.add_parser('measure')
    out.add_argument('--output', type=Path, required=True)
    change = sub.add_parser('baseline-change')
    base_source = change.add_mutually_exclusive_group(required=True)
    base_source.add_argument('--base', type=Path)
    base_source.add_argument('--base-commit')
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
            reviewed = load(BASELINE, 'baseline')
            _validate_baseline(reviewed)
            args.output.write_text(render_baseline(measure(), reviewed['reductions']), encoding='utf-8')
            return 0
        if args.command == 'baseline-change':
            if args.base_commit is not None:
                text = _at_commit(ROOT, args.base_commit, BASELINE_PATH)
                base = _decode(text, 'base baseline') if text is not None else None
            else:
                base = load(args.base, 'base baseline')
            problems = baseline_change(base, load(args.head, 'baseline'), ROOT, base_commit=args.base_commit)
            for problem in problems:
                print(f'FAIL baseline-change: {problem}', file=sys.stderr)
            return 1 if problems else 0
        baseline = load(args.baseline, 'baseline')
        current = load(args.measurements, 'measurements') if args.measurements else measure()
        findings = compare(baseline, current)
    except (GateError, OSError, UnicodeError) as exc:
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
