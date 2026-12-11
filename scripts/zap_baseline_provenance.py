"""Retain baseline Automation Framework scanning and append a read-only provenance observer.

The original baseline entrypoint still owns target selection, rules, reports, authentication and exit
codes. Only an additional standalone diagnostic job is appended to its generated AF plan. A separate
required check rejects unavailable diagnostics; it never changes a scanner finding or scan exit code.
"""

from __future__ import annotations

import copy
import getopt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any, Protocol, cast

import yaml

ROOT = Path(__file__).resolve().parent
WORK = Path('/zap/wrk')
BASELINE = Path('/zap/zap-baseline.py')
COMMON = Path('/zap/zap_common.py')
RECEIPT = 'zap-baseline-observer-compatibility.json'
PROVENANCE = 'zap-pii-provenance.json'
SCRIPT_NAME = 'Insight original-response observer'


class _Baseline(Protocol):
    generate_af_plan: Callable[..., None]
    main: Callable[[list[str]], None]


def append_observer(plan: dict[str, Any], source: Path) -> dict[str, Any]:
    """Return the original plan plus two standalone diagnostic jobs, preserving every original field."""
    jobs = plan.get('jobs')
    if not isinstance(jobs, list) or not jobs:
        raise ValueError('baseline plan has no jobs')
    if not any(job.get('type') == 'report' for job in jobs if isinstance(job, dict)):
        raise ValueError('baseline plan has no reports')
    observed = copy.deepcopy(plan)
    observed['jobs'].extend(
        [
            {
                'type': 'script',
                'parameters': {
                    'action': 'add',
                    'type': 'standalone',
                    'engine': 'ECMAScript : Graal.js',
                    'name': SCRIPT_NAME,
                    'source': str(source),
                },
            },
            {
                'type': 'script',
                'parameters': {'action': 'run', 'type': 'standalone', 'name': SCRIPT_NAME},
            },
        ]
    )
    if {**observed, 'jobs': observed['jobs'][:-2]} != plan:
        raise ValueError('original baseline plan changed')
    return observed


def _arguments(argv: list[str]) -> None:
    # Only the existing baseline invocation is supported. Unsupported hook/legacy options fail closed.
    try:
        options, remainder = getopt.getopt(argv, 't:Ir:J:z:')
    except getopt.GetoptError:
        raise ValueError('unsupported baseline invocation') from None
    values = dict(options)
    if remainder or len(values) != len(options) or values.get('-J') != 'zap-report.json':
        raise ValueError('unsupported baseline invocation')
    if '-t' not in values or '-r' not in values or '-I' not in values:
        raise ValueError('incomplete baseline invocation')


def _load_baseline(path: Path) -> _Baseline:
    # Match the upstream script's own import directory; its helpers come from the same pinned image.
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    spec = spec_from_file_location('insight_observed_baseline', path)
    if spec is None or spec.loader is None:
        raise RuntimeError('baseline unavailable')
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(_Baseline, module)


def run(argv: list[str], *, baseline: Path = BASELINE, work: Path = WORK) -> int:
    _arguments(argv)
    module = _load_baseline(baseline)
    original = module.generate_af_plan
    receipt: dict[str, object] = {
        'schema': 'zap-baseline-observer-compatibility-v1',
        'automation_framework_observed': False,
        'original_plan_preserved': False,
        'baseline_sha256': hashlib.sha256(baseline.read_bytes()).hexdigest(),
        'common_sha256': hashlib.sha256(COMMON.read_bytes()).hexdigest(),
    }

    def generate(*args: Any, **kwargs: Any) -> None:
        original(*args, **kwargs)
        path = Path(args[0] if args else kwargs['yaml_file'])
        plan = yaml.safe_load(path.read_text())
        observed = append_observer(plan, ROOT / 'zap_pii_af.js')
        path.write_text(yaml.safe_dump(observed, sort_keys=False))
        loaded = yaml.safe_load(path.read_text())
        if {**loaded, 'jobs': loaded['jobs'][:-2]} != plan:
            raise RuntimeError('serialized baseline plan changed')
        receipt.update(automation_framework_observed=True, original_plan_preserved=True)
        # The upstream tool copies its plan before this wrapper runs. Retain the actual executed plan too.
        if path.resolve() != (work / 'zap.yaml').resolve():
            (work / 'zap.yaml').write_text(path.read_text())

    module.generate_af_plan = generate
    (work / PROVENANCE).unlink(missing_ok=True)
    (work / RECEIPT).unlink(missing_ok=True)
    previous = os.environ.get('INSIGHT_ZAP_OBSERVER_SOCKET')
    with tempfile.TemporaryDirectory(prefix='insight-zap-observer-') as directory:
        socket_path = Path(directory) / 'observer.sock'
        os.environ['INSIGHT_ZAP_OBSERVER_SOCKET'] = str(socket_path)
        child = subprocess.Popen(
            [sys.executable, str(ROOT / 'zap_pii_af_bridge.py'), str(socket_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        exit_code = 3
        try:
            deadline = time.monotonic() + 5
            while not socket_path.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            if not socket_path.exists():
                raise RuntimeError('observer bridge unavailable')
            try:
                module.main(argv)
            except SystemExit as result:
                exit_code = result.code if isinstance(result.code, int) else 0 if result.code is None else 3
            else:
                exit_code = 0
        finally:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
            if previous is None:
                os.environ.pop('INSIGHT_ZAP_OBSERVER_SOCKET', None)
            else:
                os.environ['INSIGHT_ZAP_OBSERVER_SOCKET'] = previous
            receipt['scan_exit_code'] = exit_code
            try:
                (work / RECEIPT).write_text(json.dumps(receipt, sort_keys=True) + '\n')
            except OSError:
                print('Baseline provenance compatibility receipt unavailable.')
    return exit_code


def check(work: Path = WORK, *, require_finding: bool = False) -> bool:
    """A separate availability gate: no suppression, risk change or false-positive disposition."""
    try:
        if any((work / name).stat().st_size > 32_000 for name in (RECEIPT, PROVENANCE)):
            return False
        receipt = json.loads((work / RECEIPT).read_text())
        capture = json.loads((work / PROVENANCE).read_text())
        count = capture['observed_alerts']
        return bool(
            receipt['schema'] == 'zap-baseline-observer-compatibility-v1'
            and receipt['automation_framework_observed'] is True
            and receipt['original_plan_preserved'] is True
            and all(
                re.fullmatch(r'[a-f0-9]{64}', receipt[key]) for key in ('baseline_sha256', 'common_sha256')
            )
            and capture['schema'] == 'zap-pii-af-provenance-v1'
            and capture['scope'] == 'recorded_10062_alerts_only'
            and capture['capture_status'] == 'captured'
            and type(count) is int
            and 0 <= count <= 1_000_000
            and capture['alert_limit'] == 10
            and capture['truncated'] is (count > 10)
            and isinstance(capture['records'], list)
            and len(capture['records']) == min(count, 10)
            and all(
                isinstance(row, dict)
                and row.get('ordinal') == ordinal
                and row.get('route') in ('root_path', 'other')
                and isinstance(row.get('context'), str)
                and isinstance(row.get('reason'), str)
                for ordinal, row in enumerate(capture['records'], start=1)
            )
            and (
                not require_finding
                or (
                    capture['observed_alerts'] > 0
                    and any(
                        row.get('context') == 'candidate_nicegui_uuid4_tail_only'
                        for row in capture['records']
                    )
                )
            )
        )
    except (OSError, ValueError, KeyError, TypeError):
        return False


if __name__ == '__main__':
    try:
        if sys.argv[1:2] == ['--check'] and len(sys.argv) in (2, 3):
            status = 0 if check(Path(sys.argv[2]) if len(sys.argv) == 3 else WORK) else 1
        else:
            status = run(sys.argv[1:])
    except Exception:
        print('Baseline original-response observer could not initialize.')
        status = 3
    raise SystemExit(status)
