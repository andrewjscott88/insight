"""Run the existing PostgreSQL selection in finite, reconciled whole-file pytest sessions."""

from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.engine import make_url

from scripts.ci_test_evidence import (
    Record,
    batches,
    combine_xml,
    digest,
    inventory,
    phase_outcomes,
    read,
    require,
    verify_saved_session,
    verify_xml,
    write,
)

HELPERS = ('ci_test_batches.py', 'ci_test_record.py', 'ci_test_evidence.py')


def source_state(root: Path) -> Record:
    def git(*args: str) -> str:
        return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()

    require(Path(git('rev-parse', '--show-toplevel')).resolve() == root, 'Run from the checkout root')
    require(git('status', '--porcelain', '--untracked-files=all') == '', 'The checkout must remain clean')
    spec = importlib.util.find_spec('insight')
    origin = Path(spec.origin).resolve() if spec and spec.origin else None
    require(
        origin is not None and origin.is_relative_to(root / 'src'), 'Insight resolves outside this checkout'
    )
    bound = [root / 'pyproject.toml', *sorted(root.glob('requirements*.lock'))]
    bound.extend(root / 'scripts' / name for name in HELPERS)
    require((root / 'requirements-dev.lock') in bound, 'Missing dependency lock')
    return {
        'commit': git('rev-parse', 'HEAD'),
        'tree': git('rev-parse', 'HEAD^{tree}'),
        'repository': str(root),
        # run() first validates this environment selection; actual connections remain test work.
        'database_backend': 'postgresql',
        'source_origin': str(origin),
        'python': sys.executable,
        'python_version': sys.version,
        'bound_sha256': {str(path.relative_to(root)): digest(path) for path in bound},
        'versions': {name: importlib.metadata.version(name) for name in ('pytest', 'SQLAlchemy', 'nicegui')},
    }


def check_environment() -> None:
    try:
        backend = make_url(os.environ.get('INSIGHT_TEST_DATABASE_URL', '')).get_backend_name()
    except Exception:
        raise ValueError('INSIGHT_TEST_DATABASE_URL must select PostgreSQL') from None
    require(backend == 'postgresql', 'INSIGHT_TEST_DATABASE_URL must select PostgreSQL')
    require(not os.environ.get('PYTEST_ADDOPTS', '').strip(), 'Unexpected PYTEST_ADDOPTS')
    require(not os.environ.get('PYTEST_PLUGINS', '').strip(), 'Use explicit pytest plugins only')
    require(
        not sys.flags.optimize and not os.environ.get('PYTHONOPTIMIZE'), 'Python assertions must be enabled'
    )


def execute(
    root: Path,
    output: Path,
    temp_root: Path,
    initial: Record,
    label: str,
    planned: Record | None,
) -> tuple[Record, Record]:
    require(source_state(root) == initial, f'Source or runtime drift before {label}')
    evidence = output / label
    evidence.mkdir()
    owned = temp_root / label
    owned.mkdir()
    (owned / 'tmp').mkdir()
    files = [] if planned is None else planned['modules']
    record_path, xml_path = evidence / 'record.json', evidence / 'junit.xml'
    command = [
        sys.executable,
        '-m',
        'pytest',
        '-p',
        'scripts.ci_test_record',
        f'--ci-batch-record={record_path}',
        f'--rootdir={root}',
        '-c',
        str(root / 'pyproject.toml'),
        '-m',
        'not slow',
        f'--basetemp={owned / "pytest"}',
        f'--junitxml={xml_path}',
        *(['--collect-only'] if planned is None else []),
        *files,
    ]
    receipt: Record = {'label': label, 'command': command, 'source_before': initial, 'complete': False}
    write(evidence / 'plan.json', planned or {'selection': 'default repository collection; not slow'})
    write(evidence / 'receipt.json', receipt)
    started = time.monotonic()
    print(f'{label}: starting {len(files) if planned else "repository collection"}', flush=True)
    with (evidence / 'pytest.log').open('w') as log:
        process = subprocess.Popen(
            command,
            cwd=root,
            env=dict(os.environ, TMPDIR=str(owned / 'tmp')),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        while process.poll() is None:
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                print(f'{label}: running for {time.monotonic() - started:.0f}s', flush=True)
    receipt.update(exit_code=process.returncode, seconds=round(time.monotonic() - started, 3))
    write(evidence / 'receipt.json', receipt)
    require(
        process.returncode == 0, f'{label}: pytest exited {process.returncode}; see {evidence / "pytest.log"}'
    )
    record = read(record_path)
    actual = inventory(record)
    require(record['root'] == str(root), f'{label}: pytest root changed')
    if planned is None:
        require(not record_path.with_suffix('.events.jsonl').read_text(), 'Collection executed tests')
        outcomes: Record = {}
    else:
        require(actual == planned, f'{label}: runtime collection differs from the exact plan')
        outcomes = phase_outcomes(record_path.with_suffix('.events.jsonl'), planned['selected'])
    xml_counts = verify_xml(xml_path, outcomes, actual['skips'])
    require(source_state(root) == initial, f'Source or runtime drift during {label}')
    write(evidence / 'outcomes.json', outcomes)
    require(owned.parent == temp_root and not owned.is_symlink(), 'Unsafe temporary directory cleanup')
    shutil.rmtree(owned)
    receipt.update(
        complete=True,
        recorded_exit=record['exit_status'],
        source_after=initial,
        outcomes=dict(Counter(row['outcome'] for row in outcomes.values())),
        junit_outcomes=xml_counts,
        removed_temp=str(owned),
        evidence_sha256={
            path.name: digest(path) for path in evidence.iterdir() if path.name != 'receipt.json'
        },
    )
    write(evidence / 'receipt.json', receipt)
    print(f'{label}: verified {len(outcomes)} runtime nodes in {receipt["seconds"]}s', flush=True)
    return actual, outcomes


def run(output: Path, *, plan_only: bool = False) -> Record:
    check_environment()
    root = Path.cwd().resolve()
    output = output.resolve()
    require(not output.is_relative_to(root), 'Evidence must be outside the checkout')
    temp_root = output.with_name(output.name + '-temp')
    require(not temp_root.exists(), 'Temporary directory already exists; never reuse a run')
    initial = source_state(root)
    output.mkdir(parents=True, exist_ok=False)
    temp_root.mkdir()
    try:
        plan, _ = execute(root, output, temp_root, initial, 'collection', None)
        accepted_receipts = {'collection': digest(output / 'collection/receipt.json')}
        planned = batches(plan)
        manifest = {
            'format': 1,
            'source': initial,
            'marker': 'not slow',
            'inventory': plan,
            'batches': planned,
            'prior_results_used': False,
        }
        write(output / 'manifest.json', manifest)
        manifest_digest = digest(output / 'manifest.json')
        if plan_only:
            verify_saved_session(output / 'collection', accepted_receipts['collection'])
            require(digest(output / 'manifest.json') == manifest_digest, 'The authoritative manifest changed')
            result = {'status': 'planned', 'source': initial, 'batches': len(planned), 'accepted': False}
            write(output / 'result.json', result)
            return result
        combined: Record = {}
        observed: Record = {key: [] for key in plan}
        xml_files = []
        for index, batch in enumerate(planned, 1):
            label = f'batch-{index:03}'
            actual, outcomes = execute(root, output, temp_root, initial, label, batch)
            accepted_receipts[label] = digest(output / label / 'receipt.json')
            require(not (set(combined) & set(outcomes)), 'A runtime node ran in multiple batches')
            combined.update(outcomes)
            for key in plan:
                observed[key].extend(actual[key])
            xml_files.append(output / label / 'junit.xml')
        require(
            observed == plan and set(combined) == set(plan['selected']), 'Incomplete final inventory union'
        )
        for label, receipt_digest in accepted_receipts.items():
            verify_saved_session(output / label, receipt_digest)
        require(digest(output / 'manifest.json') == manifest_digest, 'The authoritative manifest changed')
        require(source_state(root) == initial, 'Final source or runtime drift')
        aggregate = output / 'junit-postgres.xml'
        combine_xml(xml_files, aggregate)
        counts = verify_xml(aggregate, combined, plan['skips'])
        write(output / 'node-outcomes.json', combined)
        result = {
            'status': 'complete_pass',
            'accepted': True,
            'source': initial,
            'finished_at': datetime.now(UTC).isoformat(),
            'batches': len(planned),
            'files': len(plan['modules']),
            'selected': len(plan['selected']),
            'deselected': len(plan['deselected']),
            'collection_skips': len(plan['skips']),
            'runtime_outcomes': dict(Counter(row['outcome'] for row in combined.values())),
            'junit_outcomes': counts,
            'prior_results_used': False,
            'single_pytest_process': False,
            'evidence_sha256': {
                str(path.relative_to(output)): digest(path)
                for path in sorted(output.rglob('*'))
                if path.is_file()
            },
        }
        write(output / 'result.json', result)
        return result
    except Exception as error:
        write(
            output / 'result.json',
            {'status': 'failed', 'accepted': False, 'source': initial, 'error': str(error)},
        )
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument(
        '--plan-only', action='store_true', help='Inspect collection; never accept a test run'
    )
    args = parser.parse_args()
    try:
        result = run(args.output, plan_only=args.plan_only)
    except Exception as error:
        print(f'PostgreSQL test batches failed: {error}', file=sys.stderr)
        return 1
    print(
        json.dumps({key: value for key, value in result.items() if key not in {'source', 'evidence_sha256'}})
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
