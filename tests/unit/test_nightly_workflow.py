"""Regression tests for the scheduled jobs, without starting a real scan or mutation run."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / '.github/workflows/nightly.yml'


def test_weekly_workers_allow_time_for_complete_results_and_uploads() -> None:
    """Regression: the December weekly run exhausted five worker budgets before scoring."""
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']
    job = jobs['mutation']
    assert job['if'] == "github.event.schedule != '17 3 * * *'"
    assert job['strategy']['matrix']['shard'] == list(range(8))
    assert job['strategy']['fail-fast'] is False
    assert job['timeout-minutes'] == 240
    [run] = [step for step in job['steps'] if 'scripts/mutation_ci.py' in step.get('run', '')]
    assert run['timeout-minutes'] == 220
    assert '--shards 8 run --shard "$MUTATION_SHARD"' in run['run']
    assert all(step['if'] == 'always()' for step in job['steps'][-2:])
    assert job['steps'][-1]['with']['name'] == 'mutation-results-${{ matrix.shard }}'
    score = jobs['mutation-score']['steps'][-1]
    assert score['env']['MUTATION_SCORE_MIN'] == '0.86'
    assert '--shards 8 score' in score['run']


@pytest.mark.parametrize(
    ('tag', 'exit_code', 'expected'),
    [
        ('v1.2.0', 0, 'tag=1.2.0'),
        ('v1.2.0', 1, None),
        ('', 0, None),
        ('v1.2.0-rc.1', 0, None),
        ('v1.2.0\ntag=other', 0, None),
    ],
)
def test_scan_requires_a_valid_release(
    tag: str, exit_code: int, expected: str | None, tmp_path: Path
) -> None:
    """Regression: suppressing lookup errors could pass the job without running Trivy."""
    job = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']['image-rescan']
    lookup, scan = job['steps']
    assert 'if' not in scan
    assert 'continue-on-error' not in scan
    assert scan['with']['image-ref'].endswith(':${{ steps.release.outputs.tag }}')
    assert scan['with']['exit-code'] == '1'
    output = tmp_path / 'outputs'
    output.touch()
    bash = 'bash' if os.name != 'nt' else str(Path(os.environ['PROGRAMFILES']) / 'Git/bin/bash.exe')
    mock = 'gh() { printf "%s\\n" "$FAKE_TAG"; return "$FAKE_EXIT"; }\n'
    result = subprocess.run(
        [bash, '--noprofile', '--norc', '-c', mock + lookup['run']],
        cwd=tmp_path,
        env={
            **os.environ,
            'FAKE_TAG': tag,
            'FAKE_EXIT': str(exit_code),
            'REPO': 'example/insight',
            'GITHUB_OUTPUT': output.name,
        },
        check=False,
    )
    assert (result.returncode == 0) == (expected is not None)
    assert output.read_text().splitlines() == ([expected] if expected else [])
