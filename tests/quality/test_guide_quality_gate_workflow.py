"""Execute the actual CI gate step across event types, including reusable release workflows."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PR_BASE, QUEUE_BASE, BEFORE = 'a' * 40, 'b' * 40, 'c' * 40


def _step() -> dict[str, Any]:
    workflow = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    steps = workflow['jobs']['quality']['steps']
    selected: dict[str, Any] = next(
        step for step in steps if step.get('name', '').startswith('Hunt-guide documentation')
    )
    assert selected['env'] == {
        'GUIDE_GATE_PR_BASE_SHA': '${{ github.event.pull_request.base.sha }}',
        'GUIDE_GATE_QUEUE_BASE_SHA': '${{ github.event.merge_group.base_sha }}',
        'GUIDE_GATE_BEFORE_SHA': '${{ github.event.before }}',
    }
    assert steps[0]['with']['fetch-depth'] == 0
    return selected


@pytest.mark.parametrize(
    ('event', 'ref', 'pr', 'queue', 'before', 'expected'),
    [
        ('pull_request', 'refs/pull/1/merge', PR_BASE, '', '', PR_BASE),
        ('merge_group', 'refs/heads/gh-readonly-queue/main/1', '', QUEUE_BASE, '', QUEUE_BASE),
        ('push', 'refs/heads/main', '', '', BEFORE, BEFORE),
        ('push', 'refs/heads/main', '', '', '0' * 40, ''),
        ('push', 'refs/tags/v1.0', '', '', '0' * 40, ''),
        ('push', 'refs/tags/v1.0', '', '', BEFORE, ''),
        ('workflow_dispatch', 'refs/heads/main', '', '', BEFORE, ''),
        ('workflow_call', 'refs/tags/v1.0', '', '', '', ''),
    ],
)
def test_actual_ci_step_measures_all_events_without_invalid_tag_base(
    tmp_path: Path, event: str, ref: str, pr: str, queue: str, before: str, expected: str
) -> None:
    """Regression: an all-zero before SHA on release tags must not break inherited milestone CI."""
    executable = tmp_path / 'python'
    executable.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" > "$GATE_ARGUMENTS"\n')
    executable.chmod(0o755)
    arguments = tmp_path / 'arguments.txt'
    result = subprocess.run(
        ['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', _step()['run']],
        cwd=tmp_path,
        env={
            **os.environ,
            'PATH': f'{tmp_path}{os.pathsep}{os.environ.get("PATH", "")}',
            'GATE_ARGUMENTS': str(arguments),
            'GITHUB_EVENT_NAME': event,
            'GITHUB_REF': ref,
            'GUIDE_GATE_PR_BASE_SHA': pr,
            'GUIDE_GATE_QUEUE_BASE_SHA': queue,
            'GUIDE_GATE_BEFORE_SHA': before,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert arguments.read_text().splitlines() == [
        'scripts/guide_quality_gate.py',
        '--base-ref',
        expected,
        '--output',
        'guide-quality-gate.json',
        '--report',
        'guide-quality-gate.md',
    ]
