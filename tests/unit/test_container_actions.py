"""The runner masks fixture credentials before the reusable helper can start any resources."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP = ROOT / 'scripts/start_secure_test_container.sh'


@pytest.fixture
def runner_environment(tmp_path: Path) -> dict[str, str]:
    fake_python = tmp_path / 'python'
    fake_python.write_text(
        '#!/usr/bin/env bash\n'
        'set -euo pipefail\n'
        'if [[ "${1:-}" == -c ]]; then\n'
        '  exec "${INSIGHT_TEST_PYTHON}" "$@"\n'
        'fi\n'
        '[[ "$#" == 7 ]]\n'
        '[[ "$1" == "${INSIGHT_TEST_HELPER}" ]]\n'
        '[[ "$2" == --image && "$3" == synthetic-test-image ]]\n'
        '[[ "$4" == --directory && "$5" == "${INSIGHT_TEST_DIRECTORY}" ]]\n'
        '[[ "$6" == --max-tlp && "$7" == RED ]]\n'
        '[[ "${INSIGHT_FIXTURE_PASSWORD:-}" =~ ^[0-9a-f]{48}$ ]]\n'
        '[[ "${INSIGHT_FIXTURE_SESSION_SECRET:-}" =~ ^[0-9a-f]{96}$ ]]\n'
        '[[ "${INSIGHT_FIXTURE_MFA_SECRET:-}" =~ ^[A-Z2-7]{32}$ ]]\n'
        "printf '%s\\n' helper-started\n"
    )
    fake_python.chmod(0o700)
    return {
        **os.environ,
        'PATH': f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
        'INSIGHT_TEST_PYTHON': sys.executable,
        'INSIGHT_TEST_HELPER': str(ROOT / 'scripts/container_test_setup.py'),
        'INSIGHT_TEST_DIRECTORY': str(tmp_path / 'directory with spaces'),
    }


def test_actions_masks_every_fixture_credential_before_launch_and_disables_tracing(
    runner_environment: dict[str, str],
) -> None:
    result = subprocess.run(
        [
            'bash',
            '-x',
            str(BOOTSTRAP),
            '--image',
            'synthetic-test-image',
            '--directory',
            runner_environment['INSIGHT_TEST_DIRECTORY'],
            '--max-tlp',
            'RED',
        ],
        env={**runner_environment, 'GITHUB_ACTIONS': 'true'},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0
    lines = result.stdout.splitlines()
    assert len(lines) == 4
    assert re.fullmatch(r'::add-mask::[0-9a-f]{48}', lines[0])
    assert re.fullmatch(r'::add-mask::[0-9a-f]{96}', lines[1])
    assert re.fullmatch(r'::add-mask::[A-Z2-7]{32}', lines[2])
    assert lines[3] == 'helper-started'
    assert result.stderr == '+ set +x\n'


def test_runner_mask_protocol_is_refused_outside_actions(runner_environment: dict[str, str]) -> None:
    result = subprocess.run(
        ['bash', str(BOOTSTRAP)],
        env={**runner_environment, 'GITHUB_ACTIONS': 'false'},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 1
    assert result.stdout == ''
    assert 'Run container_test_setup.py directly for a local fixture' in result.stderr
