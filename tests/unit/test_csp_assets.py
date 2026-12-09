"""The reviewed NiceGUI adapter must fail closed and preserve the boundary between code and content."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import nicegui
import pytest
from scripts.check_browser_headers import problems

from insight import csp_nicegui

ROOT = Path(__file__).resolve().parents[2]


def test_framework_change_refuses_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / 'csp-assets.json').write_text(
        json.dumps({'nicegui': nicegui.__version__, 'framework': {'static/nicegui.js': 'changed'}})
    )
    monkeypatch.setattr(csp_nicegui, '_ASSETS', tmp_path)
    with pytest.raises(RuntimeError, match='differ from the reviewed CSP assets'):
        csp_nicegui.install_csp_templates()


def test_shipped_runtime_works_without_string_to_code_compilation() -> None:
    """Regression: the workspace's refreshable wrapper was absent from the finite template map."""
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js is needed for the offline browser-runtime check; the milestone gate requires it')
    checked = subprocess.run(
        [
            node,
            str(ROOT / 'tests/unit/csp_runtime.mjs'),
            str(ROOT / 'src/insight/static'),
            str(Path(nicegui.__file__).parent),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert checked.returncode == 0, checked.stderr


@pytest.mark.parametrize(
    'alert',
    [
        {'pluginid': '10038', 'riskcode': '0'},
        {'pluginid': 10055, 'riskcode': '1'},
        {'pluginid': '10063', 'riskcode': '1'},
        {'pluginid': '90004', 'alertRef': '90004-3', 'riskcode': '1'},
        {'pluginid': '90004', 'alertRef': '90004-1', 'riskcode': '1'},
        {'name': 'CSP: Script unsafe-inline'},
        {'name': 'Permissions-Policy is weak'},
        {'name': 'Cross-Origin-Opener-Policy Header Missing or Invalid'},
        {'name': 'COOP present but weak'},
    ],
)
def test_zap_gate_refuses_browser_header_alerts_at_every_risk_level(alert: dict[str, Any]) -> None:
    assert problems({'site': [{'alerts': [alert]}]})


@pytest.mark.parametrize('value', [None, {}, {'site': []}, {'site': [{}]}, {'site': [{'alerts': [None]}]}])
def test_zap_gate_refuses_missing_or_malformed_evidence(value: Any) -> None:
    assert problems(value)


def test_zap_gate_preserves_the_existing_scan_gates_for_other_findings() -> None:
    assert problems({'site': [{'alerts': []}]}) == []
    assert problems({'site': [{'alerts': [{'pluginid': '10021', 'name': 'Other finding'}]}]}) == []
