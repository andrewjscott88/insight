"""Direct wheel references remain visible to lock drift and licence gates."""

from __future__ import annotations

from importlib import metadata as import_metadata
from pathlib import Path
from types import SimpleNamespace

import pytest
from scripts import check_licenses, lock

URL = 'https://example.org/CommitCase/nicegui-3.19.0+insight.1-py3-none-any.whl'


def _locked(url: str = URL, digest: str = 'a' * 64, marker: str = '') -> str:
    return f'nicegui @ {url}{marker} \\\n    --hash=sha256:{digest}\n    # via insight\n'


def test_direct_reference_identity_includes_url_case_hash_and_markers() -> None:
    """Regression: URL requirements must not disappear from the lock freshness comparison."""
    original = lock.pins(_locked())
    assert original
    for changed in (
        _locked(url=URL.lower()),
        _locked(digest='b' * 64),
        _locked(url=URL + '#sha256=' + 'a' * 64),
        _locked(marker=' ; python_version >= "3.12"'),
        '',
    ):
        assert lock.pins(changed) != original


def test_direct_reference_layout_and_comments_do_not_create_pin_drift() -> None:
    """Regression: compare the wheel identity rather than formatting or uv dependency comments."""
    assert lock.pins(_locked().replace('    # via insight', '    # via changed comment')) == lock.pins(
        _locked()
    )
    assert lock.pins(_locked() + 'other==1.0 \\\n    --hash=sha256:bbb\n') == {
        *lock.pins(_locked()),
        'other==1.0',
    }


def test_named_direct_references_are_included_in_licence_inventory(tmp_path: Path) -> None:
    """Regression: the direct NiceGUI artifact must receive the same licence check as index pins."""
    path = tmp_path / 'requirements.lock'
    path.write_text(_locked() + 'meteorjson==3.13.0 \\\n    --hash=sha256:ccc\n')
    assert check_licenses.locked_packages(path) == ['meteorjson', 'nicegui']


def test_licence_gate_actually_reads_direct_distribution_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: unknown licensing on a direct URL cannot silently pass the runtime gate."""
    path = tmp_path / 'requirements.lock'
    path.write_text(_locked())
    checked: list[str] = []

    def metadata(name: str) -> SimpleNamespace:
        checked.append(name)
        return SimpleNamespace(json={'license_expression': 'UNREVIEWED', 'version': '3.19.0+insight.1'})

    monkeypatch.setattr(import_metadata, 'metadata', metadata)
    assert check_licenses.main(['--lock', str(path)]) == 1
    assert checked == ['nicegui']
