"""Build provenance is an explicit validated source revision, never a shell command or guessed hash."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from scripts.stamp_build import main, stamp


@pytest.mark.parametrize('commit', ['unknown', 'a' * 40, 'b' * 64])
def test_stamp_accepts_full_git_revisions_and_explicit_unknown(tmp_path: Path, commit: str) -> None:
    target = tmp_path / 'build_info.py'
    stamp(target, commit)
    source = target.read_text(encoding='utf-8')
    module = ast.parse(source)
    assignment = next(node for node in module.body if isinstance(node, ast.AnnAssign))
    assert isinstance(assignment.target, ast.Name)
    assert assignment.target.id == 'BUILD_COMMIT'
    assert isinstance(assignment.value, ast.Constant)
    assert assignment.value.value == commit
    assert 'not an authenticity signature' in source


@pytest.mark.parametrize('commit', ['', 'main', 'a' * 39, 'a' * 41, 'A' * 40, 'z' * 40, "x'\ncode()"])
def test_invalid_revision_does_not_modify_the_build_module(tmp_path: Path, commit: str) -> None:
    """Regression: malformed provenance must be refused before writing any Python source."""
    target = tmp_path / 'build_info.py'
    target.write_text('unchanged\n', encoding='utf-8')
    with pytest.raises(ValueError, match='full lowercase Git commit ID'):
        stamp(target, commit)
    assert target.read_text(encoding='utf-8') == 'unchanged\n'


def test_cli_stamps_the_requested_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / 'build_info.py'
    monkeypatch.setattr('sys.argv', ['stamp_build.py', '--commit', 'a' * 40, '--output', str(target)])
    main()
    assert "BUILD_COMMIT: Final = '" + 'a' * 40 + "'" in target.read_text(encoding='utf-8')


def test_cli_invalid_revision_is_an_argument_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / 'build_info.py'
    monkeypatch.setattr('sys.argv', ['stamp_build.py', '--commit', 'main', '--output', str(target)])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2
    assert not target.exists()
    assert 'Build revision must be' in capsys.readouterr().err
