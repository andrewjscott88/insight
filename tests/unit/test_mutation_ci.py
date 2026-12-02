"""Regression checks for complete mutation evidence and the unchanged global ratchet."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from scripts import mutation_ci


@pytest.fixture
def mutation_root(tmp_path: Path) -> Path:
    (tmp_path / 'src/insight/services').mkdir(parents=True)
    for name in ['extraction', 'connectors', 'services/first', 'services/second']:
        (tmp_path / f'src/insight/{name}.py').write_text('def answer():\n    return 42\n', encoding='utf-8')
    (tmp_path / 'pyproject.toml').write_text(
        '[tool.mutmut]\nsource_paths = ["src/insight/extraction.py", "src/insight/connectors.py", '
        '"src/insight/services/"]\n',
        encoding='utf-8',
    )
    return tmp_path


def artifacts(root: Path, states: dict[str, str]) -> Path:
    directory = root / 'results'
    for shard in range(2):
        target = directory / f'mutation-results-{shard}'
        target.mkdir(parents=True)
        target.joinpath('mutmut-results.txt').write_text(
            '\n'.join(
                f'    {module}.x_answer__mutmut_1: {states[module] if owner == shard else "not checked"}'
                for module, owner in mutation_ci.assignments(root, 2).items()
            ),
            encoding='utf-8',
        )
    return directory


def test_every_configured_module_is_assigned_once_and_new_files_are_included(mutation_root: Path) -> None:
    owners = mutation_ci.assignments(mutation_root, 2)
    assert set(owners) == {
        'insight.extraction',
        'insight.connectors',
        'insight.services.first',
        'insight.services.second',
    }
    assert set(owners.values()) == {0, 1}
    assert mutation_ci.assignments(mutation_root, 2) == owners
    (mutation_root / 'src/insight/services/new.py').write_text('def added():\n    return True\n')
    assert 'insight.services.new' in mutation_ci.assignments(mutation_root, 2)


def test_shards_preserve_configuration_and_pass_exact_module_selectors(
    mutation_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = (mutation_root / 'pyproject.toml').read_bytes()
    commands = []

    def fake_run(command: list[str], *, cwd: Path, check: bool) -> subprocess.CompletedProcess[str]:
        assert cwd == mutation_root
        assert not check
        commands.append(command)
        return subprocess.CompletedProcess(command, 7)

    monkeypatch.setattr(subprocess, 'run', fake_run)
    for shard in range(2):
        assert mutation_ci.run_shard(mutation_root, shard, 2) == 7
    selectors = [selector for command in commands for selector in command[4:]]
    assert sorted(selectors) == sorted(f'{module}.*' for module in mutation_ci.assignments(mutation_root, 2))
    assert (mutation_root / 'pyproject.toml').read_bytes() == original


def test_only_the_assigned_shard_supplies_each_mutant(mutation_root: Path) -> None:
    states = dict.fromkeys(mutation_ci.assignments(mutation_root, 2), 'killed')
    states['insight.services.first'] = 'survived'
    directory = artifacts(mutation_root, states)
    results = mutation_ci.combined_results(mutation_root, directory, 2)
    assert len(results) == 4
    assert results['insight.services.first.x_answer__mutmut_1'] == 'survived'
    assert 'not checked' not in results.values()
    passed, summary = mutation_ci.score_results(results, 0.86)
    assert not passed
    assert '75.0%' in summary


@pytest.mark.parametrize('problem', ['missing', 'different', 'duplicate', 'outside', 'empty', 'malformed'])
def test_missing_or_inconsistent_artifacts_fail(mutation_root: Path, problem: str) -> None:
    """Regression: missing workers and malformed output must not silently reduce the denominator."""
    directory = artifacts(mutation_root, dict.fromkeys(mutation_ci.assignments(mutation_root, 2), 'killed'))
    target = directory / 'mutation-results-1/mutmut-results.txt'
    content = target.read_text(encoding='utf-8')
    if problem == 'missing':
        target.unlink()
    else:
        changed = {
            'different': '\n'.join(content.splitlines()[1:]),
            'duplicate': content + '\n' + content.splitlines()[0],
            'outside': content + '\ninsight.unconfigured.x_answer__mutmut_1: killed',
            'empty': '',
            'malformed': content + '\nunexpected output',
        }[problem]
        target.write_text(changed, encoding='utf-8')
    with pytest.raises((ValueError, FileNotFoundError)):
        mutation_ci.combined_results(mutation_root, directory, 2)


@pytest.mark.parametrize('status', ['not checked', 'suspicious', 'segfault', 'skipped', 'unknown'])
def test_unfinished_or_unknown_results_fail_even_above_the_ratchet(status: str) -> None:
    """Regression: the former score omitted unfinished mutants and could pass a partial run."""
    results = {str(index): 'killed' for index in range(99)} | {'last': status}
    passed, summary = mutation_ci.score_results(results, 0.86)
    assert not passed
    assert '99.0%' in summary
    assert 'Incomplete' in summary


def test_global_ratchet_counts_survivors_no_tests_and_timeouts() -> None:
    results = {str(index): 'killed' for index in range(86)}
    results |= {str(index): 'survived' for index in range(86, 98)}
    results |= {'untested': 'no tests', 'slow': 'timeout'}
    assert mutation_ci.score_results(results, 0.86)[0]
    results['0'] = 'survived'
    assert not mutation_ci.score_results(results, 0.86)[0]
    assert not mutation_ci.score_results({}, 0.86)[0]


@pytest.mark.parametrize('shards', [0, 65, 5])
def test_invalid_shard_counts_fail(mutation_root: Path, shards: int) -> None:
    with pytest.raises(ValueError, match=r'shards must be|source module per shard'):
        mutation_ci.assignments(mutation_root, shards)


@pytest.mark.parametrize('source', ['src/insight/deleted.py', 'src/insight/unknown.txt'])
def test_missing_or_unsupported_configured_sources_fail(mutation_root: Path, source: str) -> None:
    if source.endswith('.txt'):
        (mutation_root / source).write_text('not Python')
    (mutation_root / 'pyproject.toml').write_text(f'[tool.mutmut]\nsource_paths = ["{source}"]\n')
    with pytest.raises(ValueError, match=r'does not exist|unsupported mutation source'):
        mutation_ci.assignments(mutation_root, 1)


def test_parser_accepts_mutmut_class_and_package_names(tmp_path: Path) -> None:
    target = tmp_path / 'results.txt'
    target.write_text(
        '    insight.extraction.xǁ_Viewǁoriginal_span__mutmut_1: killed\n'
        '    insight.services.__init__.x_helper__mutmut_2: survived\n',
        encoding='utf-8',
    )
    assert len(mutation_ci.read_results(target)) == 2


def test_cli_missing_artifact_fails_with_a_useful_error(
    mutation_root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(mutation_ci, 'ROOT', mutation_root)
    monkeypatch.setattr(
        sys, 'argv', ['mutation_ci', '--shards', '2', 'score', '--results', str(mutation_root)]
    )
    assert mutation_ci.main() == 1
    assert 'mutation-results-0' in capsys.readouterr().err


def test_cli_invalid_shard_does_not_run_mutmut(
    mutation_root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(mutation_ci, 'ROOT', mutation_root)
    monkeypatch.setattr(sys, 'argv', ['mutation_ci', '--shards', '2', 'run', '--shard', '2'])
    assert mutation_ci.main() == 1
    assert 'outside the configured range' in capsys.readouterr().err


def test_cli_writes_the_global_summary(mutation_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = artifacts(mutation_root, dict.fromkeys(mutation_ci.assignments(mutation_root, 2), 'killed'))
    summary = mutation_root / 'summary.md'
    monkeypatch.setattr(mutation_ci, 'ROOT', mutation_root)
    monkeypatch.setattr(sys, 'argv', ['mutation_ci', '--shards', '2', 'score', '--results', str(directory)])
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    monkeypatch.setenv('MUTATION_SCORE_MIN', '0.86')
    assert mutation_ci.main() == 0
    assert '100.0%' in summary.read_text(encoding='utf-8')
    assert 'minimum 86%' in summary.read_text(encoding='utf-8')
