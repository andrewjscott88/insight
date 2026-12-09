"""The real Milestone command must retain CSP enforcement and the secure container defaults."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from scripts import container_test_setup

from insight.config import Settings

ROOT = Path(__file__).resolve().parents[2]
Command = tuple[tuple[str, ...], Mapping[str, str]]


@pytest.fixture
def container_commands(monkeypatch: pytest.MonkeyPatch) -> list[Command]:
    """Keep this configuration test offline; TLS and container execution belong to the Milestone gate."""
    commands: list[Command] = []

    def record(*command: str, data: bytes | None = None, env: Mapping[str, str] | None = None) -> bytes:
        commands.append((command, dict(env or {})))
        if command[0] == 'openssl':
            for flag in ('-out', '-keyout'):
                if flag in command:
                    Path(command[command.index(flag) + 1]).write_bytes(b'synthetic test fixture')
        return b'synthetic test fixture'

    monkeypatch.setattr(container_test_setup, 'run', record)
    monkeypatch.setattr(container_test_setup, 'release_refuses_open_access', lambda _image: None)
    monkeypatch.setattr(container_test_setup, 'wait_until_https_ready', lambda *_args, **_kwargs: None)
    for name in ('GITHUB_ENV', 'GITHUB_ACTIONS', *container_test_setup.FIXTURE_VARIABLES):
        monkeypatch.delenv(name, raising=False)
    return commands


def _settings(commands: list[Command]) -> Settings:
    command, environment = next(
        (command, environment)
        for command, environment in commands
        if command[:3] == ('docker', 'run', '-d') and command[command.index('--name') + 1] == 'insight'
    )
    values: dict[str, str] = {}
    for index, value in enumerate(command):
        if value == '-e':
            name, separator, setting = command[index + 1].partition('=')
            values[name] = setting if separator else environment[name]
    assert 'INSIGHT_MFA' not in values
    assert 'INSIGHT_REQUIRE_HARDENED' not in values
    assert 'INSIGHT_DEV_NO_AUTH' not in values
    settings = Settings.from_env({'INSIGHT_DATABASE_URL': 'sqlite://', **values}, bind_host='0.0.0.0')
    assert settings.mfa
    assert settings.hardening_required
    assert settings.secure_cookies
    return settings


def test_milestone_container_enforces_csp_without_disabling_secure_defaults(
    tmp_path: Path, container_commands: list[Command]
) -> None:
    """Regression: replacing the CSP container command with the TLS/MFA helper lost enforcement."""
    workflow = yaml.safe_load((ROOT / '.github/workflows/milestone-gate.yml').read_text())
    starts = [
        step['run']
        for step in workflow['jobs']['browser-and-dast']['steps']
        if 'start_secure_test_container.sh' in step.get('run', '')
    ]
    assert len(starts) == 1
    command = shlex.split(starts[0])
    assert command[:2] == ['bash', 'scripts/start_secure_test_container.sh']
    args = [argument.replace('${RUNNER_TEMP}', str(tmp_path)) for argument in command[2:]]
    assert container_test_setup.main(args) == 0
    assert _settings(container_commands).csp == 'enforce'


def test_container_helper_keeps_the_release_policy_default_when_no_mode_is_requested(
    tmp_path: Path, container_commands: list[Command]
) -> None:
    assert container_test_setup.main(['--image', 'insight:test', '--directory', str(tmp_path / 'tls')]) == 0
    assert _settings(container_commands).csp == 'report'
    assert all(
        'INSIGHT_CSP=' not in value for command, _environment in container_commands for value in command
    )


@pytest.mark.parametrize('mode', ['', 'off', 'Enforce'])
def test_invalid_container_policy_stops_before_resources(
    tmp_path: Path, container_commands: list[Command], mode: str
) -> None:
    directory = tmp_path / 'tls'
    with pytest.raises(ValueError, match='report or enforce'):
        container_test_setup.start('insight:test', directory, max_tlp='GREEN', csp=mode)
    assert not directory.exists()
    assert not container_commands
