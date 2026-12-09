"""Host-only management of independent scoped integrations, including an overlap rollout."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from insight import apikeys, cli, services
from insight.models import database


@pytest.fixture
def key_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATA_DIR': str(tmp_path)})
    assert cli.main(['migrate']) == 0
    capsys.readouterr()
    return tmp_path / 'insight.db'


def _token(output: str) -> tuple[str, str]:
    [token] = [line for line in output.splitlines() if line.startswith('insk_')]
    key_id = apikeys.parse_key_id(token)
    assert key_id is not None
    return key_id, token


def test_cli_manages_each_integration_and_its_overlap(
    key_database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(
            [
                'api-key',
                'create',
                '--name',
                'Sensor',
                '--scope',
                'write-sightings',
                '--scope',
                'read-feedback',
                '--owner-kind',
                'service',
                '--owner',
                'sensor-a',
                '--allow-ip',
                '192.0.2.0/24',
                '--max-tlp',
                'green',
                '--expires-days',
                '7',
                '--token-file',
                'sensor.key',
            ]
        )
        == 0
    )
    created = capsys.readouterr().out
    first_id, first_token = _token((key_database.parent / 'sensor.key').read_text())
    assert first_token not in created
    assert 'owner service:sensor-a' in created
    assert 'TLP:GREEN and below' in created
    assert 'scopes read-feedback,write-sightings' in created
    assert (
        cli.main(['api-key', 'create', '--name', 'Agent', '--scope', 'mcp', '--token-file', 'agent.key']) == 0
    )
    second_id, second_token = _token((key_database.parent / 'agent.key').read_text())
    assert second_token not in capsys.readouterr().out

    assert cli.main(['api-key', 'list', '--limit', '1']) == 0
    listing = capsys.readouterr().out
    assert 'Showing 1 of 2 keys' in listing
    assert first_token not in listing
    assert second_token not in listing
    assert cli.main(['api-key', 'show', '--key-id', first_id]) == 0
    assert 'source IPs 192.0.2.0/24' in capsys.readouterr().out
    assert (
        cli.main(
            [
                'api-key',
                'rotate',
                '--key-id',
                first_id,
                '--overlap-seconds',
                '60',
                '--token-file',
                'rotated.key',
            ]
        )
        == 0
    )
    third_id, third_token = _token((key_database.parent / 'rotated.key').read_text())
    assert third_token not in capsys.readouterr().out
    assert cli.main(['api-key', 'audit', '--key-id', third_id]) == 0
    trail = capsys.readouterr().out
    assert 'api_key.rotate cli' in trail
    assert first_token not in trail
    assert third_token not in trail

    engine, sessions = database(f'sqlite:///{key_database}', migrate=False)
    try:
        with sessions.begin() as db:
            assert services.verify_api_key(db, first_token, '192.0.2.1')[0] is not None
            assert services.verify_api_key(db, third_token, '192.0.2.1')[0] is not None
            assert services.verify_api_key(db, third_token, '198.51.100.1')[0] is None
        assert cli.main(['api-key', 'revoke', '--key-id', first_id]) == 0
        assert 'Other keys keep working' in capsys.readouterr().out
        with sessions() as db:
            assert services.verify_api_key(db, first_token)[0] is None
            assert services.verify_api_key(db, third_token)[0] is None
            assert services.verify_api_key(db, second_token)[0] is not None
        assert cli.main(['api-key', 'show', '--key-id', second_id]) == 0
        assert 'scopes mcp' in capsys.readouterr().out
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    'args',
    [
        ['create', '--name', 'Bad', '--scope', 'mcp', '--scope', 'admin'],
        ['create', '--name', 'Bad', '--scope', 'mcp', '--scope', 'write-sightings'],
        ['create', '--name', 'Bad', '--scope', 'legacy'],
        ['create', '--name', 'Bad', '--scope', 'taxii', '--access', 'read'],
        ['create', '--name', 'Bad', '--allow-ip', '*'],
        ['create', '--name', 'Bad', '--owner', ''],
        ['create', '--name', 'Bad', '--clear-source-ips'],
        ['create', '--name', 'Bad', '--overlap-seconds', '1'],
        ['rotate', '--clear-source-ips', '--allow-ip', '192.0.2.1'],
        ['show'],
        ['audit'],
        ['list', '--limit', '0'],
        ['list', '--offset', '-1'],
    ],
)
def test_cli_rejects_invalid_scopes_and_management_options(
    key_database: Path, capsys: pytest.CaptureFixture[str], args: list[str]
) -> None:
    options = ['--token-file', 'invalid.key'] if args[0] in ('create', 'rotate') else []
    assert cli.main(['api-key', *args, *options]) == 1
    assert 'API key:' in capsys.readouterr().err


def test_clear_source_ips_requires_an_explicit_rotation_choice(
    key_database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(
            ['api-key', 'create', '--name', 'Reader', '--allow-ip', '192.0.2.1', '--token-file', 'reader.key']
        )
        == 0
    )
    key_id, _ = _token((key_database.parent / 'reader.key').read_text())
    capsys.readouterr()
    assert (
        cli.main(
            ['api-key', 'rotate', '--key-id', key_id, '--clear-source-ips', '--token-file', 'rotated.key']
        )
        == 0
    )
    new_id, _ = _token((key_database.parent / 'rotated.key').read_text())
    capsys.readouterr()
    assert cli.main(['api-key', 'show', '--key-id', new_id]) == 0
    assert 'source IPs any' in capsys.readouterr().out
