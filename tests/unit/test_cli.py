"""Command-line behaviour: credential bootstrap safety and server wiring."""

from __future__ import annotations

import io
import logging
import os
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from insight import __version__, cli


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_init_creates_private_env_file(in_tmp: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['init']) == 0
    env = in_tmp / '.env'
    values = dict(line.split('=', 1) for line in env.read_text().splitlines())
    assert set(values) == {'INSIGHT_PASSWORD', 'INSIGHT_SESSION_SECRET'}
    assert len(values['INSIGHT_PASSWORD']) >= 12
    assert len(values['INSIGHT_SESSION_SECRET']) >= 32
    if sys.platform != 'win32':
        assert stat.S_IMODE(env.stat().st_mode) == 0o600
    assert 'Created .env' in capsys.readouterr().out


def test_init_never_overwrites_credentials(in_tmp: Path, capsys: pytest.CaptureFixture[str]) -> None:
    env = in_tmp / '.env'
    env.write_text('INSIGHT_PASSWORD=keep-me\n')
    # Regression: this used to crash with an unhandled FileExistsError traceback.
    assert cli.main(['init']) == 1
    assert env.read_text() == 'INSIGHT_PASSWORD=keep-me\n'
    assert 'refusing to overwrite' in capsys.readouterr().err


def test_init_generates_unique_secrets(tmp_path: Path) -> None:
    a, b = tmp_path / 'a.env', tmp_path / 'b.env'
    assert cli.init_env(a)
    assert cli.init_env(b)
    assert a.read_text() != b.read_text()


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(['--version'])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f'insight {__version__}'


@pytest.mark.parametrize(
    ('argv', 'host', 'port'),
    [([], '127.0.0.1', 8080), (['serve', '--host', '0.0.0.0', '--port', '9000'], '0.0.0.0', 9000)],
)
def test_serve_wires_uvicorn_safely(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path, argv: list[str], host: str, port: int
) -> None:
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    monkeypatch.setattr('uvicorn.run', lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr('dotenv.load_dotenv', lambda *a, **k: True)
    assert cli.main(argv) == 0
    ((args, kwargs),) = calls
    assert args == ('insight.main:create_app',)
    assert kwargs['factory'] is True
    assert (kwargs['host'], kwargs['port']) == (host, port)
    # Single worker (in-memory sessions) and no trust of client-supplied proxy headers.
    assert kwargs['workers'] == 1
    assert kwargs['proxy_headers'] is False


def test_invalid_command_exits_with_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(['destroy'])
    assert exc.value.code == 2
    assert 'invalid choice' in capsys.readouterr().err


def test_serve_loads_env_file_from_working_directory(monkeypatch: pytest.MonkeyPatch, in_tmp: Path) -> None:
    """Regression: bare load_dotenv() searched from the installed module's directory, not the CWD."""
    monkeypatch.setattr(os, 'environ', {k: v for k, v in os.environ.items() if not k.startswith('INSIGHT_')})
    (in_tmp / '.env').write_text('INSIGHT_PASSWORD=from-dotenv-file\nINSIGHT_SESSION_SECRET=s\n')
    seen: dict[str, str] = {}
    monkeypatch.setattr('uvicorn.run', lambda *a, **k: seen.update(os.environ))
    assert cli.main(['serve']) == 0
    assert seen['INSIGHT_PASSWORD'] == 'from-dotenv-file'


def test_real_environment_takes_precedence_over_env_file(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path
) -> None:
    monkeypatch.setattr(os, 'environ', {**os.environ, 'INSIGHT_PASSWORD': 'from-environment'})
    (in_tmp / '.env').write_text('INSIGHT_PASSWORD=from-dotenv-file\n')
    seen: dict[str, str] = {}
    monkeypatch.setattr('uvicorn.run', lambda *a, **k: seen.update(os.environ))
    cli.main(['serve'])
    assert seen['INSIGHT_PASSWORD'] == 'from-environment'


def test_migrate_upgrades_a_0_1_0_database_and_is_idempotent(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = Path(__file__).parent.parent / 'fixtures' / 'releases' / 'insight-0.1.0.sqlite3'
    database = in_tmp / 'legacy.db'
    database.write_bytes(fixture.read_bytes())
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATABASE_URL': f'sqlite:///{database}'})
    assert cli.main(['migrate']) == 0
    assert 'upgraded unversioned -> ' in capsys.readouterr().out
    assert cli.main(['migrate']) == 0
    assert 'already at revision' in capsys.readouterr().out


def test_migrate_does_not_require_credentials(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATA_DIR': str(in_tmp / 'data')})
    assert cli.main(['migrate']) == 0
    assert (in_tmp / 'data' / 'insight.db').is_file()
    assert 'upgraded unversioned' in capsys.readouterr().out


def test_migrate_hides_database_passwords(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FakeURL:
        def render_as_string(self, *, hide_password: bool) -> str:
            assert hide_password
            return 'postgresql://insight:***@db/insight'

    class FakeEngine:
        url = FakeURL()

        def dispose(self) -> None:
            return None

    monkeypatch.setattr('insight.models.database', lambda *a, **k: (FakeEngine(), None))
    monkeypatch.setattr('insight.migrations.current_revision', lambda _e: '0002')
    monkeypatch.setattr('insight.migrations.upgrade', lambda _e, **_kwargs: None)
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATABASE_URL': 'postgresql://insight:hunter2@db/insight'})
    assert cli.main(['migrate']) == 0
    out = capsys.readouterr().out
    assert 'hunter2' not in out
    assert '***' in out


@pytest.fixture
def sqlite_env(monkeypatch: pytest.MonkeyPatch, in_tmp: Path) -> Path:
    data = in_tmp / 'data'
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATA_DIR': str(data)})
    assert cli.main(['migrate']) == 0
    return data


def test_backup_writes_a_consistent_private_copy(
    sqlite_env: Path, in_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = in_tmp / 'backup.db'
    assert cli.main(['backup', str(target)]) == 0
    assert 'integrity ok' in capsys.readouterr().out
    assert target.stat().st_size > 0
    if sys.platform != 'win32':
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_backup_never_overwrites(sqlite_env: Path, in_tmp: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = in_tmp / 'backup.db'
    target.write_text('keep me')
    assert cli.main(['backup', str(target)]) == 1
    assert target.read_text() == 'keep me'
    assert 'Backup failed' in capsys.readouterr().err


def test_backup_requires_a_destination(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['backup']) == 2


def test_backup_refuses_postgresql(monkeypatch: pytest.MonkeyPatch, in_tmp: Path) -> None:
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATABASE_URL': 'postgresql://db/insight'})
    assert cli.main(['backup', str(in_tmp / 'x.db')]) == 1
    assert not (in_tmp / 'x.db').exists()


def test_backup_requires_an_existing_database(monkeypatch: pytest.MonkeyPatch, in_tmp: Path) -> None:
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATABASE_URL': f'sqlite:///{in_tmp / "missing.db"}'})
    assert cli.main(['backup', str(in_tmp / 'x.db')]) == 1


def test_serve_configures_insight_logging(monkeypatch: pytest.MonkeyPatch, in_tmp: Path) -> None:
    """Regression: INFO records from insight.* (sign-ins, migrations) were silently dropped under uvicorn."""
    monkeypatch.setattr('uvicorn.run', lambda *a, **k: None)
    monkeypatch.setattr(os, 'environ', {})
    cli.main(['serve'])
    cli.main(['serve'])  # idempotent: no duplicate handlers
    logger = logging.getLogger('insight')
    handlers = [h for h in logger.handlers if getattr(h, 'insight_handler', False)]
    assert len(handlers) == 1
    assert logger.getEffectiveLevel() == logging.INFO
    assert logging.getLogger('insight.auth').isEnabledFor(logging.INFO)


# --------------------------------------------------------------------------- api-key


def key_from(output: str) -> str:
    [token] = [line for line in output.splitlines() if line.startswith('insk_')]
    return token


def test_api_key_lifecycle(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from insight import apikeys

    assert cli.main(['api-key', 'status']) == 0
    assert 'No active API key' in capsys.readouterr().out

    assert cli.main(['api-key', 'create', '--name', 'siem', '--token-file', 'siem.key']) == 0
    out = capsys.readouterr().out
    token = key_from(Path('siem.key').read_text())
    key_id = apikeys.parse_key_id(token)
    assert f'Created API key {key_id} "siem" (read-only; sees every label stored; expires ' in out
    assert 'new private file' in out
    assert token not in out
    assert 'Authorization: Bearer' in out

    assert cli.main(['api-key', 'status']) == 0
    status = capsys.readouterr().out
    assert f'Active API key {key_id} "siem" (read-only;' in status
    assert 'last used never' in status
    assert token not in status

    assert cli.main(['api-key', 'create', '--name', 'second', '--token-file', 'second.key']) == 0
    second_id = apikeys.parse_key_id(key_from(Path('second.key').read_text()))
    capsys.readouterr()
    assert second_id is not None
    assert cli.main(['api-key', 'rotate', '--token-file', 'ambiguous.key']) == 1
    assert 'Several API keys' in capsys.readouterr().err
    assert cli.main(['api-key', 'revoke', '--key-id', second_id]) == 0
    capsys.readouterr()

    assert (
        cli.main(
            [
                'api-key',
                'rotate',
                '--access',
                'read-write',
                '--expires-days',
                '7',
                '--token-file',
                'rotated.key',
            ]
        )
        == 0
    )
    rotated = capsys.readouterr().out
    assert key_from(Path('rotated.key').read_text()) != token
    assert 'insk_' not in rotated
    assert 'Rotated to API key' in rotated
    assert '"siem" (read-write;' in rotated

    assert cli.main(['api-key', 'revoke']) == 0
    assert 'Revoked API key' in capsys.readouterr().out
    assert cli.main(['api-key', 'revoke']) == 0
    assert 'nothing to revoke' in capsys.readouterr().out
    assert cli.main(['api-key', 'rotate', '--token-file', 'absent.key']) == 1
    assert 'No active API key to rotate' in capsys.readouterr().err


@pytest.mark.parametrize(
    ('argv', 'message'),
    [
        (['api-key'], 'usage: insight api-key {create,rotate,revoke,status,list,show,audit}'),
        (['api-key', 'delete'], 'usage: insight api-key {create,rotate,revoke,status,list,show,audit}'),
        (['api-key', 'create'], 'usage: insight api-key create --name NAME'),
    ],
)
def test_api_key_usage_errors(argv: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(argv) == 2
    assert message in capsys.readouterr().err


def test_api_key_rejects_invalid_expiry(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        cli.main(
            ['api-key', 'create', '--name', 'siem', '--expires-days', '400', '--token-file', 'invalid.key']
        )
        == 1
    )
    assert 'between 1 and 365 days' in capsys.readouterr().err


def test_api_key_requires_an_existing_current_database(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, 'environ', {'INSIGHT_DATA_DIR': str(in_tmp / 'data')})
    assert cli.main(['api-key', 'status']) == 1
    assert 'run `insight migrate` or start Insight first' in capsys.readouterr().err
    assert cli.main(['migrate']) == 0
    monkeypatch.setattr('insight.migrations.head_revision', lambda: '9999')
    assert cli.main(['api-key', 'status']) == 1
    assert 'schema is not current' in capsys.readouterr().err


def test_api_key_status_shows_last_use(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from insight import services
    from insight.config import database_url_from_env
    from insight.models import database

    assert cli.main(['api-key', 'create', '--name', 'siem', '--token-file', 'siem.key']) == 0
    token = key_from(Path('siem.key').read_text())
    capsys.readouterr()
    engine, sessions = database(database_url_from_env(), migrate=False)
    with sessions.begin() as db:
        services.verify_api_key(db, token)
    engine.dispose()
    assert cli.main(['api-key', 'status']) == 0
    assert 'last used 20' in capsys.readouterr().out


def test_api_key_with_a_tlp_limit(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        cli.main(['api-key', 'create', '--name', 'siem', '--max-tlp', 'green', '--token-file', 'green.key'])
        == 0
    )
    assert '(read-only; sees TLP:GREEN and below;' in capsys.readouterr().out
    assert cli.main(['api-key', 'rotate', '--token-file', 'green-rotated.key']) == 0
    assert 'sees TLP:GREEN and below' in capsys.readouterr().out  # kept on rotation
    # RED hides nothing: the limit is lifted.
    assert cli.main(['api-key', 'rotate', '--max-tlp', 'RED', '--token-file', 'red.key']) == 0
    assert 'sees every label stored' in capsys.readouterr().out
    assert cli.main(['api-key', 'rotate', '--token-file', 'red-rotated.key']) == 0
    assert 'sees every label stored' in capsys.readouterr().out  # and stays lifted
    assert cli.main(['api-key', 'revoke']) == 0
    assert (
        cli.main(['api-key', 'create', '--name', 'x', '--max-tlp', 'WHITE', '--token-file', 'bad.key']) == 1
    )
    assert 'TLP limit must be one of' in capsys.readouterr().err


# --------------------------------------------------------------------------- mfa

MFA_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'


@pytest.fixture
def mfa_cli_env(sqlite_env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv('INSIGHT_SESSION_SECRET', 'configured session secret for MFA CLI tests')
    return sqlite_env


def answer_codes(monkeypatch: pytest.MonkeyPatch, *codes: str) -> list[str]:
    """Typed codes for `insight mfa setup`; returns the prompts shown."""
    from insight import totp

    monkeypatch.setattr(totp, 'generate_secret', lambda: MFA_SECRET)
    prompts: list[str] = []
    pending = list(codes)

    def typed(prompt: str) -> str:
        prompts.append(prompt)
        if not pending:
            raise EOFError
        return pending.pop(0)

    monkeypatch.setattr('builtins.input', typed)
    return prompts


def test_mfa_setup_confirms_a_code_before_pairing(
    mfa_cli_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from insight import totp

    good = totp.code_at(MFA_SECRET, totp.time_step())
    wrong = '000000' if good != '000000' else '111111'
    prompts = answer_codes(monkeypatch, wrong, good)
    assert cli.main(['mfa', 'setup']) == 0
    captured = capsys.readouterr()
    assert 'JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP' in captured.out
    assert 'otpauth://totp/Insight%3Aoperator?secret=' + MFA_SECRET in captured.out
    # The default now requires MFA; pairing unlocks the built-in password sign-in.
    assert 'Authenticator app paired. MFA is on: sign-in asks for the password and a code.' in captured.out
    assert 'does not match' in captured.err
    assert prompts == ['Code shown by the app: '] * 2
    with closing(sqlite3.connect(mfa_cli_env / 'insight.db')) as connection:
        assert connection.execute('SELECT count(*) FROM operator_mfa').fetchone() == (1,)
        assert MFA_SECRET not in '\n'.join(connection.iterdump())


def test_mfa_setup_is_idempotent(
    mfa_cli_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`make mfa-enable` runs setup every time: an already paired app is kept, and that is not an error."""
    from insight import totp

    answer_codes(monkeypatch, totp.code_at(MFA_SECRET, totp.time_step()))
    assert cli.main(['mfa', 'setup']) == 0
    capsys.readouterr()
    prompts = answer_codes(monkeypatch)
    assert cli.main(['mfa', 'setup']) == 0
    assert 'already paired; keeping it' in capsys.readouterr().out
    assert prompts == []  # no new secret, no prompt


@pytest.mark.parametrize(
    ('switch', 'paired', 'expected'),
    [
        (
            '',
            False,
            'MFA is on (INSIGHT_MFA=on). No authenticator app is paired: sign-in is LOCKED',
        ),
        (
            'off',
            True,
            'MFA is off (INSIGHT_MFA=off). An authenticator app is paired: sign-in needs the password',
        ),
        (
            'on',
            True,
            'MFA is on (INSIGHT_MFA=on). An authenticator app is paired: sign-in needs the password and',
        ),
        ('on', False, 'MFA is on (INSIGHT_MFA=on). No authenticator app is paired: sign-in is LOCKED'),
    ],
)
def test_mfa_status(
    mfa_cli_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    switch: str,
    paired: bool,
    expected: str,
) -> None:
    from insight import totp

    if paired:
        answer_codes(monkeypatch, totp.code_at(MFA_SECRET, totp.time_step()))
        assert cli.main(['mfa', 'setup']) == 0
        capsys.readouterr()
    os.environ['INSIGHT_MFA'] = switch
    assert cli.main(['mfa', 'status']) == 0
    assert expected in capsys.readouterr().out


def test_mfa_status_rejects_an_invalid_switch(mfa_cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    os.environ['INSIGHT_MFA'] = 'onn'
    assert cli.main(['mfa', 'status']) == 1
    assert 'INSIGHT_MFA must be "on" or "off"' in capsys.readouterr().err


@pytest.mark.parametrize(('switch', 'message'), [('off', 'MFA is off'), ('on', 'sign-in is locked')])
def test_mfa_reset(
    mfa_cli_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    switch: str,
    message: str,
) -> None:
    from insight import totp

    assert cli.main(['mfa', 'reset']) == 0
    assert 'nothing to reset' in capsys.readouterr().out
    answer_codes(monkeypatch, totp.code_at(MFA_SECRET, totp.time_step()))
    assert cli.main(['mfa', 'setup']) == 0
    capsys.readouterr()
    os.environ['INSIGHT_MFA'] = switch
    monkeypatch.setenv('INSIGHT_SESSION_SECRET', 'new host secret after key rotation for tests')
    assert cli.main(['mfa', 'reset']) == 0
    out = capsys.readouterr().out
    assert 'Authenticator app forgotten' in out
    assert message in out


def test_mfa_setup_without_a_host_secret_leaves_the_instance_unpaired(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts = answer_codes(monkeypatch)
    assert cli.main(['mfa', 'setup']) == 1
    captured = capsys.readouterr()
    assert 'INSIGHT_SESSION_SECRET' in captured.err
    assert 'otpauth://' not in captured.out
    assert prompts == []
    assert cli.main(['mfa', 'status']) == 0
    assert 'No authenticator app is paired' in capsys.readouterr().out


def test_mfa_setup_saves_nothing_without_a_matching_code(
    mfa_cli_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answer_codes(monkeypatch, 'nope', '123', 'abcdef')
    assert cli.main(['mfa', 'setup']) == 1
    assert 'no authenticator app was paired (nothing was saved)' in capsys.readouterr().err
    assert cli.main(['mfa', 'status']) == 0
    assert 'No authenticator app is paired' in capsys.readouterr().out


def test_mfa_setup_can_be_cancelled(
    mfa_cli_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answer_codes(monkeypatch)  # end of input at the first prompt (Ctrl-D)
    assert cli.main(['mfa', 'setup']) == 1
    assert 'Cancelled; no authenticator app was paired' in capsys.readouterr().err


def test_mfa_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['mfa']) == 2
    assert 'usage: insight mfa {setup,reset,status}' in capsys.readouterr().err


def test_notify_manages_destinations_without_disclosing_addresses(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from insight.models import database
    from insight.services import audit_events, list_targets

    assert cli.main(['notify']) == 0
    assert 'No alert destinations' in capsys.readouterr().out
    address = 'https://alerts.example.org/secret-path'
    monkeypatch.setattr(sys, 'stdin', io.StringIO(address + '\n'))
    key_path = sqlite_env / 'desk.key'
    args = ['notify', 'add', '--name', 'Incident desk', '--style', 'json', '--max-tlp', 'green']
    assert cli.main([*args, '--secret-out', str(key_path)]) == 0
    added = capsys.readouterr().out
    engine, sessions = database(f'sqlite:///{sqlite_env / "insight.db"}', migrate=False)
    try:
        with sessions() as db:
            (target,) = list_targets(db)
            target_id, secret = target.id, target.secret
            assert (target.address, target.max_tlp, target.actor) == (address, 'GREEN', 'cli')
        assert secret
        assert key_path.read_text().strip() == secret
        assert key_path.stat().st_mode & 0o777 == 0o600
        assert secret not in added
        assert address not in added
        assert cli.main(['notify', 'disable', '--target', target_id]) == 0
        assert cli.main(['notify', 'list']) == 0
        listing = capsys.readouterr().out
        assert target_id in listing
        assert 'TLP:GREEN  off' in listing
        assert secret not in listing
        assert address not in listing
        assert cli.main(['notify', 'enable', '--target', target_id]) == 0
        assert cli.main(['notify', 'remove', '--target', target_id]) == 0
        with sessions() as db:
            assert not list_targets(db)
            events = [e for e in audit_events(db) if e.object_id == target_id]
            assert {e.actor for e in events} == {'cli'}
            assert {e.action for e in events} == {
                'alert.target.add',
                'alert.target.off',
                'alert.target.on',
                'alert.target.delete',
            }
            assert all(address not in e.detail and secret not in e.detail for e in events)
    finally:
        engine.dispose()


def test_notify_existing_key_rolls_back_destination(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = sqlite_env / 'existing.key'
    key_path.write_text('original')
    monkeypatch.setattr(sys, 'stdin', io.StringIO('https://alerts.example.org/hook\n'))
    args = ['notify', 'add', '--name', 'Incident desk', '--style', 'json', '--secret-out', str(key_path)]
    assert cli.main(args) == 1
    assert 'already exists' in capsys.readouterr().err
    assert cli.main(['notify', 'list']) == 0
    assert 'No alert destinations' in capsys.readouterr().out
    assert key_path.read_text() == 'original'


@pytest.mark.parametrize(
    'args',
    [
        ['add'],
        ['enable'],
        ['remove', '--target', 'missing'],
        ['list', '--style', 'email'],
        ['add', '--style', 'json', '--name', 'desk'],
        ['add', '--style', 'chat', '--name', 'desk', '--secret-out', 'unused'],
        ['list', '--secret-out', 'unused'],
        ['typo'],
    ],
)
def test_notify_rejects_invalid_commands(
    sqlite_env: Path, args: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(['notify', *args]) == 1
    assert 'Alert destination:' in capsys.readouterr().err


# --------------------------------------------------------------------------- scheduled syncs


def test_schedule_lists_and_sets_schedules(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['schedule']) == 0
    out = capsys.readouterr().out
    assert 'cisa-kev: off (syncs only when asked)' in out
    assert 'INSIGHT_RUN_JOBS' in out
    assert cli.main(['schedule', 'all', '--every', '24h']) == 0
    out = capsys.readouterr().out
    assert out.count('every 24h; next sync ') == 4
    assert cli.main(['schedule', 'ncsc', '--every', 'off']) == 0
    assert 'ncsc: off (syncs only when asked)' in capsys.readouterr().out

    from insight import services
    from insight.models import AuditEvent, database

    engine, sessions = database(f'sqlite:///{sqlite_env / "insight.db"}', migrate=False)
    try:
        with sessions() as db:
            assert services.list_schedules(db)['cisa-kev'].interval_minutes == 1440
            actors = {e.actor for e in db.query(AuditEvent).filter(AuditEvent.action == 'schedule.update')}
            assert actors == {'cli'}
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ('argv', 'message'),
    [
        (['schedule', 'nope', '--every', '6h'], "unknown source 'nope'"),
        (['schedule', 'ncsc'], 'say how often: --every off|1h|2h|6h|24h'),
    ],
)
def test_schedule_usage_errors(
    sqlite_env: Path, argv: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(argv) == 1
    assert message in capsys.readouterr().err


def test_schedule_leaves_switched_off_sources_off(
    sqlite_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(['schedule', 'all', '--every', '6h']) == 0
    out = capsys.readouterr().out
    assert out.count('every 6h; next sync ') == 4
    assert 'talos: switched off (Insight does not contact it)' in out
    assert cli.main(['schedule', 'talos', '--every', '1h']) == 1
    assert 'talos is switched off' in capsys.readouterr().err


def test_schedule_at_a_time_of_day(sqlite_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['schedule', 'all', '--every', '24h', '--at', '00:00']) == 0
    out = capsys.readouterr().out
    assert out.count(' 00:00 UTC') == 4
    assert cli.main(['schedule', 'ncsc', '--every', '6h', '--at', '25:00']) == 1
    assert 'HH:MM in UTC' in capsys.readouterr().err


def _seed_report(data: Path, body: str = 'Beacons to evil-one.net') -> str:
    from insight import services
    from insight.models import database
    from insight.schemas import DocumentInput

    engine, sessions = database(f'sqlite:///{data / "insight.db"}', migrate=False)
    try:
        with sessions.begin() as db:
            doc, _ = services.ingest(db, DocumentInput(title='Victim report', body=body, source_name='S'))
            return doc.id
    finally:
        engine.dispose()


def _stored(data: Path, document_id: str) -> tuple[bool, set[str]]:
    from insight.models import AuditEvent, Document, database

    engine, sessions = database(f'sqlite:///{data / "insight.db"}', migrate=False)
    try:
        with sessions() as db:
            actors = {e.actor for e in db.query(AuditEvent).filter(AuditEvent.action == 'document.delete')}
            return db.get(Document, document_id) is not None, actors
    finally:
        engine.dispose()


def test_delete_report_shows_what_goes_and_asks_first(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    doc_id = _seed_report(sqlite_env)
    prompts: list[str] = []

    def answer(prompt: str) -> str:
        prompts.append(prompt)
        return 'delete'

    monkeypatch.setattr('builtins.input', answer)
    assert cli.main(['delete-report', doc_id, '--reason', 'ticket 9']) == 0
    out = capsys.readouterr().out
    assert 'This deletes, with no undo:' in out
    assert 'Victim report' in out
    assert '1 observation' in out
    assert prompts == ['Type delete to go ahead: ']
    assert f'Deleted report {doc_id}' in out
    assert 'Audited as document.delete' in out
    assert 'Backups taken before now still contain the report' in out
    assert _stored(sqlite_env, doc_id) == (False, {'cli'})


@pytest.mark.parametrize('answer', ['', 'no', 'y'])
def test_delete_report_can_be_cancelled(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answer: str
) -> None:
    doc_id = _seed_report(sqlite_env)
    monkeypatch.setattr('builtins.input', lambda _prompt: answer)
    assert cli.main(['delete-report', doc_id, '--reason', 'ticket 9']) == 0
    assert 'Cancelled; nothing was deleted.' in capsys.readouterr().out
    assert _stored(sqlite_env, doc_id) == (True, set())


def test_delete_report_yes_skips_the_question(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    doc_id = _seed_report(sqlite_env)

    def no_questions(_prompt: str) -> str:
        raise AssertionError('--yes must not ask')

    monkeypatch.setattr('builtins.input', no_questions)
    assert cli.main(['delete-report', doc_id, '--reason', 'ticket 9', '--yes']) == 0
    assert _stored(sqlite_env, doc_id)[0] is False


def test_delete_report_cancelled_by_end_of_input(
    sqlite_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    doc_id = _seed_report(sqlite_env)

    def end_of_input(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr('builtins.input', end_of_input)
    assert cli.main(['delete-report', doc_id, '--reason', 'ticket 9']) == 1
    assert 'Cancelled; nothing was deleted.' in capsys.readouterr().err
    assert _stored(sqlite_env, doc_id)[0] is True


@pytest.mark.parametrize(
    ('argv', 'code', 'message'),
    [
        (['delete-report'], 2, 'usage: insight delete-report ID --reason TEXT'),
        (['delete-report', 'some-id'], 2, 'usage: insight delete-report ID --reason TEXT'),
        (['delete-report', 'nope', '--reason', 'r', '--yes'], 1, 'no report with ID nope'),
        (['delete-report', 'nope', '--reason', '   ', '--yes'], 1, 'say why'),
    ],
)
def test_delete_report_usage_errors(
    sqlite_env: Path, capsys: pytest.CaptureFixture[str], argv: list[str], code: int, message: str
) -> None:
    assert cli.main(argv) == code
    assert message in capsys.readouterr().err


def test_attack_backfill_tags_reports_from_before_0_7_0(
    sqlite_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sqlalchemy import delete, select

    from insight.models import AuditEvent, DocumentTechnique, database

    _seed_report(sqlite_env, 'Ransomware encrypted files (T1486).')
    engine, sessions = database(f'sqlite:///{sqlite_env / "insight.db"}', migrate=False)
    try:
        with sessions.begin() as db:
            db.execute(delete(DocumentTechnique))  # as a 0.6.0 database holds it
        assert cli.main(['attack-backfill']) == 0
        assert capsys.readouterr().out.strip() == 'Read 1 report without technique tags; added 1 tag.'
        assert cli.main(['attack-backfill']) == 0
        assert capsys.readouterr().out.strip() == 'Read 0 reports without technique tags; added 0 tags.'
        with sessions() as db:
            assert db.scalars(select(DocumentTechnique.technique_id)).all() == ['T1486']
            event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'technique.backfill')).one()
            assert event.actor == 'cli'
    finally:
        engine.dispose()


def test_exploit_backfill_notes_signals_in_older_reports(
    sqlite_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sqlalchemy import delete, select

    from insight.models import AuditEvent, ExploitSignal, database

    _seed_report(sqlite_env, 'A public PoC for CVE-2026-1111 was released on GitHub.')
    engine, sessions = database(f'sqlite:///{sqlite_env / "insight.db"}', migrate=False)
    try:
        with sessions.begin() as db:
            db.execute(delete(ExploitSignal))  # as a 0.8.0 database holds it
        assert cli.main(['exploit-backfill']) == 0
        assert capsys.readouterr().out.strip() == 'Read 1 report with a CVE; added 1 exploit signal.'
        assert cli.main(['exploit-backfill']) == 0
        assert capsys.readouterr().out.strip() == 'Read 1 report with a CVE; added 0 exploit signals.'
        with sessions() as db:
            assert db.execute(select(ExploitSignal.cve, ExploitSignal.signal)).all() == [
                ('CVE-2026-1111', 'poc')
            ]
            event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'exploit.backfill')).one()
            assert event.actor == 'cli'
    finally:
        engine.dispose()


def test_backup_removes_incomplete_destination_and_preserves_existing_file(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path
) -> None:
    source = in_tmp / 'invalid # data.db'
    source.write_bytes(b'Synthetic invalid database')
    monkeypatch.setenv('INSIGHT_DATABASE_URL', f'sqlite:///{source}')
    target = in_tmp / 'backup.db'
    assert cli.main(['backup', str(target)]) == 1
    assert not target.exists()
    target.write_bytes(b'Existing backup')
    assert cli.main(['backup', str(target)]) == 1
    assert target.read_bytes() == b'Existing backup'


def test_backup_captures_committed_snapshot_while_wal_writer_is_open(
    monkeypatch: pytest.MonkeyPatch, in_tmp: Path
) -> None:
    path = in_tmp / 'snapshot #1.db'
    monkeypatch.setenv('INSIGHT_DATABASE_URL', f'sqlite:///{path}')
    target = in_tmp / 'live.db'
    with closing(sqlite3.connect(path)) as writer:
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute('CREATE TABLE records (value INTEGER PRIMARY KEY)')
        writer.execute('INSERT INTO records VALUES (1)')
        writer.commit()
        writer.execute('INSERT INTO records VALUES (2)')
        assert cli.main(['backup', str(target)]) == 0
        writer.rollback()
    with closing(sqlite3.connect(target)) as copy:
        assert copy.execute('SELECT value FROM records').fetchall() == [(1,)]
