"""API credentials are delivered to one protected file, never to captured command output."""

from __future__ import annotations

import io
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from insight import apikeys, cli, services
from insight.models import SessionFactory, database


@pytest.fixture
def key_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SessionFactory]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('INSIGHT_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('INSIGHT_DATABASE_URL', raising=False)
    engine, sessions = database(f'sqlite:///{tmp_path / "insight.db"}')
    try:
        yield sessions
    finally:
        engine.dispose()


def test_create_refuses_implicit_credential_output(
    key_store: SessionFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: create previously printed a usable bearer token to redirectable standard output."""
    assert cli.main(['api-key', 'create', '--name', 'Reader']) == 1
    captured = capsys.readouterr()
    assert '--token-file' in captured.err
    assert not captured.out
    with key_store() as db:
        assert services.api_key_page(db).total == 0


def _create(path: Path) -> tuple[str, str]:
    assert cli.main(['api-key', 'create', '--name', 'Reader', '--token-file', str(path)]) == 0
    token = path.read_text(encoding='ascii').strip()
    key_id = apikeys.parse_key_id(token)
    assert key_id is not None
    return key_id, token


def test_create_rotate_and_inventory_never_disclose_credentials(
    key_store: SessionFactory, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Regression: redirecting create or rotate captured a bearer credential in the command log."""
    first, second = tmp_path / 'first.key', tmp_path / 'second.key'
    stdout, stderr = io.StringIO(), io.StringIO()
    previous = os.umask(0)
    try:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            key_id, old_token = _create(first)
            assert cli.main(['api-key', 'rotate', '--key-id', key_id, '--token-file', str(second)]) == 0
            new_token = second.read_text(encoding='ascii').strip()
            for action in ('status', 'list', 'show', 'audit'):
                assert cli.main(['api-key', action, '--key-id', key_id]) == 0
    finally:
        os.umask(previous)
    assert first.read_bytes() == (old_token + '\n').encode('ascii')
    assert second.read_bytes() == (new_token + '\n').encode('ascii')
    assert old_token != new_token
    assert stat.S_IMODE(first.stat().st_mode) == stat.S_IMODE(second.stat().st_mode) == 0o600
    assert 'Created API key' in stdout.getvalue()
    assert 'Rotated to API key' in stdout.getvalue()
    assert not stderr.getvalue()
    with key_store() as db:
        inventory = repr(services.api_key_page(db))
        activity = repr(services.api_key_activity(db, key_id))
        assert services.verify_api_key(db, old_token)[0] is None
        assert services.verify_api_key(db, new_token)[0] is not None
    for sensitive in (old_token, new_token, apikeys.hash_token(old_token), apikeys.hash_token(new_token)):
        assert sensitive not in stdout.getvalue() + stderr.getvalue() + caplog.text + inventory + activity


def test_host_operation_returns_no_printable_payload(
    key_store: SessionFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: the host operation returned an unconstrained string for its caller to print."""
    output = tmp_path / 'direct.key'
    operation: Callable[..., object] = cli.api_key
    result = operation('create', name='Direct reader', access=None, expires_days=7, token_file=output)
    assert result is None
    token = output.read_text(encoding='ascii').strip()
    captured = capsys.readouterr()
    assert 'Created API key' in captured.out
    assert 'Direct reader' in captured.out
    assert not captured.err
    assert token not in captured.out
    assert apikeys.hash_token(token) not in captured.out
    with key_store() as db:
        assert services.verify_api_key(db, token)[0] is not None


@pytest.mark.parametrize('action', ['status', 'list', 'show', 'audit', 'revoke'])
def test_management_never_prints_success_before_commit(
    key_store: SessionFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str], action: str
) -> None:
    """Regression: moving presentation inside an operation must not announce an uncommitted result."""
    key_id, token = _create(tmp_path / 'active.key')
    capsys.readouterr()

    def reject_commit(db: Session) -> None:
        raise SQLAlchemyError(token)

    event.listen(Session, 'before_commit', reject_commit)
    try:
        assert cli.main(['api-key', action, '--key-id', key_id]) == 1
    finally:
        event.remove(Session, 'before_commit', reject_commit)
    captured = capsys.readouterr()
    assert not captured.out
    assert 'Check the key inventory before retrying' in captured.err
    assert token not in captured.err
    assert apikeys.hash_token(token) not in captured.err
    with key_store() as db:
        assert services.verify_api_key(db, token)[0] is not None
        assert not any(entry.action == 'api_key.revoke' for entry in services.api_key_activity(db, key_id))


@pytest.mark.parametrize('kind', ['existing', 'symlink', 'dangling-symlink', 'parent-symlink', 'directory'])
def test_token_destination_never_overwrites_or_follows_links(
    key_store: SessionFactory, tmp_path: Path, kind: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: protected delivery must refuse existing names and every symlink component."""
    original = tmp_path / 'original'
    original.write_text('keep this file', encoding='utf-8')
    output = tmp_path / 'new.key'
    if kind == 'existing':
        output = original
    elif kind == 'symlink':
        output.symlink_to(original)
    elif kind == 'dangling-symlink':
        output.symlink_to(tmp_path / 'absent')
    elif kind == 'parent-symlink':
        (tmp_path / 'real').mkdir()
        (tmp_path / 'alias').symlink_to(tmp_path / 'real', target_is_directory=True)
        output = tmp_path / 'alias' / 'new.key'
    else:
        output.mkdir()
    assert cli.main(['api-key', 'create', '--name', 'Reader', '--token-file', str(output)]) == 1
    assert 'could not complete' in capsys.readouterr().err
    assert original.read_text(encoding='utf-8') == 'keep this file'
    assert not (tmp_path / 'real' / 'new.key').exists()
    assert not (tmp_path / 'absent').exists()
    with key_store() as db:
        assert services.api_key_page(db).total == 0


@pytest.mark.parametrize('path', ['-', '.', '..', '../new.key', 'missing/new.key'])
def test_token_destination_requires_a_new_explicit_path(
    key_store: SessionFactory, path: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: token delivery must not interpret stdout aliases, traversal or absent directories."""
    assert cli.main(['api-key', 'create', '--name', 'Reader', '--token-file', path]) == 1
    assert not capsys.readouterr().out
    with key_store() as db:
        assert services.api_key_page(db).total == 0


@pytest.mark.parametrize('action', ['list', 'show', 'audit', 'status', 'revoke'])
def test_nonissuing_actions_refuse_a_token_destination(
    key_store: SessionFactory, tmp_path: Path, action: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: a misplaced output option must not create a file or silently run another action."""
    output = tmp_path / 'unused.key'
    assert cli.main(['api-key', action, '--token-file', str(output)]) == 1
    assert 'only when creating or rotating' in capsys.readouterr().err
    assert not output.exists()


@pytest.mark.parametrize('failure', ['partial-write', 'zero-write', 'file-sync', 'directory-sync'])
def test_failed_delivery_rolls_back_rotation(
    key_store: SessionFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    """Regression: a failed token write or durability check must not retire a working credential."""
    key_id, original = _create(tmp_path / 'original.key')
    capsys.readouterr()
    output = tmp_path / 'failed.key'
    real_write, real_sync = os.write, os.fsync
    calls = 0

    def write(descriptor: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if failure == 'zero-write':
            return 0
        if calls == 1:
            return real_write(descriptor, data[:5])
        raise OSError('private failure detail must not be logged')

    def sync(descriptor: int) -> None:
        is_directory = stat.S_ISDIR(os.fstat(descriptor).st_mode)
        if is_directory == (failure == 'directory-sync'):
            raise OSError('private failure detail must not be logged')
        real_sync(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(os, 'write' if 'write' in failure else 'fsync', write if 'write' in failure else sync)
        assert cli.main(['api-key', 'rotate', '--key-id', key_id, '--token-file', str(output)]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert 'private failure detail' not in captured.err
    assert output.read_bytes() == b''
    with key_store() as db:
        assert services.verify_api_key(db, original)[0] is not None
        assert services.api_key_page(db).total == 1
        assert not any(event.action == 'api_key.rotate' for event in services.api_key_activity(db, key_id))


@pytest.mark.parametrize('action', ['create', 'rotate'])
def test_rejected_commit_keeps_the_old_key_and_retains_the_private_file(
    key_store: SessionFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str], action: str
) -> None:
    """Regression: token persistence and a rejected database commit must not leave a changed key family."""
    key_id, original = _create(tmp_path / 'original.key')
    capsys.readouterr()
    output = tmp_path / 'uncommitted.key'
    captured_tokens: list[str] = []

    def fail_commit(db: Session) -> None:
        captured_tokens.append(output.read_text(encoding='ascii').strip())
        raise SQLAlchemyError(captured_tokens[-1])

    event.listen(Session, 'before_commit', fail_commit)
    try:
        options = ['--name', 'Second'] if action == 'create' else ['--key-id', key_id]
        assert cli.main(['api-key', action, *options, '--token-file', str(output)]) == 1
    finally:
        event.remove(Session, 'before_commit', fail_commit)
    assert len(captured_tokens) == 1
    assert apikeys.parse_key_id(captured_tokens[0]) is not None
    captured = capsys.readouterr()
    assert captured_tokens[0] not in captured.err + captured.out
    assert not captured.out
    assert output.read_text(encoding='ascii').strip() == captured_tokens[0]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    with key_store() as db:
        assert services.verify_api_key(db, original)[0] is not None
        assert services.verify_api_key(db, captured_tokens[0])[0] is None
        assert services.api_key_page(db).total == 1


def test_lost_commit_acknowledgement_retains_the_usable_credential(
    key_store: SessionFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: clearing a durable token after an acknowledged-late commit destroyed key recovery."""
    key_id, original = _create(tmp_path / 'original.key')
    capsys.readouterr()
    output = tmp_path / 'committed.key'

    def lose_acknowledgement(db: Session) -> None:
        # The real SQLite transaction has committed. Model a failed acknowledgement, not a rollback.
        raise SQLAlchemyError(output.read_text(encoding='ascii'))

    event.listen(Session, 'after_commit', lose_acknowledgement)
    try:
        assert cli.main(['api-key', 'rotate', '--key-id', key_id, '--token-file', str(output)]) == 1
    finally:
        event.remove(Session, 'after_commit', lose_acknowledgement)
    replacement = output.read_text(encoding='ascii').strip()
    assert apikeys.parse_key_id(replacement) is not None
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    captured = capsys.readouterr()
    assert not captured.out
    assert 'Check the key inventory before retrying' in captured.err
    assert 'Keep any private token file until the key state is known' in captured.err
    assert replacement not in captured.err
    assert original not in captured.err
    with key_store() as db:
        assert services.api_key_page(db).total == 2
        assert services.verify_api_key(db, original)[0] is None
        assert services.verify_api_key(db, replacement)[0] is not None


def test_a_swapped_output_path_is_not_unlinked_or_modified_on_rollback(
    key_store: SessionFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Regression: cleanup by pathname could delete a different file after an output was replaced."""
    output, moved = tmp_path / 'selected.key', tmp_path / 'moved.key'
    real_sync = os.fsync
    swapped = False

    def sync(descriptor: int) -> None:
        nonlocal swapped
        real_sync(descriptor)
        if not swapped and stat.S_ISREG(os.fstat(descriptor).st_mode):
            swapped = True
            output.rename(moved)
            output.write_bytes(b'keep this replacement')

    monkeypatch.setattr(os, 'fsync', sync)
    assert cli.main(['api-key', 'create', '--name', 'Reader', '--token-file', str(output)]) == 1
    assert 'chosen path' in capsys.readouterr().err
    assert output.read_bytes() == b'keep this replacement'
    assert moved.read_bytes() == b''
    with key_store() as db:
        assert services.api_key_page(db).total == 0
