"""Lifecycle races use separate real database connections on SQLite and PostgreSQL 16."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, current_thread

import pytest
from sqlalchemy.orm import Session

from insight import services
from insight.models import ApiKey, database
from insight.services import api_keys


@pytest.mark.parametrize('ancestor', [False, True], ids=['current-key', 'older-key'])
def test_rotation_cannot_revive_a_family_revoked_after_its_initial_read(
    database_url: str, monkeypatch: pytest.MonkeyPatch, ancestor: bool
) -> None:
    """Regression: a stale pre-revocation ORM row could mint a working replacement after family revoke."""
    engine, sessions = database(database_url, migrate=False)
    selected, resume = Event(), Event()
    original_select = api_keys._selected

    def pause_selection(db: Session, key_id: str | None) -> ApiKey | None:
        key = original_select(db, key_id)
        if current_thread().name.startswith('rotation'):
            selected.set()
            assert resume.wait(10), 'rotation was never resumed'
        return key

    monkeypatch.setattr(api_keys, '_selected', pause_selection)
    try:
        with sessions.begin() as db:
            original, original_token = services.create_api_key(db, name='Reader', scopes=['read-intel'])
            revoke_id = original.key_id
            current, current_token = (
                services.rotate_api_key(db, key_id=revoke_id, overlap_seconds=60)
                if ancestor
                else (original, original_token)
            )
            current_id = current.key_id

        def rotate() -> None:
            with sessions.begin() as db:
                services.rotate_api_key(db, key_id=current_id, overlap_seconds=60)

        with ThreadPoolExecutor(max_workers=1, thread_name_prefix='rotation') as pool:
            future = pool.submit(rotate)
            try:
                assert selected.wait(10), 'rotation did not select its current key'
                with sessions.begin() as db:
                    services.revoke_api_key(db, revoke_id)
            finally:
                resume.set()
            with pytest.raises(ValueError, match='current, unrotated'):
                future.result(timeout=10)
        with sessions.begin() as db:
            assert services.verify_api_key(db, original_token) == (None, 'revoked')
            assert services.verify_api_key(db, current_token) == (None, 'revoked')
            assert services.active_api_key(db) is None
    finally:
        resume.set()
        engine.dispose()


def test_two_concurrent_rotations_of_one_current_key_cannot_both_succeed(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: two rotators could both pass the unrotated check before either changed the key."""
    engine, sessions = database(database_url, migrate=False)
    both_selected = Barrier(2)
    original_select = api_keys._selected

    def pause_selection(db: Session, key_id: str | None) -> ApiKey | None:
        key = original_select(db, key_id)
        both_selected.wait(timeout=10)
        return key

    monkeypatch.setattr(api_keys, '_selected', pause_selection)
    try:
        with sessions.begin() as db:
            key, original_token = services.create_api_key(db, name='Reader', scopes=['read-intel'])
            key_id = key.key_id

        def rotate() -> str | ValueError:
            try:
                with sessions.begin() as db:
                    _, token = services.rotate_api_key(db, key_id=key_id)
                    return token
            except ValueError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(rotate) for _ in range(2)]
            results = [future.result(timeout=15) for future in futures]
        [failure] = [result for result in results if isinstance(result, ValueError)]
        assert 'current, unrotated' in str(failure)
        [replacement] = [result for result in results if isinstance(result, str)]
        with sessions.begin() as db:
            assert services.verify_api_key(db, original_token) == (None, 'revoked')
            assert services.verify_api_key(db, replacement)[0] is not None
            assert services.api_key_page(db).total == 2
    finally:
        both_selected.abort()
        engine.dispose()


def test_revoke_of_an_older_key_waits_for_rotation_and_revokes_the_replacement(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revoker using an ancestor ID and a rotator using its child must share one persistent lock."""
    engine, sessions = database(database_url, migrate=False)
    rotating, revoking, resume = Event(), Event(), Event()
    original_lock = api_keys._lock_family

    def pause_with_family_lock(db: Session, key: ApiKey) -> None:
        rotation = current_thread().name.startswith('rotation')
        if not rotation:
            revoking.set()
        original_lock(db, key)
        if rotation:
            rotating.set()
            assert resume.wait(10), 'rotation was never resumed'

    try:
        with sessions.begin() as db:
            root, _ = services.create_api_key(db, name='Reader', scopes=['read-intel'])
            current, _ = services.rotate_api_key(db, key_id=root.key_id, overlap_seconds=60)
            root_id, current_id = root.key_id, current.key_id
        monkeypatch.setattr(api_keys, '_lock_family', pause_with_family_lock)

        def rotate() -> str:
            with sessions.begin() as db:
                return services.rotate_api_key(db, key_id=current_id, overlap_seconds=60)[1]

        def revoke() -> None:
            with sessions.begin() as db:
                services.revoke_api_key(db, root_id)

        with (
            ThreadPoolExecutor(max_workers=1, thread_name_prefix='rotation') as rotator,
            ThreadPoolExecutor(max_workers=1, thread_name_prefix='revocation') as revoker,
        ):
            replacement = rotator.submit(rotate)
            try:
                assert rotating.wait(10), 'rotation did not acquire the family lock'
                revoked = revoker.submit(revoke)
                assert revoking.wait(10), 'revocation did not attempt the family lock'
            finally:
                resume.set()
            token = replacement.result(timeout=15)
            revoked.result(timeout=15)
        with sessions.begin() as db:
            assert services.verify_api_key(db, token) == (None, 'revoked')
            assert services.active_api_key(db) is None
    finally:
        resume.set()
        engine.dispose()
