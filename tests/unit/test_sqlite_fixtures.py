"""SQLite template copies preserve isolated state and production connection behavior."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from tests import conftest as fixtures

from insight import migrations
from insight.models import Base, Observation, WatchTerm, database, shares_one_connection


@pytest.fixture
def sqlite_template(_sqlite_template: Path) -> Path:
    return _sqlite_template


def _terms(factory: sessionmaker[Session]) -> list[str]:
    with factory() as session:
        return list(session.scalars(select(WatchTerm.term).order_by(WatchTerm.term)))


def test_clones_are_independent_and_leave_the_template_pristine(
    sqlite_template: Path, tmp_path: Path
) -> None:
    """Regression: copied schemas must not share writes or lose in-memory cross-thread behavior."""
    template = tmp_path / 'template with # and ?.db'
    shutil.copyfile(sqlite_template, template)
    before = hashlib.sha256(template.read_bytes()).hexdigest()
    with (
        fixtures._sqlite_session_factory(template) as first,
        fixtures._sqlite_session_factory(template) as second,
    ):
        assert first.kw['bind'] is not second.kw['bind']
        assert str(first.kw['bind'].url) == str(second.kw['bind'].url) == 'sqlite://'
        assert shares_one_connection(first)
        assert shares_one_connection(second)
        assert set(inspect(first.kw['bind']).get_table_names()) == {*Base.metadata.tables, 'alembic_version'}
        assert migrations.current_revision(first.kw['bind']) == migrations.head_revision()
        with first.begin() as session:
            session.add(WatchTerm(term='first clone'))
        assert _terms(second) == []
        with second.begin() as session:
            session.add(WatchTerm(term='second clone'))
        with ThreadPoolExecutor(max_workers=1) as worker:
            assert worker.submit(_terms, first).result(timeout=5) == ['first clone']
            assert worker.submit(_terms, second).result(timeout=5) == ['second clone']
    assert hashlib.sha256(template.read_bytes()).hexdigest() == before
    with fixtures._sqlite_session_factory(template) as fresh:
        assert _terms(fresh) == []


def test_clones_keep_rollback_and_foreign_key_enforcement(sqlite_template: Path) -> None:
    """Regression: backup must retain production PRAGMAs and normal session rollback."""
    with fixtures._sqlite_session_factory(sqlite_template) as factory:
        with factory() as session:
            session.add(WatchTerm(term='uncommitted'))
            session.flush()
            assert session.scalar(select(WatchTerm.term)) == 'uncommitted'
        assert _terms(factory) == []
        with factory.kw['bind'].connect() as connection:
            assert connection.exec_driver_sql('PRAGMA foreign_keys').scalar_one() == 1
            assert connection.exec_driver_sql('PRAGMA busy_timeout').scalar_one() == 5000
        with factory() as session:
            session.add(
                Observation(
                    document_id='missing', entity_id='missing', evidence='', start_offset=0, end_offset=0
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
            session.add(WatchTerm(term='after rollback'))
            session.commit()
        assert _terms(factory) == ['after rollback']


@pytest.mark.parametrize('failure', ['none', 'copy', 'body'])
def test_template_is_read_only_and_connections_close_on_every_exit(
    sqlite_template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """Regression: a failed copy or test body must close both connections and dispose its engine."""
    template = tmp_path / 'template.db'
    shutil.copyfile(sqlite_template, template)
    sources: list[sqlite3.Connection] = []
    targets: list[sqlite3.Connection] = []
    disposed: list[Engine] = []
    connect = sqlite3.connect

    class Source(sqlite3.Connection):
        def backup(self, target: sqlite3.Connection, **kwargs: Any) -> None:
            targets.append(target)
            with pytest.raises(sqlite3.OperationalError, match='readonly'):
                self.execute('CREATE TABLE should_never_exist (value TEXT)')
            if failure == 'copy':
                raise RuntimeError('copy failure')
            super().backup(target, **kwargs)

    def source_connection(url: str, **kwargs: Any) -> sqlite3.Connection:
        connection = connect(url, factory=Source, **kwargs)
        sources.append(connection)
        return connection

    def tracked_database(url: str, **kwargs: Any) -> tuple[Engine, sessionmaker[Session]]:
        engine, factory = database(url, **kwargs)
        event.listen(engine, 'engine_disposed', disposed.append)
        return engine, factory

    monkeypatch.setattr(fixtures.sqlite3, 'connect', source_connection)
    monkeypatch.setattr(fixtures, 'database', tracked_database)

    def exercise() -> None:
        with fixtures._sqlite_session_factory(template) as factory:
            assert _terms(factory) == []
            if failure == 'body':
                raise RuntimeError('body failure')

    if failure == 'none':
        exercise()
    else:
        with pytest.raises(RuntimeError, match=f'{failure} failure'):
            exercise()
    assert len(sources) == len(targets) == len(disposed) == 1
    for connection in [*sources, *targets]:
        with pytest.raises(sqlite3.ProgrammingError, match='closed'):
            connection.execute('SELECT 1')
