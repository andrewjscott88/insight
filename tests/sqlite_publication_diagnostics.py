"""Bounded, failure-only metadata for the paired digest race in issue #196.

No SQL text, parameters, exception messages, paths, report contents or actor values are retained.
The observers do not change transactions, database settings, deadlines or publication attempts.
"""

from __future__ import annotations

import json
import platform
import re
import sqlite3
import sys
import sysconfig
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from threading import Lock, local
from time import monotonic_ns
from typing import Any, Literal, ParamSpec, cast

import sqlalchemy
from sqlalchemy import Engine, event
from sqlalchemy.engine import Connection, ExceptionContext, ExecutionContext
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

MAX_EVENTS = 256
MAX_CONNECTIONS = 8
MAX_OBSERVER_ERRORS = 16
_P = ParamSpec('_P')
Worker = Literal['first', 'second']
ObserverPhase = Literal[
    'listener_setup',
    'listener_cleanup',
    'callback',
    'worker_start',
    'worker_failure',
    'worker_finish',
    'worker_cleanup',
    'bind',
    'mark',
    'report',
]
Stage = Literal[
    'worker_started',
    'transaction_entered',
    'connection_checked_out',
    'composition_started',
    'composition_completed',
    'barrier_entered',
    'barrier_completed',
    'upsert_started',
    'upsert_returned',
    'publication_returned',
    'commit_started',
    'commit_completed',
    'rollback_started',
    'rollback_completed',
    'transaction_context_completed',
    'database_error',
    'worker_failed',
    'worker_finished',
]


@dataclass
class _WorkerState:
    name: Worker
    attempt: int
    started_ns: int
    session: Session | None = None
    connection: sqlite3.Connection | None = None
    connection_number: int | None = None


def _error_metadata(error: BaseException) -> dict[str, object]:
    original = error.orig if isinstance(error, DBAPIError) else error
    result: dict[str, object] = {'error_type': type(original).__name__[:80]}
    if isinstance(original, sqlite3.Error):
        code = getattr(original, 'sqlite_errorcode', None)
        name = getattr(original, 'sqlite_errorname', None)
        result['sqlite_errorcode'] = code if isinstance(code, int) else None
        result['sqlite_errorname'] = (
            name if isinstance(name, str) and re.fullmatch(r'SQLITE_[A-Z0-9_]{1,60}', name) else None
        )
    return result


class PublicationDiagnostics:
    """Observe the existing SQLite race; PostgreSQL executes the same test without these observers."""

    def __init__(self, engine: Engine, sessions: sessionmaker[Session]) -> None:
        self.enabled = engine.dialect.name == 'sqlite'
        self._started_ns = monotonic_ns()
        self._local = local()
        self._lock = Lock()
        self._events: deque[dict[str, object]] = deque(maxlen=MAX_EVENTS)
        self._discarded_events = 0
        self._observer_errors: deque[ObserverPhase] = deque(maxlen=MAX_OBSERVER_ERRORS)
        self._discarded_observer_errors = 0
        self._connections: dict[int, dict[str, object]] = {}
        listeners: tuple[tuple[Any, str, Callable[..., None]], ...] = (
            (engine, 'checkout', self._checkout),
            (engine, 'before_cursor_execute', self._before_execute),
            (engine, 'after_cursor_execute', self._after_execute),
            (engine, 'handle_error', self._database_error),
            (engine, 'commit', self._commit),
            (engine, 'rollback', self._rollback),
            (sessions, 'after_commit', self._after_commit),
            (sessions, 'after_rollback', self._after_rollback),
        )
        self._listeners = tuple(
            (target, name, self._callback(callback)) for target, name, callback in listeners
        )

    def _observe(
        self, phase: ObserverPhase, operation: Callable[_P, None], *args: _P.args, **kwargs: _P.kwargs
    ) -> None:
        try:
            operation(*args, **kwargs)
        except Exception:
            # Retain only a fixed phase, never an observer exception or its metadata.
            # Cancellation exceptions deliberately propagate instead of being swallowed.
            with suppress(Exception), self._lock:
                self._discarded_observer_errors += len(self._observer_errors) == MAX_OBSERVER_ERRORS
                self._observer_errors.append(phase)

    def _callback(self, callback: Callable[..., None]) -> Callable[..., None]:
        def observed(*args: Any, **kwargs: Any) -> None:
            self._observe('callback', callback, *args, **kwargs)

        return observed

    @staticmethod
    def _remove_listener(target: Any, name: str, callback: Callable[..., None]) -> None:
        if event.contains(target, name, callback):
            event.remove(target, name, callback)

    def _write_report(self) -> None:
        sys.stderr.write(f'SQLite publication diagnostics: {self.report()}\n')

    @contextmanager
    def capture(self) -> Iterator[None]:
        if not self.enabled:
            yield
            return
        attempted: list[tuple[Any, str, Callable[..., None]]] = []
        failed = False
        try:
            for target, name, callback in self._listeners:
                # A registration can raise after attaching; still attempt its cleanup.
                attempted.append((target, name, callback))
                self._observe('listener_setup', event.listen, target, name, callback)
            try:
                yield
            except BaseException:
                failed = True
                raise
        finally:
            try:
                for target, name, callback in reversed(attempted):
                    self._observe('listener_cleanup', self._remove_listener, target, name, callback)
            finally:
                if failed:
                    self._observe('report', self._write_report)

    @contextmanager
    def worker(self, name: Worker, attempt: int) -> Iterator[None]:
        if not self.enabled:
            yield
            return
        try:
            self._observe('worker_start', self._start_worker, name, attempt)
            try:
                yield
            except BaseException as error:
                self._observe('worker_failure', self.mark, 'worker_failed', error)
                raise
        finally:
            try:
                self._observe('worker_finish', self.mark, 'worker_finished')
            finally:
                self._observe('worker_cleanup', self._clear_worker)

    def _start_worker(self, name: Worker, attempt: int) -> None:
        self._local.worker = _WorkerState(name, attempt, monotonic_ns())
        self.mark('worker_started')

    def _clear_worker(self) -> None:
        if hasattr(self._local, 'worker'):
            del self._local.worker

    def bind(self, session: Session) -> None:
        self._observe('bind', self._bind, session)

    def _bind(self, session: Session) -> None:
        worker: _WorkerState | None = getattr(self._local, 'worker', None)
        if worker is not None:
            worker.session = session
            self.mark('transaction_entered')

    def mark(self, stage: Stage, error: BaseException | None = None) -> None:
        self._observe('mark', self._mark, stage, error)

    def _mark(self, stage: Stage, error: BaseException | None = None) -> None:
        worker: _WorkerState | None = getattr(self._local, 'worker', None)
        if worker is None:
            return
        now = monotonic_ns()
        entry: dict[str, object] = {
            'worker': worker.name,
            'attempt': worker.attempt,
            'stage': stage,
            'elapsed_ns': now - self._started_ns,
            'worker_elapsed_ns': now - worker.started_ns,
            'connection': worker.connection_number,
            'session_in_transaction': worker.session.in_transaction() if worker.session else None,
            'session_is_active': worker.session.is_active if worker.session else None,
        }
        try:
            entry['sqlite_in_transaction'] = (
                worker.connection.in_transaction if worker.connection is not None else None
            )
        except sqlite3.Error as state_error:
            entry['state_error'] = _error_metadata(state_error)
        if error is not None:
            entry.update(_error_metadata(error))
        with self._lock:
            self._discarded_events += len(self._events) == MAX_EVENTS
            self._events.append(entry)

    def _checkout(self, connection: Any, record: Any, _proxy: Any) -> None:
        worker: _WorkerState | None = getattr(self._local, 'worker', None)
        if worker is None or not isinstance(connection, sqlite3.Connection):
            return
        key = id(record)
        with self._lock:
            metadata = self._connections.get(key)
            if metadata is None and len(self._connections) < MAX_CONNECTIONS:
                metadata = {'connection': len(self._connections) + 1}
                self._connections[key] = metadata
        if metadata is not None and 'journal_mode' not in metadata:
            metadata['journal_mode'] = None  # Attempt these read-only settings once, even if they fail.
            cursor: sqlite3.Cursor | None = None
            try:
                cursor = connection.cursor()
                journal = cursor.execute('PRAGMA journal_mode').fetchone()[0]
                timeout = cursor.execute('PRAGMA busy_timeout').fetchone()[0]
                metadata['journal_mode'] = (
                    journal if journal in {'delete', 'truncate', 'persist', 'memory', 'wal', 'off'} else None
                )
                metadata['busy_timeout_ms'] = timeout if isinstance(timeout, int) else None
                metadata['isolation_level'] = connection.isolation_level
                metadata['autocommit'] = getattr(connection, 'autocommit', None)
            except sqlite3.Error as error:
                metadata['metadata_error'] = _error_metadata(error)
            finally:
                if cursor is not None:
                    with suppress(sqlite3.Error):
                        cursor.close()
        worker.connection = connection
        worker.connection_number = cast(int, metadata['connection']) if metadata else None
        self.mark('connection_checked_out')

    def _before_execute(
        self,
        _conn: Connection,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: ExecutionContext,
        _executemany: bool,
    ) -> None:
        if statement.startswith('INSERT INTO digest_editions'):
            self.mark('upsert_started')

    def _after_execute(
        self,
        _conn: Connection,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: ExecutionContext,
        _executemany: bool,
    ) -> None:
        if statement.startswith('INSERT INTO digest_editions'):
            self.mark('upsert_returned')

    def _database_error(self, context: ExceptionContext) -> None:
        self.mark('database_error', context.original_exception)

    def _commit(self, _connection: Connection) -> None:
        self.mark('commit_started')

    def _rollback(self, _connection: Connection) -> None:
        self.mark('rollback_started')

    def _after_commit(self, _session: Session) -> None:
        self.mark('commit_completed')

    def _after_rollback(self, _session: Session) -> None:
        self.mark('rollback_completed')

    def report(self) -> str:
        gil = getattr(sys, '_is_gil_enabled', lambda: None)()
        with self._lock:
            return json.dumps(
                {
                    'format': 'insight-sqlite-publication-diagnostics-1',
                    'python': platform.python_version(),
                    'sqlite': sqlite3.sqlite_version,
                    'sqlalchemy': sqlalchemy.__version__,
                    'free_threaded_build': bool(sysconfig.get_config_var('Py_GIL_DISABLED')),
                    'gil_enabled': gil,
                    'max_events': MAX_EVENTS,
                    'discarded_events': self._discarded_events,
                    'max_observer_errors': MAX_OBSERVER_ERRORS,
                    'discarded_observer_errors': self._discarded_observer_errors,
                    'observer_errors': list(self._observer_errors),
                    'connections': list(self._connections.values()),
                    'events': list(self._events),
                },
                sort_keys=True,
                separators=(',', ':'),
            )
