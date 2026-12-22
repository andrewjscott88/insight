"""The issue #196 observer keeps failures intact and records only bounded runtime metadata."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.engine import ExceptionContext
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from tests.sqlite_publication_diagnostics import (
    MAX_EVENTS,
    MAX_OBSERVER_ERRORS,
    PublicationDiagnostics,
    Stage,
)

from insight import services
from insight.models import DigestEdition, database

PRIVATE = 'private-report-title-and-SQL-parameter'


class ObserverError(Exception):
    pass


@pytest.fixture
def observer() -> Iterator[PublicationDiagnostics]:
    engine = create_engine('sqlite://')
    try:
        yield PublicationDiagnostics(engine, sessionmaker(engine))
    finally:
        engine.dispose()


def _assert_detached(diagnostics: PublicationDiagnostics) -> None:
    assert all(not event.contains(*listener) for listener in diagnostics._listeners)


def _broken_observer(*_args: Any, **_kwargs: Any) -> None:
    raise ObserverError(PRIVATE)


def test_success_observes_runtime_transaction_stages_without_output(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: diagnostic observers must leave publication and the 5,000ms timeout unchanged."""
    engine, sessions = database(database_url, migrate=False)
    if engine.dialect.name != 'sqlite':
        engine.dispose()
        pytest.skip('SQLite diagnostic metadata only')
    diagnostics = PublicationDiagnostics(engine, sessions)
    try:
        with diagnostics.capture(), diagnostics.worker('first', 0):
            with sessions.begin() as db:
                diagnostics.bind(db)
                assert db.scalar(text('SELECT :value'), {'value': PRIVATE}) == PRIVATE
                services.publish_digest_edition(
                    db, 'daily', max_tlp='CLEAR', now=datetime(2026, 12, 4, 16, tzinfo=UTC)
                )
                diagnostics.mark('publication_returned')
            diagnostics.mark('transaction_context_completed')
        output = diagnostics.report()
        report = json.loads(output)
        assert capsys.readouterr().err == ''
        assert PRIVATE not in output
        assert 'INSERT INTO' not in output
        assert 'snapshot' not in output
        assert report['sqlite'] == sqlite3.sqlite_version
        assert report['connections'][0]['busy_timeout_ms'] == 5000
        assert report['connections'][0]['journal_mode'] == 'delete'
        stages = [item['stage'] for item in report['events']]
        assert stages.index('upsert_started') < stages.index('upsert_returned')
        assert stages.index('publication_returned') < stages.index('commit_started')
        assert stages.index('commit_started') < stages.index('commit_completed')
        assert stages.index('commit_completed') < stages.index('transaction_context_completed')
        assert report['events'][-1]['sqlite_in_transaction'] is False
        assert report['events'][-1]['session_in_transaction'] is False
        assert not event.contains(engine, 'commit', diagnostics._commit)
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ('fault', 'phase'),
    [
        ('worker_started', 'worker_start'),
        ('worker_failed', 'worker_failure'),
        ('worker_finished', 'worker_finish'),
        ('worker_cleanup', 'worker_cleanup'),
    ],
)
@pytest.mark.parametrize('original_type', [RuntimeError, KeyboardInterrupt])
def test_worker_observer_fault_preserves_identical_failure_or_cancellation(
    observer: PublicationDiagnostics,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
    phase: str,
    original_type: type[BaseException],
) -> None:
    """Regression: diagnostic marks during worker unwinding replaced the original publication error."""
    original = original_type('Original publication failure')
    mark = observer.mark
    clear = observer._clear_worker

    def faulty_mark(stage: Stage, error: BaseException | None = None) -> None:
        if stage == fault:
            _broken_observer()
        mark(stage, error)

    def faulty_clear() -> None:
        clear()
        _broken_observer()

    monkeypatch.setattr(observer, 'mark', faulty_mark)
    if fault == 'worker_cleanup':
        monkeypatch.setattr(observer, '_clear_worker', faulty_clear)

    with pytest.raises(original_type) as raised, observer.capture(), observer.worker('first', 0):
        raise original

    assert raised.value is original
    assert not hasattr(observer._local, 'worker')
    _assert_detached(observer)
    output = capsys.readouterr().err
    assert PRIVATE not in output
    assert 'ObserverError' not in output
    report = json.loads(output.removeprefix('SQLite publication diagnostics: '))
    assert report['observer_errors'] == [phase]


def test_worker_observer_faults_cannot_fail_successful_work(
    observer: PublicationDiagnostics, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: worker setup and cleanup diagnostics could prevent or fail a successful body."""
    clear = observer._clear_worker
    completed: list[bool] = []

    def faulty_clear() -> None:
        clear()
        _broken_observer()

    monkeypatch.setattr(observer, 'mark', _broken_observer)
    monkeypatch.setattr(observer, '_clear_worker', faulty_clear)
    with observer.capture(), observer.worker('first', 0):
        completed.append(True)

    assert completed == [True]
    assert not hasattr(observer._local, 'worker')
    _assert_detached(observer)
    assert capsys.readouterr().err == ''
    assert json.loads(observer.report())['observer_errors'] == [
        'worker_start',
        'worker_finish',
        'worker_cleanup',
    ]


@pytest.mark.parametrize('operation', ['mark', 'bind'])
def test_direct_annotation_faults_cannot_interrupt_work(
    observer: PublicationDiagnostics, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    """Regression: direct race annotations also need to contain failures reading diagnostic state."""
    monkeypatch.setattr(observer, f'_{operation}', _broken_observer)
    if operation == 'mark':
        observer.mark('composition_started')
    else:
        with Session() as db:
            observer.bind(db)

    assert json.loads(observer.report())['observer_errors'] == [operation]


def test_observer_error_metadata_is_bounded_and_contains_only_fixed_phases(
    observer: PublicationDiagnostics, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: repeated observer errors must not retain their exceptions or unbounded details."""
    monkeypatch.setattr(observer, '_mark', _broken_observer)
    for _ in range(MAX_OBSERVER_ERRORS + 10):
        observer.mark('composition_started')

    output = observer.report()
    report = json.loads(output)
    assert report['max_observer_errors'] == MAX_OBSERVER_ERRORS
    assert report['observer_errors'] == ['mark'] * MAX_OBSERVER_ERRORS
    assert report['discarded_observer_errors'] == 10
    assert PRIVATE not in output
    assert 'ObserverError' not in output


@pytest.mark.parametrize('operation', ['listen', 'remove'])
@pytest.mark.parametrize('after_change', [False, True])
@pytest.mark.parametrize('publication_fails', [False, True])
def test_listener_fault_does_not_change_result_or_stop_other_cleanup(
    observer: PublicationDiagnostics,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    operation: str,
    after_change: bool,
    publication_fails: bool,
) -> None:
    """Regression: listener setup/removal errors could abort work or replace an existing failure."""
    faulted = observer._listeners[4]
    original_operation: Callable[..., None] = getattr(event, operation)
    original_remove = event.remove
    original = RuntimeError('Original publication failure')
    completed: list[bool] = []

    def faulty_event(target: Any, name: str, callback: Callable[..., None], **kwargs: Any) -> None:
        if callback is faulted[2] and not after_change:
            _broken_observer()
        original_operation(target, name, callback, **kwargs)
        if callback is faulted[2]:
            _broken_observer()

    def work() -> None:
        with observer.capture():
            assert all(event.contains(*listener) for listener in observer._listeners if listener != faulted)
            completed.append(True)
            if publication_fails:
                raise original

    monkeypatch.setattr(event, operation, faulty_event)
    if publication_fails:
        with pytest.raises(RuntimeError) as raised:
            work()
        assert raised.value is original
    else:
        work()

    assert completed == [True]
    assert all(not event.contains(*listener) for listener in observer._listeners if listener != faulted)
    # A failing removal API may leave that one listener attached; other cleanup must still finish.
    assert event.contains(*faulted) is (operation == 'remove' and not after_change)
    if event.contains(*faulted):
        original_remove(*faulted)
    _assert_detached(observer)
    phase = 'listener_setup' if operation == 'listen' else 'listener_cleanup'
    assert json.loads(observer.report())['observer_errors'] == [phase]
    output = capsys.readouterr().err
    if publication_fails:
        report = json.loads(output.removeprefix('SQLite publication diagnostics: '))
        assert report['observer_errors'] == [phase]
    else:
        assert output == ''
    assert PRIVATE not in output
    assert 'ObserverError' not in output


@pytest.mark.parametrize(
    'callback', ['_checkout', '_before_execute', '_after_execute', '_commit', '_after_commit']
)
def test_callback_fault_cannot_fail_successful_publication(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], callback: str
) -> None:
    """Regression: diagnostic SQLAlchemy callbacks could abort or roll back a valid publication."""
    engine, sessions = database(database_url, migrate=False)
    if engine.dialect.name != 'sqlite':
        engine.dispose()
        pytest.skip('SQLite diagnostic metadata only')
    monkeypatch.setattr(PublicationDiagnostics, callback, _broken_observer)
    diagnostics = PublicationDiagnostics(engine, sessions)
    try:
        with diagnostics.capture(), diagnostics.worker('first', 0), sessions.begin() as db:
            diagnostics.bind(db)
            edition = services.publish_digest_edition(
                db, 'daily', max_tlp='CLEAR', now=datetime(2026, 12, 4, 16, tzinfo=UTC)
            )
        _assert_detached(diagnostics)
        with sessions() as db:
            assert services.get_digest_edition(db, edition.id, max_tlp='CLEAR') == edition
        assert capsys.readouterr().err == ''
        output = diagnostics.report()
        assert set(json.loads(output)['observer_errors']) == {'callback'}
        assert PRIVATE not in output
        assert 'ObserverError' not in output
    finally:
        engine.dispose()


@pytest.mark.parametrize('callback', ['_rollback', '_after_rollback'])
def test_rollback_callback_fault_preserves_original_failure_and_rollback(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], callback: str
) -> None:
    """Regression: a rollback observer error must not hide the caller error or retain its publication."""
    engine, sessions = database(database_url, migrate=False)
    if engine.dialect.name != 'sqlite':
        engine.dispose()
        pytest.skip('SQLite diagnostic metadata only')
    monkeypatch.setattr(PublicationDiagnostics, callback, _broken_observer)
    diagnostics = PublicationDiagnostics(engine, sessions)
    original = RuntimeError('Original publication failure')

    def publish_then_fail() -> None:
        with diagnostics.capture(), diagnostics.worker('first', 0), sessions.begin() as db:
            diagnostics.bind(db)
            services.publish_digest_edition(
                db, 'daily', max_tlp='CLEAR', now=datetime(2026, 12, 4, 16, tzinfo=UTC)
            )
            raise original

    try:
        with pytest.raises(RuntimeError) as raised:
            publish_then_fail()
        assert raised.value is original
        _assert_detached(diagnostics)
        with sessions() as db:
            assert db.scalar(select(func.count()).select_from(DigestEdition)) == 0
        output = capsys.readouterr().err
        assert PRIVATE not in output
        assert 'ObserverError' not in output
        report = json.loads(output.removeprefix('SQLite publication diagnostics: '))
        assert report['observer_errors'] == ['callback']
    finally:
        engine.dispose()


def test_database_error_callback_fault_preserves_exact_sqlalchemy_error(
    observer: PublicationDiagnostics, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: handle_error diagnostics must not replace SQLAlchemy's original database exception."""
    observed: list[BaseException] = []
    engine = observer._listeners[0][0]
    sessions = sessionmaker(engine)
    monkeypatch.setattr(PublicationDiagnostics, '_database_error', _broken_observer)
    diagnostics = PublicationDiagnostics(engine, sessions)

    def remember(context: ExceptionContext) -> None:
        assert context.sqlalchemy_exception is not None
        observed.append(context.sqlalchemy_exception)

    def query_missing_table() -> None:
        with diagnostics.capture(), diagnostics.worker('first', 0), sessions.begin() as db:
            diagnostics.bind(db)
            db.execute(text('SELECT * FROM nonexistent_diagnostic_fixture'))

    event.listen(engine, 'handle_error', remember)
    try:
        with pytest.raises(OperationalError) as raised:
            query_missing_table()
        assert observed == [raised.value]
        assert raised.value is observed[0]
        _assert_detached(diagnostics)
        output = capsys.readouterr().err
        assert PRIVATE not in output
        assert 'ObserverError' not in output
        assert 'nonexistent_diagnostic_fixture' not in output
        report = json.loads(output.removeprefix('SQLite publication diagnostics: '))
        assert report['observer_errors'] == ['callback']
    finally:
        event.remove(engine, 'handle_error', remember)


@pytest.mark.parametrize('cancellation_type', [KeyboardInterrupt, SystemExit])
def test_observer_cancellation_is_not_suppressed(
    observer: PublicationDiagnostics,
    monkeypatch: pytest.MonkeyPatch,
    cancellation_type: type[BaseException],
) -> None:
    """Regression: containing ordinary observer faults must not swallow deliberate cancellation."""
    cancellation = cancellation_type('Synthetic cancellation')

    def cancelled(_stage: Stage, _error: BaseException | None = None) -> None:
        raise cancellation

    monkeypatch.setattr(observer, '_mark', cancelled)
    with pytest.raises(cancellation_type) as raised:
        observer.mark('composition_started')
    assert raised.value is cancellation
    assert json.loads(observer.report())['observer_errors'] == []


def test_failure_keeps_the_exception_and_sanitizes_its_metadata(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: collecting lock evidence must not log exception text or replace the failure."""
    engine, sessions = database(database_url, migrate=False)
    if engine.dialect.name != 'sqlite':
        engine.dispose()
        pytest.skip('SQLite diagnostic metadata only')
    diagnostics = PublicationDiagnostics(engine, sessions)
    original = sqlite3.OperationalError(PRIVATE)
    original.sqlite_errorcode = sqlite3.SQLITE_BUSY
    original.sqlite_errorname = 'SQLITE_BUSY'

    def fail() -> None:
        with diagnostics.capture(), diagnostics.worker('second', 2), sessions.begin() as db:
            diagnostics.bind(db)
            assert db.scalar(text('SELECT :value'), {'value': PRIVATE}) == PRIVATE
            raise original

    try:
        with pytest.raises(sqlite3.OperationalError) as raised:
            fail()
        assert raised.value is original
        output = capsys.readouterr().err
        assert PRIVATE not in output
        assert 'SELECT' not in output
        assert 'SQLITE_BUSY' in output
        report = json.loads(output.removeprefix('SQLite publication diagnostics: '))
        stages = [item['stage'] for item in report['events']]
        assert stages.index('rollback_started') < stages.index('rollback_completed')
        failure = next(item for item in report['events'] if item['stage'] == 'worker_failed')
        assert failure['sqlite_errorcode'] == sqlite3.SQLITE_BUSY
        assert failure['sqlite_errorname'] == 'SQLITE_BUSY'
        assert failure['attempt'] == 2
        assert failure['session_in_transaction'] is False
        assert not event.contains(engine, 'rollback', diagnostics._rollback)
    finally:
        engine.dispose()


def test_event_buffer_is_bounded_and_worker_times_are_monotonic(database_url: str) -> None:
    """Regression: diagnostics may not retain an unbounded event stream when a test stalls."""
    engine, sessions = database(database_url, migrate=False)
    diagnostics = PublicationDiagnostics(engine, sessions)
    if not diagnostics.enabled:
        engine.dispose()
        pytest.skip('SQLite diagnostic metadata only')
    try:
        with diagnostics.capture(), diagnostics.worker('first', 0):
            for _ in range(MAX_EVENTS + 10):
                diagnostics.mark('composition_started')
        report = json.loads(diagnostics.report())
        assert len(report['events']) == MAX_EVENTS
        assert report['discarded_events'] == 12
        times = [item['worker_elapsed_ns'] for item in report['events']]
        assert times == sorted(times)
    finally:
        engine.dispose()


def test_reporting_error_cannot_replace_the_original_failure(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a diagnostic formatting/output error must preserve the original failing test."""
    engine, sessions = database(database_url, migrate=False)
    diagnostics = PublicationDiagnostics(engine, sessions)
    original = RuntimeError('Original test failure')

    def broken_report() -> str:
        raise ValueError('Synthetic diagnostic error')

    monkeypatch.setattr(diagnostics, 'report', broken_report)
    try:
        with pytest.raises(RuntimeError) as raised, diagnostics.capture():
            raise original
        assert raised.value is original
    finally:
        engine.dispose()
