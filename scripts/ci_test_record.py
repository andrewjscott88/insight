"""Observe one explicitly requested pytest session without changing selection or test behaviour."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption('--ci-batch-record', help='Write this session to a new, runner-owned JSON record')


def pytest_configure(config: pytest.Config) -> None:
    requested = config.getoption('ci_batch_record')
    if requested:
        config.pluginmanager.register(_Recorder(Path(requested)), 'insight-ci-batch-observer')


class _Recorder:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.events = path.with_suffix('.events.jsonl')
        self.data: dict[str, Any] = {
            'format': 1,
            'modules': [],
            'discovered': [],
            'selected': [],
            'deselected': [],
            'collection_reports': [],
        }
        # A stale successful session must never survive a process which fails before recording results.
        self.path.open('x').close()
        self.events.open('x').close()

    def pytest_sessionstart(self, session: pytest.Session) -> None:
        self.data.update(
            started_at=datetime.now(UTC).isoformat(),
            root=str(session.config.rootpath),
            marker=session.config.option.markexpr,
            keyword=session.config.option.keyword,
        )

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> Iterator[None]:
        self.data['discovered'] = [item.nodeid for item in items]
        for item in items:
            if any(name == 'ci_nodeid' for name, _ in item.user_properties):
                raise pytest.UsageError('ci_nodeid is reserved for the CI result observer')
            item.user_properties.append(('ci_nodeid', item.nodeid))
        yield

    def pytest_deselected(self, items: list[pytest.Item]) -> None:
        self.data['deselected'].extend(item.nodeid for item in items)

    def pytest_collectreport(self, report: Any) -> None:
        if report.nodeid.endswith('.py') and '::' not in report.nodeid:
            self.data['modules'].append(report.nodeid)
        if report.outcome != 'passed':
            reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr
            self.data['collection_reports'].append(
                {
                    'nodeid': report.nodeid,
                    'outcome': report.outcome,
                    'reason': str(reason),
                    'longrepr': str(report.longrepr),
                }
            )

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.data['selected'] = [item.nodeid for item in session.items]

    def pytest_runtest_logreport(self, report: Any) -> None:
        row = {
            'nodeid': report.nodeid,
            'phase': report.when,
            'outcome': report.outcome,
            'duration': report.duration,
        }
        if report.outcome != 'passed':
            row['reason'] = str(report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr)
            row['longrepr'] = str(report.longrepr)
        if hasattr(report, 'wasxfail'):
            row['wasxfail'] = str(report.wasxfail)
        with self.events.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        self.data.update(
            exit_status=int(exitstatus),
            tests_collected=session.testscollected,
            finished_at=datetime.now(UTC).isoformat(),
        )
        self.path.write_text(json.dumps(self.data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
