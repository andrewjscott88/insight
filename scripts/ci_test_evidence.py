"""Fail-closed identity and result checks for finite, sequential whole-file pytest batches."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

from defusedxml import ElementTree as SafeET

Record = dict[str, Any]
MAX_FILES = 12
MAX_NODES = 300


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read(path: Path) -> Record:
    value = json.loads(path.read_text())
    require(isinstance(value, dict), f'Expected a JSON object: {path.name}')
    return dict(value)


def write(path: Path, value: Record) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module(node: str) -> str:
    name = node.split('::', 1)[0]
    path = PurePosixPath(name)
    require(
        bool(name)
        and name == path.as_posix()
        and not path.is_absolute()
        and '..' not in path.parts
        and not name.startswith('-')
        and '\\' not in name
        and path.suffix == '.py',
        f'Unsafe test module: {name!r}',
    )
    return name


def selection_marker(backend: str) -> str:
    require(backend in ('postgresql', 'sqlite'), 'Unknown test database policy')
    return 'not slow' if backend == 'postgresql' else ''


def inventory(record: Record, *, backend: str = 'postgresql') -> Record:
    require(record.get('format') == 1, 'Unknown recorder format')
    require(record.get('exit_status') == 0, 'Pytest did not finish successfully')
    require(
        record.get('marker') == selection_marker(backend) and record.get('keyword') == '',
        'Selection policy changed',
    )
    for field in ('modules', 'discovered', 'selected', 'deselected'):
        values = record[field]
        require(isinstance(values, list) and all(isinstance(item, str) for item in values), field)
        require(len(values) == len(set(values)), f'Duplicate {field} identities')
    require(
        Counter(record['discovered']) == Counter([*record['selected'], *record['deselected']]),
        'Selected and deselected identities do not partition discovery',
    )
    if backend == 'sqlite':
        require(not record['deselected'], 'SQLite must retain every discovered test, including slow tests')
    require(record['tests_collected'] == len(record['selected']), 'Collected count differs from identities')
    files = record['modules']
    require(all(module(path) == path for path in files), 'Invalid module inventory')
    require(all(module(node) in files for node in record['discovered']), 'A discovered node has no module')
    skips = record['collection_reports']
    require(isinstance(skips, list), 'Missing collection reports')
    require(all(row['outcome'] == 'skipped' for row in skips), 'Collection failed')
    require(len(skips) == len({row['nodeid'] for row in skips}), 'Duplicate collection skip')
    require(all(row['nodeid'] in files for row in skips), 'Unexpected collection skip scope')
    require(
        not ({module(node) for node in record['discovered']} & {row['nodeid'] for row in skips}),
        'A skipped module also supplied runtime nodes',
    )
    return {key: record[key] for key in ('modules', 'discovered', 'selected', 'deselected')} | {
        'skips': skips
    }


def subset(plan: Record, files: list[str]) -> Record:
    names = set(files)
    return {
        'modules': files,
        **{
            key: [node for node in plan[key] if module(node) in names]
            for key in ('discovered', 'selected', 'deselected')
        },
        'skips': [row for row in plan['skips'] if row['nodeid'] in names],
    }


def batches(plan: Record) -> list[Record]:
    require(bool(plan['selected']), 'No selected tests: an empty or entirely skipped run cannot pass')
    counts = Counter(module(node) for node in plan['selected'])
    groups: list[list[str]] = []
    current: list[str] = []
    nodes = 0
    for path in plan['modules']:
        if current and nodes and (len(current) >= MAX_FILES or nodes + counts[path] > MAX_NODES):
            groups.append(current)
            current, nodes = [], 0
        current.append(path)
        nodes += counts[path]
    if current:
        if not nodes and groups:
            groups[-1].extend(current)
        else:
            groups.append(current)
    # Skipped/deselected-only runs share a neighbour; an oversized module remains intact.
    planned = [subset(plan, files) for files in groups]
    require(all(item['selected'] for item in planned), 'An empty batch escaped planning')
    require([file for item in planned for file in item['modules']] == plan['modules'], 'Module order changed')
    return planned


def phase_outcomes(path: Path, selected: list[str]) -> Record:
    grouped: dict[str, list[Record]] = defaultdict(list)
    for line in path.read_text().splitlines():
        row = json.loads(line)
        require(isinstance(row, dict), 'Malformed runtime event')
        grouped[row['nodeid']].append(row)
    require(
        set(grouped) == set(selected) and len(selected) == len(set(selected)), 'Runtime identity mismatch'
    )
    result = {}
    for node, rows in grouped.items():
        require(not any('wasxfail' in row for row in rows), f'Unexpected XFAIL/XPASS: {node}')
        sequence = [(row['phase'], row['outcome']) for row in rows]
        if sequence == [('setup', 'passed'), ('call', 'passed'), ('teardown', 'passed')]:
            outcome = 'passed'
        elif sequence in (
            [('setup', 'skipped'), ('teardown', 'passed')],
            [('setup', 'passed'), ('call', 'skipped'), ('teardown', 'passed')],
        ):
            outcome = 'skipped'
        else:
            raise ValueError(f'Failed or incomplete runtime phases: {node}')
        result[node] = {'outcome': outcome, 'phases': rows}
    return result


def verify_xml(path: Path, outcomes: Record, skips: list[Record]) -> Record:
    expected = {node: (result['outcome'], result) for node, result in outcomes.items()}
    collection_keys = {}
    for row in skips:
        key = ('', row['nodeid'].removesuffix('.py').replace('/', '.'))
        require(key not in collection_keys and row['nodeid'] not in expected, 'Ambiguous collection skip')
        collection_keys[key] = row['nodeid']
        expected[row['nodeid']] = ('skipped', row)
    seen = set()
    counts: Counter[str] = Counter()
    root = SafeET.parse(path).getroot()
    suites = root.findall('testsuite')
    cases = list(root.iter('testcase'))
    require(root.tag == 'testsuites' and bool(suites), 'Unexpected JUnit structure')
    require(
        len(cases) == sum(len(suite.findall('testcase')) for suite in suites), 'Nested or stray JUnit cases'
    )
    for suite in suites:
        children = suite.findall('testcase')
        for field, expected_count in (
            ('tests', len(children)),
            ('skipped', sum(child.find('skipped') is not None for child in children)),
            ('errors', 0),
            ('failures', 0),
        ):
            require(int(suite.get(field, '-1')) == expected_count, f'JUnit {field} counter differs')
    for case in cases:
        identities = [
            row.get('value', '')
            for row in case.findall('./properties/property')
            if row.get('name') == 'ci_nodeid'
        ]
        if identities:
            require(len(identities) == 1 and identities[0] in outcomes, 'Invalid JUnit ci_nodeid')
            node = identities[0]
        else:
            key = case.get('classname', ''), case.get('name', '')
            require(key in collection_keys, 'Missing JUnit ci_nodeid or unknown collection skip')
            node = collection_keys[key]
        require(node not in seen, 'Duplicate JUnit identity')
        seen.add(node)
        wanted, details = expected[node]
        require(case.find('failure') is None and case.find('error') is None, f'JUnit failure: {node}')
        marks = case.findall('skipped')
        require(len(marks) <= 1, 'Duplicate JUnit skip')
        outcome = 'skipped' if marks else 'passed'
        require(outcome == wanted, f'JUnit outcome differs: {node}')
        if marks:
            mark = marks[0]
            if 'phases' in details:
                phase = next(row for row in details['phases'] if row['outcome'] == 'skipped')
                reason = phase.get('reason', '').removeprefix('Skipped: ')
                require(
                    bool(reason) and mark.get('type') == 'pytest.skip' and mark.get('message') == reason,
                    f'Runtime skip reason or type differs: {node}',
                )
            else:
                require(mark.text == details['longrepr'], f'Collection skip reason differs: {node}')
        counts[outcome] += 1
    require(seen == set(expected), 'Missing JUnit cases')
    return dict(counts)


def combine_xml(paths: list[Path], output: Path) -> None:
    root = ET.Element('testsuites')
    for path in paths:
        source = SafeET.parse(path).getroot()
        require(source.tag == 'testsuites', 'Unexpected JUnit root')
        root.extend(source)
    ET.ElementTree(root).write(output, encoding='utf-8', xml_declaration=True)


def verify_saved_session(directory: Path, receipt_digest: str, *, coverage: bool = False) -> None:
    require(digest(directory / 'receipt.json') == receipt_digest, 'A completed session receipt changed')
    receipt = read(directory / 'receipt.json')
    require(
        receipt['complete'] and receipt['exit_code'] == receipt['recorded_exit'] == 0, 'Incomplete receipt'
    )
    names = {'plan.json', 'record.json', 'record.events.jsonl', 'junit.xml', 'outcomes.json', 'pytest.log'}
    if coverage:
        names.add('coverage-data')
    require(set(receipt['evidence_sha256']) == names, 'A completed session has missing evidence hashes')
    for name, expected in receipt['evidence_sha256'].items():
        require(digest(directory / name) == expected, f'Completed evidence changed: {directory.name}/{name}')
