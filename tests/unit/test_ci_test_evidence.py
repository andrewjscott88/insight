"""The batch gates require exact identities and complete evidence, not plausible totals."""

from __future__ import annotations

import copy
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from scripts.ci_test_evidence import (
    Record,
    batches,
    digest,
    inventory,
    module,
    phase_outcomes,
    verify_saved_session,
    verify_xml,
)


def record() -> Record:
    return {
        'format': 1,
        'exit_status': 0,
        'marker': 'not slow',
        'keyword': '',
        'modules': ['tests/test_a.py', 'tests/test_slow.py', 'tests/test_skip.py'],
        'discovered': ['tests/test_a.py::test_a', 'tests/test_slow.py::test_slow'],
        'selected': ['tests/test_a.py::test_a'],
        'deselected': ['tests/test_slow.py::test_slow'],
        'tests_collected': 1,
        'collection_reports': [
            {'nodeid': 'tests/test_skip.py', 'outcome': 'skipped', 'reason': 'opt in', 'longrepr': 'opt in'}
        ],
    }


def test_whole_files_include_all_deselections_and_collection_skips() -> None:
    """Regression: a module with no runtime calls must not disappear from the run's inventory."""
    plan = inventory(record())
    assert batches(plan) == [plan]
    modules = [f'tests/test_{number:02}.py' for number in range(14)]
    selected = [f'{name}::test_value[{number}]' for name in modules for number in range(25)]
    full = {'modules': modules, 'discovered': selected, 'selected': selected, 'deselected': [], 'skips': []}
    partition = batches(full)
    assert [item['modules'] for item in partition] == [modules[:12], modules[12:]]
    assert [node for item in partition for node in item['selected']] == selected
    assert all(len(item['selected']) <= 300 for item in partition)


def test_oversized_file_and_long_empty_runs_are_not_split_or_omitted() -> None:
    """Regression: item caps cannot silently discard a large parametrized file or skip-only suffix."""
    first = 'tests/test_large.py'
    empty = [f'tests/test_skip_{number}.py' for number in range(15)]
    selected = [f'{first}::test_value[{number}]' for number in range(301)]
    plan = {
        'modules': [first, *empty],
        'discovered': selected,
        'selected': selected,
        'deselected': [],
        'skips': [{'nodeid': name, 'outcome': 'skipped'} for name in empty],
    }
    assert batches(plan) == [plan]
    with pytest.raises(ValueError, match='No selected'):
        batches({**plan, 'selected': []})


@pytest.mark.parametrize('problem', ['duplicate', 'replacement', 'missing-module', 'skip', 'marker', 'exit'])
def test_inventory_refuses_incomplete_or_changed_selection(problem: str) -> None:
    """Regression: equal counts and an exit-status field cannot substitute for the exact selected set."""
    value = record()
    if problem == 'duplicate':
        value['discovered'].append(value['discovered'][0])
    elif problem == 'replacement':
        value['selected'] = ['tests/test_a.py::different_test']
    elif problem == 'missing-module':
        value['modules'].remove('tests/test_a.py')
    elif problem == 'skip':
        value['collection_reports'][0]['outcome'] = 'failed'
    elif problem == 'marker':
        value['marker'] = 'not slow or slow'
    else:
        value['exit_status'] = 1
    with pytest.raises(
        ValueError, match=r'Duplicate|partition|no module|Collection failed|Selection|successfully'
    ):
        inventory(value)


def test_sqlite_inventory_preserves_every_discovered_node_including_slow_tests() -> None:
    value = record()
    value.update(marker='', selected=list(value['discovered']), deselected=[], tests_collected=2)
    plan = inventory(value, backend='sqlite')
    assert plan['selected'] == value['discovered']
    assert plan['deselected'] == []
    assert batches(plan) == [plan]


@pytest.mark.parametrize('problem', ['marker', 'keyword', 'deselection', 'backend'])
def test_sqlite_inventory_refuses_filtering_or_unknown_policies(problem: str) -> None:
    """Regression: a narrowed fresh inventory cannot silently remove any SQLite test."""
    value = record()
    value['marker'] = ''
    if problem != 'deselection':
        value.update(selected=list(value['discovered']), deselected=[], tests_collected=2)
    if problem == 'marker':
        value['marker'] = 'not slow'
    elif problem == 'keyword':
        value['keyword'] = 'test_a'
    with pytest.raises(ValueError, match=r'Selection|every discovered|Unknown test database'):
        inventory(value, backend='other' if problem == 'backend' else 'sqlite')


@pytest.mark.parametrize(
    'name', ['--ignore=tests.py', '../tests.py', '/outside/tests.py', 'a\\test.py', './test.py']
)
def test_module_paths_cannot_inject_selectors_or_escape_the_checkout(name: str) -> None:
    with pytest.raises(ValueError, match='Unsafe'):
        module(name)


def events(path: Path, sequence: list[tuple[str, str]], *, xfail: bool = False) -> str:
    node = 'tests/test_a.py::test_value[a::b.[c]&<>]'
    rows = [{'nodeid': node, 'phase': phase, 'outcome': outcome} for phase, outcome in sequence]
    if xfail:
        rows[-1]['wasxfail'] = 'unapproved failure'
    path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
    return node


@pytest.mark.parametrize(
    'sequence',
    [
        [('setup', 'passed'), ('call', 'passed')],
        [('setup', 'failed'), ('teardown', 'passed')],
        [('setup', 'passed'), ('call', 'passed'), ('teardown', 'failed')],
        [('setup', 'passed'), ('call', 'passed'), ('call', 'passed'), ('teardown', 'passed')],
        [('setup', 'skipped')],
    ],
)
def test_green_call_never_hides_a_failed_or_missing_phase(
    tmp_path: Path, sequence: list[tuple[str, str]]
) -> None:
    """Regression: fixture failure, teardown failure and truncated logs must all fail acceptance."""
    path = tmp_path / 'events.jsonl'
    node = events(path, sequence)
    with pytest.raises(ValueError, match='Failed or incomplete'):
        phase_outcomes(path, [node])


@pytest.mark.parametrize('call', ['passed', 'skipped'])
def test_xfail_and_xpass_are_explicitly_refused(tmp_path: Path, call: str) -> None:
    path = tmp_path / 'events.jsonl'
    node = events(path, [('setup', 'passed'), ('call', call), ('teardown', 'passed')], xfail=True)
    with pytest.raises(ValueError, match='XFAIL/XPASS'):
        phase_outcomes(path, [node])


def xml_case(path: Path) -> tuple[ET.Element, Record]:
    node = 'tests/test_a.py::test_value[a::b.[c]&<>]'
    root = ET.Element('testsuites')
    suite = ET.SubElement(root, 'testsuite', tests='1', skipped='1', errors='0', failures='0')
    case = ET.SubElement(suite, 'testcase', classname='tests.test_a', name='test_value[a::b.[c]&<>]')
    props = ET.SubElement(case, 'properties')
    ET.SubElement(props, 'property', name='ci_nodeid', value=node)
    ET.SubElement(case, 'skipped', type='pytest.skip', message='required opt in')
    outcomes = {
        node: {'outcome': 'skipped', 'phases': [{'outcome': 'skipped', 'reason': 'Skipped: required opt in'}]}
    }
    ET.ElementTree(root).write(path)
    return root, outcomes


@pytest.mark.parametrize(
    'problem',
    ['missing-property', 'unknown-node', 'duplicate', 'wrong-reason', 'wrong-type', 'counter', 'error'],
)
def test_junit_requires_exact_node_properties_reasons_and_counters(tmp_path: Path, problem: str) -> None:
    """Regression: a plausible case count or a reason substring cannot bind XML to the raw events."""
    path = tmp_path / 'junit.xml'
    root, outcomes = xml_case(path)
    assert verify_xml(path, outcomes, []) == {'skipped': 1}
    suite = root[0]
    case = suite[0]
    if problem == 'missing-property':
        case.remove(case[0])
    elif problem == 'unknown-node':
        case[0][0].set('value', 'tests/test_a.py::unknown')
    elif problem == 'duplicate':
        suite.append(copy.deepcopy(case))
        suite.set('tests', '2')
        suite.set('skipped', '2')
    elif problem == 'wrong-reason':
        case[1].set('message', 'unrelated required opt in suffix')
    elif problem == 'wrong-type':
        case[1].set('type', 'pytest.xfail')
    elif problem == 'counter':
        suite.set('tests', '2')
    else:
        ET.SubElement(case, 'error', message='fixture broke')
    ET.ElementTree(root).write(path)
    with pytest.raises(ValueError, match=r'JUnit|Runtime skip'):
        verify_xml(path, outcomes, [])


def test_collection_skip_is_separate_and_has_an_exact_reason(tmp_path: Path) -> None:
    path = tmp_path / 'junit.xml'
    root = ET.Element('testsuites')
    suite = ET.SubElement(root, 'testsuite', tests='1', skipped='1', errors='0', failures='0')
    case = ET.SubElement(suite, 'testcase', classname='', name='tests.test_skipped')
    mark = ET.SubElement(case, 'skipped', type='pytest.skip', message='collection skipped')
    mark.text = 'the precise collection reason'
    ET.ElementTree(root).write(path)
    skips = [{'nodeid': 'tests/test_skipped.py', 'longrepr': mark.text}]
    assert verify_xml(path, {}, skips) == {'skipped': 1}
    with pytest.raises(ValueError, match='reason differs'):
        verify_xml(path, {}, [{'nodeid': 'tests/test_skipped.py', 'longrepr': 'different'}])


@pytest.mark.parametrize('changed', ['record.events.jsonl', 'record.json', 'junit.xml', 'receipt.json'])
def test_completed_evidence_cannot_be_overwritten_by_a_later_batch(tmp_path: Path, changed: str) -> None:
    """Regression: final rehashing must not silently bless a changed earlier session."""
    names = ['plan.json', 'record.json', 'record.events.jsonl', 'junit.xml', 'outcomes.json', 'pytest.log']
    for name in names:
        (tmp_path / name).write_text('accepted evidence')
    receipt = tmp_path / 'receipt.json'
    receipt.write_text(
        json.dumps(
            {
                'complete': True,
                'exit_code': 0,
                'recorded_exit': 0,
                'evidence_sha256': {name: digest(tmp_path / name) for name in names},
            }
        )
    )
    original = digest(receipt)
    verify_saved_session(tmp_path, original)
    (tmp_path / changed).write_text('changed after acceptance')
    with pytest.raises(ValueError, match='changed'):
        verify_saved_session(tmp_path, original)


@pytest.mark.parametrize('problem', ['omitted', 'missing', 'changed'])
def test_sqlite_completed_evidence_requires_unchanged_raw_coverage(tmp_path: Path, problem: str) -> None:
    """Regression: a successful receipt without its own raw coverage cannot contribute to the gate."""
    names = ['plan.json', 'record.json', 'record.events.jsonl', 'junit.xml', 'outcomes.json', 'pytest.log']
    if problem != 'omitted':
        names.append('coverage-data')
    for name in names:
        (tmp_path / name).write_text('accepted evidence')
    receipt = tmp_path / 'receipt.json'
    receipt.write_text(
        json.dumps(
            {
                'complete': True,
                'exit_code': 0,
                'recorded_exit': 0,
                'evidence_sha256': {name: digest(tmp_path / name) for name in names},
            }
        )
    )
    original = digest(receipt)
    if problem != 'omitted':
        verify_saved_session(tmp_path, original, coverage=True)
    if problem == 'missing':
        (tmp_path / 'coverage-data').unlink()
    elif problem == 'changed':
        (tmp_path / 'coverage-data').write_text('different coverage')
    with pytest.raises((ValueError, FileNotFoundError), match=r'missing evidence|No such file|changed'):
        verify_saved_session(tmp_path, original, coverage=True)
