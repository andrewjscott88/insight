"""R21: closed-subset checks, Sigma-subset emulation, evidence-bound tiers and the append-only event log."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from scripts import verify_hunt_templates as verifier

from insight import hunt_events, hunt_verify
from insight.hunt_events import (
    GENESIS,
    VERIFIER,
    HuntEvent,
    check_append_only,
    effective_tier,
    line,
    parse_log,
)
from insight.hunt_queries import TEMPLATES, printed_templates
from insight.hunt_template_catalog import catalog, source_material
from insight.hunt_verify import current_evidence, eligible, emulate, evidence, evidence_sha256, profile
from insight.hunt_verify_syntax import CHECKERS

ROOT = Path(__file__).resolve().parents[2]


def _record(template_id: str = 'encoded-powershell') -> Any:
    return next(record for record in catalog() if record.id == template_id)


def _event(**changes: Any) -> HuntEvent:
    fields: dict[str, Any] = {
        'format': 'insight-hunt-event-1',
        'sequence': 1,
        'template_id': 'encoded-powershell',
        'change': 'promote',
        'from_tier': 'bronze',
        'to_tier': 'silver',
        'actor_type': 'automated',
        'actor': VERIFIER,
        'reason': 'Automated check.',
        'evidence_sha256': evidence_sha256(current_evidence()['encoded-powershell']),
        'recorded': '2026-12-21',
        'previous_sha256': GENESIS,
    }
    return HuntEvent(**{**fields, **changes})


def _chain(*events: HuntEvent) -> bytes:
    content, previous = b'', GENESIS
    for number, event in enumerate(events, start=1):
        raw = line(event.model_copy(update={'sequence': number, 'previous_sha256': previous}))
        content += raw
        previous = hashlib.sha256(raw).hexdigest()
    return content


# --------------------------------------------------------------------------- closed-subset checks


def test_every_printed_query_passes_syntax_and_field_checks() -> None:
    for record in catalog():
        for override in record.backend_overrides:
            result = CHECKERS[override.language](override.text, profile(override.schema_profile))
            assert result.problems == [], (record.id, override.language)
            assert result.fields


@pytest.mark.parametrize(
    ('language', 'text', 'schema', 'problem'),
    [
        ('kql', 'DeviceProcessEvents\n| where FileNmae =~ "a"', 'defender-device-events', 'not a column'),
        ('kql', 'DeviceProcEvents\n| take 1', 'defender-device-events', 'start with one table'),
        (
            'kql',
            'DeviceProcessEvents\n| summarize count() by FileName',
            'defender-device-events',
            'summarize',
        ),
        (
            'kql',
            'DeviceProcessEvents\n| where FileName matches regex "(x"',
            'defender-device-events',
            'compile',
        ),
        ('kql', 'DeviceProcessEvents\n| where hash(FileName) == 1', 'defender-device-events', 'function'),
        ('kql', 'DeviceProcessEvents\n| where (FileName == "a"', 'defender-device-events', 'unbalanced'),
        (
            'spl',
            '| tstats count from datamodel=Endpoint.Processes where Processes.proc="x"',
            'splunk-cim',
            'field',
        ),
        (
            'spl',
            '| tstats count from datamodel=Endpoint.Processes\n| where process_name="x"',
            'splunk-cim',
            'field',
        ),
        ('spl', '| tstats count from datamodel=Endpoint.Filesystem', 'splunk-cim', 'Data model'),
        ('spl', '| tstats count from datamodel=Endpoint.Processes\n| stats count', 'splunk-cim', 'command'),
        ('spl', 'index=x | where match(Image,"(x")', 'sysmon-event-7', 'compile'),
        ('spl', 'index=x | where eval_me(Image)', 'sysmon-event-7', 'function'),
        ('spl', '| tstats count from datamodel=Endpoint.Processes', 'sysmon-event-7', 'leading pipe'),
        ('spl', 'index=x `macro`', 'sysmon-event-7', 'unrecognized'),
        ('elastic-eql', 'process where event.type == "begin"', 'ecs', 'allowed event.type'),
        ('elastic-eql', 'process where proces.name : "a"', 'ecs', 'ECS field'),
        ('elastic-eql', 'any where process.name : "a"', 'ecs', 'event category'),
        ('elastic-eql', 'process where process.name regex~ "(x"', 'ecs', 'compile'),
        ('security-onion', 'event.category:proces', 'ecs', 'allowed event.category'),
        ('security-onion', 'event.category:process AND (process.name:a', 'ecs', 'unbalanced'),
        ('security-onion', 'event.category:process\n| stats count', 'ecs', 'pipe command'),
        ('security-onion', 'process.nam:/a(/', 'ecs', 'ECS field'),
        ('security-onion', 'process.name:/a(/', 'ecs', 'compile'),
        ('security-onion', 'powershell', 'ecs', 'without a field'),
    ],
)
def test_checkers_fail_closed_on_mistakes_and_unknown_constructs(
    language: str, text: str, schema: str, problem: str
) -> None:
    result = CHECKERS[language](text, profile(schema))
    assert any(problem in message for message in result.problems), result.problems


def test_generated_conversions_would_not_reach_silver_as_is() -> None:
    """Regression: R20 output stays unprinted; these checks catch its known backend limits."""
    from insight.hunt_convert import generated

    eql = generated('archive-utility', 'elastic-eql')
    assert eql.text is not None
    assert CHECKERS['elastic-eql'](eql.text, profile('ecs')).problems
    spl = generated('encoded-powershell', 'spl')
    assert spl.text is not None
    assert 'unrecognized' in CHECKERS['spl'](spl.text, profile('splunk-cim')).problems[0]


def test_schema_profiles_cite_pinned_primary_sources() -> None:
    raw = json.loads((ROOT / 'src/insight/data/hunt-schema-profiles.json').read_text())
    assert raw['format'] == 'insight-hunt-schema-profiles-1'
    for name, item in raw['profiles'].items():
        assert item['sources'], name
        assert all(source['url'].startswith('https://') for source in item['sources'])
    ecs = raw['profiles']['ecs']
    assert '/d3d3c52fe57c329f17ea9c619724e55f460d8f6d/' in ecs['sources'][0]['url']
    assert {'process', 'registry', 'library'} <= set(ecs['allowed_values']['event.category'])
    assert 'image' in raw['profiles']['splunk-cim']['datasets']['Endpoint.Registry']
    with pytest.raises(ValueError, match='Unknown schema profile'):
        profile('splunk-raw')


# --------------------------------------------------------------------------- Sigma-subset emulator


def test_emulator_follows_sigma_matching_semantics() -> None:
    source, _ = source_material(_record())
    hit = {'Image': r'C:\X\PowerShell.EXE', 'CommandLine': 'powershell -ENC abc'}
    assert emulate(source, hit)
    assert not emulate(source, {**hit, 'Image': r'C:\X\powershell.exe.bak'})
    assert not emulate(source, {'CommandLine': hit['CommandLine']})
    lsass, _ = source_material(_record('lsass-dump-command'))
    assert emulate(lsass, {'Image': r'C:\t\procdump.exe', 'CommandLine': 'procdump -ma LSASS.exe out'})
    raw = source.model_copy(
        update={'detection': {'selection_a': {'Image|startswith': 'x'}, 'condition': 'x'}}
    )
    with pytest.raises(ValueError, match='outside the emulated Sigma subset'):
        emulate(raw, {'Image': 'x'})


def test_every_fixture_case_matches_its_expectation() -> None:
    cases = 0
    for record in catalog():
        document = current_evidence()[record.id]
        assert document['fixtures_pass'], record.id
        cases += len(document['fixture_cases'])
    assert cases == 27


# --------------------------------------------------------------------------- evidence and eligibility


def test_evidence_binds_every_input_and_eligibility_follows_it(monkeypatch: pytest.MonkeyPatch) -> None:
    document = evidence(_record())
    assert document == current_evidence()['encoded-powershell']
    assert eligible(document) == 'gold'
    assert eligible({**document, 'fixtures_pass': False}) == 'silver'
    assert eligible({**document, 'syntax_and_fields_pass': False}) == 'bronze'
    original = evidence_sha256(document)
    for key, value in [('profiles_sha256', '0' * 64), ('checker', 'other'), ('template_sha256', '1' * 64)]:
        assert evidence_sha256({**document, key: value}) != original
    changed = _record().model_copy(update={'title': 'Another title'})
    assert evidence(changed)['template_sha256'] != document['template_sha256']
    retiered = _record().model_copy(update={'tier': 'bronze'})
    assert evidence(retiered) == document  # the tier field is an output, never an input


# --------------------------------------------------------------------------- event log


@pytest.mark.parametrize(
    ('changes', 'message'),
    [
        ({'to_tier': 'gold', 'from_tier': 'silver'}, 'named reviewer'),
        ({'actor_type': 'reviewer'}, 'acts automatically'),
        ({'actor': 'andrewjscott88'}, 'acts automatically'),
        ({'change': 'demote'}, 'tier movement'),
        ({'change': 'reverify', 'from_tier': 'silver', 'to_tier': 'bronze'}, 'tier movement'),
        ({'change': 'reverify', 'from_tier': 'bronze', 'to_tier': 'bronze'}, 'never verified'),
        ({'recorded': '2026-13-01'}, 'month'),
        ({'actor': 'bad login!', 'actor_type': 'reviewer'}, 'pattern'),
    ],
)
def test_typed_events_refuse_impossible_changes(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _event(**changes)


def test_log_chain_detects_edits_reordering_and_gaps() -> None:
    first = _event()
    second = _event(template_id='run-key', evidence_sha256=evidence_sha256(current_evidence()['run-key']))
    content = _chain(first, second)
    assert [event.template_id for event in parse_log(content)] == ['encoded-powershell', 'run-key']
    lines = content.splitlines(keepends=True)
    tampered = lines[0].replace(b'Automated check.', b'Automated check!') + lines[1]
    with pytest.raises(ValueError, match='hash chain'):
        parse_log(tampered)
    with pytest.raises(ValueError, match='sequence or hash chain'):
        parse_log(lines[1])
    with pytest.raises(ValueError, match='not canonical'):
        parse_log(lines[0].replace(b',', b', ', 1))
    with pytest.raises(ValueError, match='end with a newline'):
        parse_log(content.rstrip(b'\n'))
    with pytest.raises(ValueError, match='current tier'):
        parse_log(_chain(first, first))
    with pytest.raises(ValueError, match='dated before'):
        parse_log(_chain(first, second.model_copy(update={'recorded': '2026-12-20'})))
    with pytest.raises(ValueError, match='one-megabyte'):
        parse_log(b'x' * (hunt_events.MAX_LOG_BYTES + 1))


def test_log_may_only_grow() -> None:
    content = _chain(_event())
    check_append_only(b'', content)
    check_append_only(content, content + b'more')
    with pytest.raises(ValueError, match='only be appended'):
        check_append_only(content + b'x', content)


def test_tier_counts_only_while_its_evidence_is_current() -> None:
    log = parse_log(_chain(_event()))
    assert effective_tier('encoded-powershell', log) == 'silver'
    assert effective_tier('run-key', log) == 'bronze'
    stale = parse_log(_chain(_event(evidence_sha256='0' * 64)))
    assert effective_tier('encoded-powershell', stale) == 'bronze'


def test_shipped_log_grants_silver_to_all_eight_templates_and_none_gold() -> None:
    log = hunt_events.events()
    assert len(log) == 8
    assert {event.to_tier for event in log} == {'silver'}
    assert {event.actor for event in log} == {VERIFIER}
    for record in catalog():
        assert record.tier == effective_tier(record.id) == 'silver'
    assert verifier.problems(log) == []


# --------------------------------------------------------------------------- printing gate


def test_only_silver_and_gold_templates_print() -> None:
    assert len(TEMPLATES) == 8
    records = catalog()
    assert printed_templates(records, lambda template_id: template_id != 'run-key') == tuple(
        template for template in TEMPLATES if template.key != 'run-key'
    )
    bronze = tuple(record.model_copy(update={'tier': 'bronze'}) for record in records)
    assert printed_templates(bronze, lambda _: True) == ()
    assert printed_templates(records, lambda _: False) == ()


# --------------------------------------------------------------------------- verifier script


def test_sync_is_idempotent_and_reverifies_or_demotes_on_changed_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = (ROOT / 'src/insight/hunt_templates/hunt_events.jsonl').read_bytes()
    log = parse_log(content)
    assert verifier.sync(log, content, '2026-12-22')[0] == content
    documents = dict(current_evidence())
    documents['run-key'] = {**documents['run-key'], 'template_sha256': '2' * 64}
    broken = dict(documents['wmi-child-process'])
    broken['queries'] = [{**broken['queries'][0], 'problems': ['planted problem']}, *broken['queries'][1:]]
    documents['wmi-child-process'] = {**broken, 'syntax_and_fields_pass': False}
    monkeypatch.setattr(verifier, 'current_evidence', lambda: documents)
    monkeypatch.setattr(hunt_events, 'current_evidence', lambda: documents)
    updated, tiers = verifier.sync(log, content, '2026-12-22')
    added = parse_log(updated)[len(log) :]
    assert [(e.template_id, e.change, e.to_tier) for e in added] == [
        ('wmi-child-process', 'demote', 'bronze'),
        ('run-key', 'reverify', 'silver'),
    ]
    assert 'planted problem' in added[0].reason
    assert tiers['wmi-child-process'] == 'bronze'
    assert verifier.problems(parse_log(updated)) != []  # metadata still says silver until write_tiers runs


def test_gold_needs_a_reviewer_and_current_silver(monkeypatch: pytest.MonkeyPatch) -> None:
    content = (ROOT / 'src/insight/hunt_templates/hunt_events.jsonl').read_bytes()
    log = parse_log(content)
    updated = verifier.review(
        log, content, 'run-key', 'andrewjscott88', 'Reviewed against a lab.', '2026-12-22'
    )
    event = parse_log(updated)[-1]
    assert (event.change, event.to_tier, event.actor_type, event.actor) == (
        'promote',
        'gold',
        'reviewer',
        'andrewjscott88',
    )
    assert effective_tier('run-key', parse_log(updated)) == 'gold'
    with pytest.raises(SystemExit, match='effective silver'):
        verifier.review(parse_log(updated), updated, 'run-key', 'andrewjscott88', 'Again.', '2026-12-22')
    documents = {**current_evidence(), 'run-key': {**current_evidence()['run-key'], 'fixtures_pass': False}}
    monkeypatch.setattr(verifier, 'current_evidence', lambda: documents)
    with pytest.raises(SystemExit, match='passing fixtures'):
        verifier.review(log, content, 'run-key', 'andrewjscott88', 'No.', '2026-12-22')


def test_check_mode_reports_and_enforces_append_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    content = (ROOT / 'src/insight/hunt_templates/hunt_events.jsonl').read_bytes()
    base = tmp_path / 'base.jsonl'
    base.write_bytes(content[: content.index(b'\n') + 1])
    assert verifier.main(['--check', '--base', str(base)]) == 0
    base.write_bytes(b'{"edited":true}\n')
    with pytest.raises(ValueError, match='only be appended'):
        verifier.main(['--check', '--base', str(base)])
    assert verifier.main([]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {row['effective_tier'] for row in rows} == {'silver'}
    assert {row['eligible_tier'] for row in rows} == {'gold'}
    monkeypatch.setattr(verifier, 'LOG', tmp_path / 'empty.jsonl')
    assert verifier.main(['--check']) == 1
    assert 'differs from the log' in capsys.readouterr().err


def test_sync_and_review_write_the_log_and_template_tiers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    templates = tmp_path / 'hunt_templates'
    templates.mkdir()
    for record in catalog():
        source = ROOT / f'src/insight/hunt_templates/{record.id}.yml'
        (templates / source.name).write_text(source.read_text())
    monkeypatch.setattr(verifier, 'TEMPLATES', templates)
    monkeypatch.setattr(verifier, 'LOG', templates / 'hunt_events.jsonl')
    assert verifier.main(['--sync', '--date', '2026-12-21']) == 0
    shipped = (ROOT / 'src/insight/hunt_templates/hunt_events.jsonl').read_bytes()
    assert (templates / 'hunt_events.jsonl').read_bytes() == shipped
    with pytest.raises(SystemExit):
        verifier.main(['--review', 'run-key'])
    assert verifier.main(['--review', 'run-key', '--reviewer', 'someone', '--reason', 'Lab replay.']) == 0
    assert '"tier": "gold"' in (templates / 'run-key.yml').read_text()
    (templates / 'archive-utility.yml').write_text('{}')
    with pytest.raises(SystemExit, match='exactly one tier'):
        verifier.write_tiers({record.id: 'bronze' for record in catalog()})


def test_installed_resources_include_the_log_profiles_and_tiers() -> None:
    assert hunt_verify.PROFILES_RESOURCE == 'data/hunt-schema-profiles.json'
    pyproject = (ROOT / 'pyproject.toml').read_text()
    assert '"hunt_templates/hunt_events.jsonl"' in pyproject


def test_ci_checks_tiers_against_the_base_branch_log() -> None:
    import yaml

    job = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['hunt-tiers']
    runs = '\n'.join(step.get('run', '') for step in job['steps'])
    assert 'python scripts/verify_hunt_templates.py --check --base "$RUNNER_TEMP/base-events.jsonl"' in runs
    assert 'git show FETCH_HEAD:src/insight/hunt_templates/hunt_events.jsonl' in runs


@pytest.mark.parametrize(
    ('previous', 'missing_log'), [('0' * 40, False), ('a' * 40, False), ('0' * 40, True)]
)
def test_tier_check_fetches_a_real_base_for_new_tags_and_existing_refs(
    previous: str, missing_log: bool, tmp_path: Path
) -> None:
    """Regression: a new release tag supplied forty zeroes to git fetch and blocked publication."""
    import yaml

    job = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['hunt-tiers']
    [step] = [s for s in job['steps'] if 'verify_hunt_templates.py --check' in s.get('run', '')]
    base = step['env']['BASE_REF']
    assert 'github.event.pull_request.base.sha' in base
    assert 'github.event.merge_group.base_sha' in base
    assert 'github.event.before' in base
    bash = 'bash' if os.name != 'nt' else str(Path(os.environ['PROGRAMFILES']) / 'Git/bin/bash.exe')
    mocks = """
git() {
  case "$1" in
    fetch) echo "$@" ;;
    show) if [[ "$MISSING_LOG" == 1 ]]; then return 2; fi; echo 'reviewed events' ;;
    *) return 1 ;;
  esac
}
python() { echo "$@"; cat "$4"; }
"""
    result = subprocess.run(
        [bash, '--noprofile', '--norc', '-e', '-c', mocks + step['run']],
        cwd=tmp_path,
        env={**os.environ, 'BASE_REF': previous, 'MISSING_LOG': str(int(missing_log)), 'RUNNER_TEMP': '.'},
        capture_output=True,
        text=True,
        check=False,
    )
    expected = 'main' if previous == '0' * 40 else previous
    if missing_log:
        assert result.returncode == 2
        assert result.stdout.splitlines() == [f'fetch --depth=1 origin {expected}']
        return
    result.check_returncode()
    assert result.stdout.splitlines() == [
        f'fetch --depth=1 origin {expected}',
        'scripts/verify_hunt_templates.py --check --base ./base-events.jsonl',
        'reviewed events',
    ]
