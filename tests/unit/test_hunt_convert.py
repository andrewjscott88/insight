"""R20: build-time Sigma conversions are pinned, canonical, never printed and diffed against overrides."""

from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from scripts import check_hunt_templates
from scripts import convert_hunt_templates as converter

from insight import hunt_convert
from insight.hunt_template_catalog import catalog, query_pairs

ROOT = Path(__file__).resolve().parents[2]
RESOURCE = files('insight')
GENERATED = RESOURCE.joinpath('hunt_templates/generated')
REVIEWED_DIFFS = ROOT / 'tests/fixtures/hunt_override_diffs.json'


def _raw(template_id: str = 'encoded-powershell') -> dict[str, Any]:
    raw: dict[str, Any] = json.loads(GENERATED.joinpath(f'{template_id}.json').read_text())
    return raw


def _bytes(raw: dict[str, Any]) -> bytes:
    return (json.dumps(raw, indent=2, ensure_ascii=True) + '\n').encode('ascii')


def _template(template_id: str = 'encoded-powershell') -> Any:
    return next(record for record in catalog() if record.id == template_id)


def test_every_template_has_one_canonical_conversion_per_pinned_backend() -> None:
    records = hunt_convert.conversions()
    assert [record.template_id for record in records] == [record.id for record in catalog()]
    for record in records:
        assert record.status == 'generated_unreviewed'
        assert [item.language for item in record.conversions] == ['kql', 'spl', 'elastic-eql', 'elastic-esql']
        content = GENERATED.joinpath(f'{record.template_id}.json').read_bytes()
        assert hunt_convert.render(record) == content
    statuses = [
        (r.template_id, i.language) for r in records for i in r.conversions if i.status != 'converted'
    ]
    assert statuses == [('dll-user-path', 'spl')]


def test_recorded_toolchain_equals_the_hash_locked_build_pins() -> None:
    pins = dict(re.findall(r'^([a-z0-9-]+)==(\S+)$', (ROOT / 'requirements-sigma.in').read_text(), re.M))
    assert pins == hunt_convert.TOOLCHAIN
    lock = (ROOT / 'requirements-sigma.lock').read_text()
    for name, version in pins.items():
        assert f'\n{name}=={version} \\\n    --hash=sha256:' in lock
    assert '-c requirements.lock' in (ROOT / 'requirements-sigma.in').read_text().splitlines()
    assert 'pysigma' not in (ROOT / 'requirements.lock').read_text().lower()
    assert 'sigma' not in json.dumps(
        [line for line in (ROOT / 'pyproject.toml').read_text().splitlines() if 'dependencies' in line]
    )


def test_published_conversion_schema_validates_every_packaged_file() -> None:
    schema = hunt_convert.conversion_schema()
    Draft202012Validator.check_schema(schema)
    assert json.loads(RESOURCE.joinpath('data/hunt-conversion.schema.json').read_text()) == schema
    documented = ROOT / 'docs/schemas/insight-hunt-conversion-1.schema.json'
    assert json.loads(documented.read_text()) == schema
    for record in catalog():
        Draft202012Validator(schema).validate(_raw(record.id))


def test_generated_text_is_never_a_guide_query() -> None:
    printed = {query.text for queries in query_pairs().values() for query in queries}
    generated = {i.text for record in hunt_convert.conversions() for i in record.conversions if i.text}
    assert len(generated) == 31
    assert not printed & generated
    assert all(len(queries) == 4 for queries in query_pairs().values())


def test_reviewed_overrides_differ_from_conversions_only_as_reviewed() -> None:
    """Regression: a changed override or regenerated query must not pass until its diff is reviewed."""
    reviewed = json.loads(REVIEWED_DIFFS.read_text())
    actual = hunt_convert.override_comparisons()
    assert actual == reviewed, (
        'Overrides or conversions changed. Review hunt_convert.override_diff for each changed key, then '
        'update tests/fixtures/hunt_override_diffs.json in the same pull request.'
    )
    assert len(actual) == 32
    counts: dict[str, int] = {}
    for item in actual.values():
        counts[item['status']] = counts.get(item['status'], 0) + 1
    assert counts == {'differs': 23, 'no_backend': 8, 'generated_unsupported': 1}


def test_override_diff_is_exact_and_empty_only_for_identical_text() -> None:
    item = hunt_convert.generated('scheduled-task', 'kql')
    assert item.text is not None
    assert hunt_convert.override_diff(item.text, item) == ''
    diff = hunt_convert.override_diff('DeviceProcessEvents\n| take 1', item)
    assert diff.startswith('--- override/kql\n+++ generated/kql\n')
    assert '-| take 1' in diff
    assert '+' + item.text.splitlines()[-1] in diff


@pytest.mark.parametrize(
    ('change', 'message'),
    [
        (lambda raw: raw.update(sigma_sha256='0' * 64), 'stale or belongs to another template'),
        (lambda raw: raw.update(template_id='run-key'), 'stale or belongs to another template'),
        (lambda raw: raw['toolchain'].update(pysigma='1.5.0'), 'toolchain does not match'),
        (lambda raw: raw['conversions'].reverse(), 'every pinned backend once'),
        (lambda raw: raw['conversions'][0].update(text='DeviceProcessEvents'), 'hash does not match'),
        (lambda raw: raw['conversions'][0].update(status='unsupported'), 'records only the backend error'),
        (lambda raw: raw['conversions'][0].update(text='bad\tquery'), 'printable ASCII'),
        (lambda raw: raw.update(status='verified'), 'generated_unreviewed'),
        (lambda raw: raw.update(extra='x'), 'Extra inputs'),
    ],
)
def test_altered_or_stale_conversions_fail_closed(change: Any, message: str) -> None:
    raw = _raw()
    change(raw)
    with pytest.raises((ValueError, ValidationError), match=message):
        hunt_convert.parse_conversion(_template(), _bytes(raw))


def test_unsupported_needs_error_and_noncanonical_bytes_are_refused() -> None:
    raw = _raw('dll-user-path')
    spl = raw['conversions'][1]
    assert spl['status'] == 'unsupported'
    assert spl['error'].startswith('SigmaTransformationError: ')
    spl['error'] = None
    with pytest.raises(ValidationError, match='records only the backend error'):
        hunt_convert.parse_conversion(_template('dll-user-path'), _bytes(raw))
    compact = json.dumps(_raw()).encode('ascii')
    with pytest.raises(ValueError, match='canonical form'):
        hunt_convert.parse_conversion(_template(), compact)


def test_missing_or_unexpected_generated_files_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / 'hunt_templates/generated'
    folder.mkdir(parents=True)
    for record in catalog():
        (folder / f'{record.id}.json').write_bytes(GENERATED.joinpath(f'{record.id}.json').read_bytes())
    (folder / 'extra.json').write_text('{}')
    monkeypatch.setattr(hunt_convert, 'files', lambda _: tmp_path)
    hunt_convert.conversions.cache_clear()
    try:
        with pytest.raises(ValueError, match='match the template catalog exactly'):
            hunt_convert.conversions()
        (folder / 'extra.json').unlink()
        (folder / 'run-key.json').unlink()
        with pytest.raises(FileNotFoundError):
            hunt_convert.conversions()
    finally:
        hunt_convert.conversions.cache_clear()


def test_installed_resource_check_reports_conversions() -> None:
    result = check_hunt_templates.check_catalog()
    assert result['generated_conversions'] == 31
    assert result['unsupported_conversions'] == 1


def test_converter_records_bounded_errors_and_checks_its_toolchain(monkeypatch: pytest.MonkeyPatch) -> None:
    message = converter._error(ValueError('first \x1b line\nsecond line'))
    assert message == 'ValueError: first ? line'
    assert converter._error(RuntimeError('')) == 'RuntimeError: RuntimeError'
    assert len(converter._error(ValueError('x' * 5_000))) == 1_000
    monkeypatch.setattr('importlib.metadata.version', lambda name: '0.0.1')
    with pytest.raises(SystemExit, match='toolchain differs'):
        converter.check_toolchain()


def test_converter_check_requires_two_identical_runs_matching_committed_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    committed = {record.id: GENERATED.joinpath(f'{record.id}.json').read_bytes() for record in catalog()}
    for name, content in committed.items():
        (tmp_path / f'{name}.json').write_bytes(content)
    monkeypatch.setattr(converter, 'OUTPUT', tmp_path)
    monkeypatch.setattr(converter, 'check_toolchain', lambda: None)
    monkeypatch.setattr(converter, 'generate', lambda template: committed[template.id])
    assert converter.main(['--check']) == 0
    assert '8 templates, 32 conversions, byte-stable' in capsys.readouterr().out
    (tmp_path / 'run-key.json').write_bytes(b'{}\n')
    (tmp_path / 'stray.json').write_text('{}')
    assert converter.main(['--check']) == 1
    assert "['run-key.json']" in capsys.readouterr().err
    runs = iter([b'a', b'b'])
    monkeypatch.setattr(converter, 'generate', lambda template: next(runs))
    with pytest.raises(SystemExit, match='not byte-stable'):
        converter.main(['--check'])


def test_converter_writes_files_and_rejects_strays(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / 'generated'
    monkeypatch.setattr(converter, 'OUTPUT', output)
    monkeypatch.setattr(converter, 'check_toolchain', lambda: None)
    monkeypatch.setattr(converter, 'generate', lambda template: template.id.encode())
    assert converter.main([]) == 0
    assert (output / 'run-key.json').read_bytes() == b'run-key'
    (output / 'stray.json').write_text('{}')
    assert converter.main([]) == 1


def test_ci_regenerates_conversions_with_the_separate_locked_toolchain() -> None:
    jobs = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']
    job = jobs['sigma-conversion']
    runs = [step.get('run', '') for step in job['steps']]
    assert any(
        'pip install --require-hashes -r requirements.lock -r requirements-sigma.lock' in run for run in runs
    )
    assert 'python scripts/convert_hunt_templates.py --check' in runs
