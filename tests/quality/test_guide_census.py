"""The census measures real guide projections and a partial policy without claiming query verification."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from scripts import measure_hunt_guides as measure
from sqlalchemy import select
from tests.quality.fixture_db import (
    FIXED_NOW,
    SAVED_KINDS,
    Subject,
    fixture_db,
    fixture_id,
    isolated_catalog,
    subjects,
)

from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide
from insight.hunt_guide_sources import catalog_sources, source_line
from insight.models import AuditEvent, Document
from insight.threat_library import Detection, TechniqueContext

ROOT = Path(__file__).resolve().parents[2]


def test_catalog_citation_count_requires_its_complete_bounded_source_row() -> None:
    with isolated_catalog() as catalog:
        references, _ = catalog_sources(catalog, 'actor', 'G0016')
        source = references[1]
        guide = HuntGuide(
            'actor',
            'G0016',
            'Test',
            'Test',
            'CLEAR',
            FIXED_NOW.isoformat(),
            (GuideSection('Unrelated URL mention', (source.url,)),),
            catalog_sources=(source,),
        )
        subject = Subject('actor', 'G0016')
        assert measure.metrics(guide, subject, (), catalog)['catalog_references']['shown'] == 0
        guide = replace(guide, sections=(GuideSection('Catalog sources', (source_line(source)[:100],)),))
        assert measure.metrics(guide, subject, (), catalog)['catalog_references']['shown'] == 0
        guide = replace(guide, sections=(GuideSection('Catalog sources', (source_line(source),)),))
        assert measure.metrics(guide, subject, (), catalog)['catalog_references']['shown'] == 1


def test_full_census_is_deterministic_across_processes_and_covers_every_subject(tmp_path: Path) -> None:
    """Regression: picker limits must not silently reduce the census to 50 actors or software items."""
    result = measure.census()
    assert result['format'] == 'insight-guide-census-3'
    output = tmp_path / 'census.json'
    process = subprocess.run(
        [sys.executable, str(ROOT / 'scripts/measure_hunt_guides.py'), '--output', str(output)],
        cwd=tmp_path,
        env={**os.environ, 'PYTHONPATH': str(ROOT / 'src')},
        capture_output=True,
        text=True,
        timeout=125,
        check=True,
    )
    assert output.read_text() == json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + '\n'
    assert not process.stdout
    assert 'guide attempts in' in process.stderr
    with isolated_catalog() as catalog:
        expected = {(s.kind, s.ref) for s in subjects(catalog)}
        assert len(catalog.groups) > 50
        assert len(catalog.software) > 50
    rows = result['guides']
    for dataset in ('empty', 'seeded'):
        assert {(row['kind'], row['ref']) for row in rows if row['dataset'] == dataset} == expected
        citations = [
            row['metrics']['catalog_references']
            for row in rows
            if row['dataset'] == dataset and row['kind'] == 'actor' and row['status'] == 'built'
        ]
        assert sum(item['available'] for item in citations) == 528
        assert sum(item['shown'] for item in citations) == 528
    assert len(rows) == len(expected) * 2
    missing = [row for row in rows if row['status'] == 'subject_missing']
    assert {row['kind'] for row in missing} == SAVED_KINDS
    assert all(row['dataset'] == 'empty' and row['metrics'] is None for row in missing)
    for row in rows:
        if row['status'] == 'built':
            metrics = row['metrics']
            assert row['tlp'] == 'CLEAR'
            score = metrics['gqs']
            assert score['policy'] == 'guide-quality-documentation-1'
            assert score['status'] == 'partial_provenance_unavailable'
            assert 0 <= score['score'] <= 55
            assert score['score_units'] == sum(part['score_units'] for part in score['components'].values())
            tiers = metrics['runnable_hunts_by_tier']
            assert tiers['gold'] is None
            assert tiers['silver'] is None
            assert not tiers['queries_executed']
            assert tiers['unrated_examples'] == metrics['query_examples']
            assert metrics['log_sources']['shown'] <= metrics['log_sources']['available']
            assert metrics['references']['shown'] <= metrics['references']['available']
            if row['kind'] in ('actor', 'software'):
                # R09: every bundled description is printed, including subjects outside picker caps.
                assert metrics['description']['available_characters'] > 0
                assert metrics['description']['complete_shown']

    # These are the six worked examples in THREAT_HUNT.md, not real-world attribution or backend validation.
    worked = {
        (row['dataset'], row['kind'], row['ref']): row['metrics']
        for row in rows
        if row['ref'] in ('G1045', 'G0046', 'telecommunications')
    }
    for dataset, kind, ref, playbooks, covered, available, points in (
        ('empty', 'actor', 'G1045', 0, 0, 58, 15),
        ('empty', 'actor', 'G0046', 2, 2, 67, 55),
        ('empty', 'industry', 'telecommunications', 0, 0, 319, 15),
        ('seeded', 'actor', 'G1045', 3, 3, 74, 55),
        ('seeded', 'actor', 'G0046', 3, 3, 80, 55),
        ('seeded', 'industry', 'telecommunications', 0, 0, 325, 15),
    ):
        sample = worked[dataset, kind, ref]
        assert sample['playbooks'] == playbooks
        assert sample['techniques']['playbook_covered'] == covered
        assert sample['techniques']['available'] == available
        assert sample['gqs']['score'] == points
    for dataset in ('empty', 'seeded'):
        summary = result['quality_summary']['by_dataset'][dataset]
        coverage = result['archetype_summary']['by_dataset'][dataset]
        actors = [row for row in rows if row['dataset'] == dataset and row['kind'] == 'actor']
        assert len(actors) == 178
        assert all(
            row['archetype_status'] == 'curated_static' and 1 <= len(row['archetypes']) <= 3 for row in actors
        )
        assert summary['by_archetype']['unclassified_no_mapping']['scored'] == 0
        assert coverage['by_archetype']['unclassified_no_mapping']['built'] == 0
        assert coverage['by_archetype']['ics']['actor_ids'] == ['G0034', 'G0088']
        assert summary['by_archetype']['ics']['scored'] == 2
        for tag, aggregate in coverage['by_archetype'].items():
            expected_ids = sorted(row['ref'] for row in actors if tag in row['archetypes'])
            assert aggregate['actor_ids'] == expected_ids
            assert aggregate['built'] == summary['by_archetype'][tag]['scored']
    assert all(
        row['archetypes'] == [] and row['archetype_status'] == 'not_applicable'
        for row in rows
        if row['kind'] != 'actor'
    )


def test_metrics_count_printed_values_against_uncapped_sources() -> None:
    with isolated_catalog() as original:
        catalog = replace(
            original,
            techniques={
                'T1003': TechniqueContext(
                    (),
                    (
                        Detection(
                            'DET0001', 'Synthetic check', (), ('DC1', 'DC2'), ('Event logs', 'Security logs')
                        ),
                    ),
                )
            },
            data_components={'DC1': 'Process creation', 'DC2': 'Registry'},
        )
    guide = HuntGuide(
        'actor',
        'G0001',
        'Synthetic guide',
        'Synthetic summary',
        'CLEAR',
        FIXED_NOW.isoformat(),
        (
            GuideSection('Why this hunt matters', ('Available description.',)),
            GuideSection('Logs and data to gather', ('Process creation', 'Security logs')),
            GuideSection(
                'Techniques and sources',
                ('T1003.001: Source: https://attack.mitre.org/techniques/T1003/001/',),
            ),
            GuideSection(
                'Playbook 1: Synthetic',
                (
                    'Exact technique matches: T1003.001',
                    'Source: https://catalog.example.com/group',
                    'Source: https://other.example.com/',
                ),
                (GuideQuery('Synthetic example', 'spl', 'index=example'),),
            ),
        ),
    )
    subject = Subject('actor', 'G0001', 'Available description.', ('https://catalog.example.com/group',))
    result = measure.metrics(guide, subject, ['T1003.001'], catalog, ['https://reports.example.com/item'])
    assert result['playbooks'] == result['query_examples'] == 1
    assert result['query_examples_by_language'] == {'spl': 1}
    assert result['techniques']['available'] == result['techniques']['shown'] == 1
    assert result['techniques']['playbook_covered_ids'] == ['T1003.001']
    assert result['log_sources']['available'] == 4
    assert result['log_sources']['shown_values'] == ['Process creation', 'Security logs']
    assert result['references']['available'] == 4
    assert result['references']['shown'] == 2
    assert result['references']['additional_shown'] == 1
    assert result['description']['complete_shown'] is True
    summary_only = replace(guide, summary='Available description.', sections=guide.sections[1:])
    assert measure.metrics(summary_only, subject, (), catalog)['description']['complete_shown'] is True
    longer = replace(subject, description='Available description. This part is missing.')
    assert measure.metrics(guide, longer, (), catalog)['description']['complete_shown'] is False
    absent = replace(subject, description='')
    assert measure.metrics(guide, absent, (), catalog)['description']['complete_shown'] is None


def test_industry_denominator_includes_groups_beyond_the_five_printed() -> None:
    with isolated_catalog() as catalog:
        groups = catalog.groups_for('government')
        assert len(groups) > 5
        subject = next(s for s in subjects(catalog) if (s.kind, s.ref) == ('industry', 'government'))
        assert set(subject.technique_ids) == {tid for group in groups for tid in group.techniques}
        assert {group.url for group in groups if group.url} <= set(subject.references)


def test_fixture_is_isolated_and_restores_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a configured database or synced catalog must never become census input."""
    configured = tmp_path / 'deployment.sqlite'
    configured.write_bytes(b'untouched database sentinel')
    synced = tmp_path / 'threat-library.json'
    synced.write_text('This is deliberately not catalog JSON.')
    monkeypatch.setenv('INSIGHT_DATABASE_URL', f'sqlite:///{configured}')
    monkeypatch.setenv('INSIGHT_DATA_DIR', str(tmp_path))
    with isolated_catalog() as catalog:
        assert catalog.path == 'bundled'
        assert os.environ['INSIGHT_DATA_DIR'] != str(tmp_path)
        with pytest.raises(RuntimeError, match='offline'):
            socket.getaddrinfo('census.example.com', 443)
        with fixture_db(catalog, seeded=True, now=FIXED_NOW) as db:
            assert db.get(Document, fixture_id('report')) is not None
            audit = db.scalars(select(AuditEvent)).one()
            assert audit.id == fixture_id('audit')
            assert audit.created_at == '2026-12-03T12:00:00+00:00'
    assert os.environ['INSIGHT_DATA_DIR'] == str(tmp_path)
    assert configured.read_bytes() == b'untouched database sentinel'
    assert synced.read_text() == 'This is deliberately not catalog JSON.'


@pytest.mark.parametrize('kind', ['actor', 'document'])
def test_unexpected_missing_subjects_fail_the_census(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*args: Any, **kwargs: Any) -> Any:
        raise LookupError('Synthetic build failure')

    monkeypatch.setattr(measure, 'subjects', lambda _: (Subject(kind, 'missing'),))
    monkeypatch.setattr(measure, '_guide_parts', missing)
    with pytest.raises(LookupError, match='Synthetic build failure'):
        measure.census()


def test_budget_failure_cannot_be_reported_as_a_success(monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter((0.0, 120.0))
    monkeypatch.setattr(measure, 'time', SimpleNamespace(monotonic=lambda: next(times)))
    with pytest.raises(RuntimeError, match='120-second budget'):
        measure.census()


@pytest.mark.parametrize('value', ['not-a-time', '2026-12-04T12:00:00'])
def test_cli_refuses_invalid_or_naive_times(value: str) -> None:
    with pytest.raises(SystemExit) as error:
        measure.main(['--now', value])
    assert error.value.code == 2


def test_cli_normalizes_time_and_prints_only_json(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[datetime] = []

    def fake(when: datetime) -> dict[str, Any]:
        seen.append(when)
        return {'guides': [], 'now': when.isoformat()}

    monkeypatch.setattr(measure, 'census', fake)
    assert measure.main(['--now', '2026-12-04T14:00:00+02:00']) == 0
    assert seen == [datetime(2026, 12, 4, 12, tzinfo=UTC)]
    captured = capsys.readouterr()
    assert json.loads(captured.out)['now'] == FIXED_NOW.isoformat()
    assert captured.err.startswith('Measured 0 guide attempts')
