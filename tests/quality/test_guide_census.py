"""The census measures real guide projections and scores them from structured, query-bound evidence only."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import textwrap
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from scripts import guide_tiers
from scripts import measure_hunt_guides as measure
from scripts.guide_archetypes import summarize_coverage
from scripts.guide_tiers import hunt_tiers, template_tiers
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

from insight.hunt_events import latest
from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide, LegacyPlaybookSection
from insight.hunt_guide_hunts import DetectionExample, Hypothesis, PlannedHunt
from insight.hunt_guide_sources import catalog_sources, source_line
from insight.hunt_queries import TEMPLATES
from insight.hunt_verify import current_evidence
from insight.models import ActorDocument, AuditEvent, Document, DocumentTechnique
from insight.services import fold
from insight.services.hunt_guides import _guide_parts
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
    started = time.monotonic()
    result = measure.census()
    assert time.monotonic() - started < measure.MAX_SECONDS
    assert result['format'] == 'insight-guide-census-5'
    assert result['now'] == measure.CENSUS_NOW.isoformat() == '2026-12-22T12:00:00+00:00'
    assert {item['tier'] for item in result['verification_records'].values()} == {'silver'}
    assert {item['verified_on'] for item in result['verification_records'].values()} == {'2026-12-21'}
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
            assert score['policy'] == 'guide-quality-evidence-2'
            assert score['status'] == 'scored'
            assert 0 <= score['score'] <= 100
            # No gold review exists, so verification never exceeds silver's half credit.
            verification = score['components']['verification']
            assert verification['numerator'] * 2 <= verification['denominator']
            assert score['score_units'] == sum(part['score_units'] for part in score['components'].values())
            tiers = metrics['runnable_hunts_by_tier']
            assert tiers['status'] == 'r21_effective_tier'
            assert tiers['gold'] == tiers['gold_examples'] == 0  # no gold review has been recorded
            assert tiers['silver'] == tiers['template_hunts'] == len(tiers['silver_template_ids'])
            assert tiers['silver_examples'] == metrics['query_examples']
            assert tiers['unrated_examples'] == 0
            assert tiers['printed_hunts'] == tiers['template_hunts'] + tiers['planning_only_hunts']
            assert not tiers['queries_executed']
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
    for dataset, kind, ref, playbooks, covered, available, points, silver in (
        ('empty', 'actor', 'G1045', 1, 1, 58, 82.5, ['password-filter']),
        ('empty', 'actor', 'G0046', 2, 3, 67, 90, ['encoded-powershell', 'run-key']),
        ('empty', 'industry', 'telecommunications', 0, 0, 319, 15, []),
        ('seeded', 'actor', 'G1045', 2, 2, 74, 90, ['encoded-powershell', 'run-key']),
        ('seeded', 'actor', 'G0046', 2, 3, 80, 90, ['encoded-powershell', 'run-key']),
        ('seeded', 'industry', 'telecommunications', 0, 0, 325, 15, []),
    ):
        sample = worked[dataset, kind, ref]
        assert sample['runnable_hunts_by_tier']['silver_template_ids'] == silver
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
    _assert_tier_totals(result)


# guides, with silver/gold hunts, printed hunts, template hunts, planning-only hunts, silver, silver examples
EXPECTED_TIERS = {
    'empty': {
        'actor': (178, 129, 261, 212, 49, 212, 848),
        'industry': (15, 0, 15, 0, 15, 0, 0),
        'software': (842, 0, 842, 0, 842, 0, 0),
        'theme': (13, 0, 13, 0, 13, 0, 0),
        **dict.fromkeys(SAVED_KINDS, (0, 0, 0, 0, 0, 0, 0)),
    },
    'seeded': {
        'actor': (178, 178, 392, 392, 0, 392, 1568),
        'industry': (15, 0, 15, 0, 15, 0, 0),
        'software': (842, 0, 842, 0, 842, 0, 0),
        'theme': (13, 0, 13, 0, 13, 0, 0),
        **dict.fromkeys(SAVED_KINDS, (1, 0, 1, 0, 1, 0, 0)),
    },
}


def _assert_tier_totals(result: dict[str, Any]) -> None:
    """R01: printed hunts by current R21 tier for all nine kinds on both databases."""
    state = result['tiers']
    assert state['log_events'] == 8
    assert state['effective'] == {'bronze': 0, 'silver': 8, 'gold': 0}
    assert state['hidden_templates'] == []
    assert len(state['printed_templates']) == 8
    assert all(item['hidden_reason'] is None and item['printed'] for item in state['templates'].values())
    assert {item['eligible_tier'] for item in state['templates'].values()} == {'gold'}
    keys = ('guides', 'guides_with_tiered_hunts', 'printed_hunts', 'template_hunts', 'planning_only_hunts')
    for dataset, kinds in EXPECTED_TIERS.items():
        by_kind = result['tier_summary'][dataset]['by_kind']
        assert set(by_kind) == set(kinds)
        assert len(kinds) == 9
        for kind, expected in kinds.items():
            block = by_kind[kind]
            assert (*(block[key] for key in keys), block['silver'], block['silver_examples']) == expected
            assert block['gold'] == block['gold_examples'] == block['unrated_examples'] == 0
        overall = result['tier_summary'][dataset]['all']
        assert overall['silver'] == sum(block[5] for block in kinds.values())
        assert (
            result['archetype_summary']['by_dataset'][dataset]['by_archetype']['ics'][
                'runnable_hunts_by_tier'
            ]['status']
            == 'r21_effective_tier'
        )


def test_mixed_gold_and_silver_hunts_count_as_one_tiered_guide() -> None:
    """Keep hunt and example counts distinct without recording a gold review."""
    hypotheses = (Hypothesis('Review synthetic evidence.'),)

    def template_hunt(key: str, count: int) -> PlannedHunt:
        examples = tuple(
            DetectionExample(f'{key}-{i}', 'Example', 'spl', f'index={key}{i}') for i in range(count)
        )
        return PlannedHunt(key, key, hypotheses, template_id=key, detections=examples)

    hunts = (
        template_hunt('zulu', 1),
        template_hunt('bravo', 3),
        template_hunt('alpha', 3),
        PlannedHunt('plan', 'Planning only', hypotheses),
    )
    sections = tuple(
        LegacyPlaybookSection(
            hunt.title, (), tuple(GuideQuery(d.title, d.language, d.text) for d in hunt.detections)
        )
        for hunt in hunts
        if hunt.template_id
    )
    guide = HuntGuide(
        'actor',
        'G9001',
        'Synthetic guide',
        'Mixed tiers',
        'CLEAR',
        FIXED_NOW.isoformat(),
        sections,
        hunts=hunts,
    )
    tiers = {'alpha': 'gold', 'bravo': 'silver', 'zulu': 'gold'}
    with isolated_catalog() as catalog:
        metrics = measure.metrics(guide, Subject('actor', guide.ref), (), catalog, tiers=tiers)
    counts = {
        'status': 'r21_effective_tier',
        'printed_hunts': 4,
        'template_hunts': 3,
        'planning_only_hunts': 1,
        'silver': 1,
        'gold': 2,
        'silver_examples': 3,
        'gold_examples': 4,
        'unrated_examples': 0,
        'queries_executed': False,
    }
    assert metrics['runnable_hunts_by_tier'] == {
        **counts,
        'silver_template_ids': ['bravo'],
        'gold_template_ids': ['alpha', 'zulu'],
    }
    rows = [
        {
            'dataset': 'seeded',
            'kind': guide.kind,
            'ref': guide.ref,
            'status': 'built',
            'archetypes': ['ecrime'],
            'metrics': metrics,
        }
    ]
    expected = {**counts, 'guides': 1, 'guides_with_tiered_hunts': 1}
    summary = guide_tiers.summarize_tiers(rows)['seeded']
    assert summary['all'] == summary['by_kind']['actor'] == expected
    archetypes = summarize_coverage(rows)['by_dataset']['seeded']['by_archetype']
    assert archetypes['ecrime']['runnable_hunts_by_tier'] == expected


def _amber_report(db: Any, technique_ids: list[str]) -> None:
    """A report above the census limit, tagged with every template technique and linked to one actor."""
    when = '2026-12-02T12:00:00+00:00'
    body = 'Synthetic AMBER census report. ' + ' '.join(technique_ids)
    digest = hashlib.sha256(body.encode()).hexdigest()
    report = fixture_id('amber-report')
    db.add(
        Document(
            id=report, fingerprint=digest, content_hash=digest, title='Hidden synthetic report', body=body,
            source_name='Synthetic census fixture', tlp='AMBER', created_at=when, search_text=fold(body),
        )
    )  # fmt: skip
    db.flush()
    for tid in technique_ids:
        db.add(
            DocumentTechnique(
                id=fixture_id(f'amber-tag:{tid}'), document_id=report, technique_id=tid, source='report',
                status='tagged', evidence=tid, actor='test:census', created_at=when,
            )
        )  # fmt: skip
    db.add(
        ActorDocument(
            id=fixture_id('amber-actor'), group_ref='G1045', document_id=report, tlp='AMBER',
            note='Synthetic association only.', created_at=when, actor='test:census',
        )
    )  # fmt: skip
    db.flush()


def test_hidden_tlp_evidence_cannot_add_or_change_tiered_hunts() -> None:
    """Regression: an AMBER report must not change what a CLEAR census counts as printed hunts."""
    tiers = measure.template_tier_map(template_tiers())
    technique_ids = sorted({tid for template in TEMPLATES for tid in template.technique_ids})
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=True, now=FIXED_NOW) as db:
        before = hunt_tiers(_guide_parts(db, 'actor', 'G1045', max_tlp='CLEAR', now=FIXED_NOW)[0], tiers)
        _amber_report(db, technique_ids)
        after = hunt_tiers(_guide_parts(db, 'actor', 'G1045', max_tlp='CLEAR', now=FIXED_NOW)[0], tiers)
        visible = hunt_tiers(_guide_parts(db, 'actor', 'G1045', max_tlp='AMBER', now=FIXED_NOW)[0], tiers)
    assert after == before
    assert visible['silver_template_ids'] != before['silver_template_ids']  # the hidden report matters


STALE = """
import json, sys
import insight.hunt_verify as verify
documents = dict(verify.current_evidence())
documents['run-key'] = {**documents['run-key'], 'template_sha256': '0' * 64}
verify.current_evidence = lambda: documents
import insight.hunt_events  # binds the stale evidence before the guide projection is built
from scripts import measure_hunt_guides as measure
from tests.quality.fixture_db import subjects
keep = {'G1045', 'G0046', 'telecommunications'}
measure.subjects = lambda catalog: tuple(
    s for s in subjects(catalog) if s.ref in keep or s.kind == 'document'
)
result = measure.census()
print(json.dumps({'tiers': result['tiers'], 'summary': result['tier_summary'],
                  'ids': sorted({i for r in result['guides'] if r['metrics']
                                 for i in r['metrics']['runnable_hunts_by_tier']['silver_template_ids']})}))
"""


def test_stale_evidence_hides_the_template_from_guides_and_counts() -> None:
    """R21's gate runs at import, so stale evidence is planted before Insight builds its projection."""
    process = subprocess.run(
        [sys.executable, '-c', textwrap.dedent(STALE)],
        cwd=ROOT,
        env={**os.environ, 'PYTHONPATH': os.pathsep.join((str(ROOT / 'src'), str(ROOT)))},
        capture_output=True,
        text=True,
        timeout=125,
        check=True,
    )
    result = json.loads(process.stdout)
    run_key = result['tiers']['templates']['run-key']
    assert (run_key['recorded_tier'], run_key['effective_tier'], run_key['printed']) == (
        'silver',
        'bronze',
        False,
    )
    assert run_key['hidden_reason'] == 'stale_evidence'
    assert result['tiers']['hidden_templates'] == ['run-key']
    assert result['tiers']['effective'] == {'bronze': 1, 'silver': 7, 'gold': 0}
    assert 'run-key' not in result['ids']
    assert 'encoded-powershell' in result['ids']
    assert result['ids'] == ['encoded-powershell', 'password-filter']
    # G1045 regains a slot: password-filter is selected in place of the hidden run-key hunt.
    assert result['summary']['seeded']['by_kind']['actor']['silver'] == 3


def test_census_refuses_a_printed_hunt_without_a_current_tier() -> None:
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=True, now=FIXED_NOW) as db:
        guide = _guide_parts(db, 'actor', 'G1045', max_tlp='CLEAR', now=FIXED_NOW)[0]
    tiers = measure.template_tier_map(template_tiers())
    with pytest.raises(RuntimeError, match='without a current silver or gold tier'):
        hunt_tiers(guide, {**tiers, 'run-key': 'bronze'})
    with pytest.raises(RuntimeError, match='without a current silver or gold tier'):
        hunt_tiers(guide, {})


def test_hidden_reasons_and_projection_disagreement(monkeypatch: pytest.MonkeyPatch) -> None:
    event = latest('run-key')
    assert event is not None
    assert guide_tiers._hidden_reason('run-key', 'silver', 'silver') is None
    assert guide_tiers._hidden_reason('run-key', 'bronze', 'silver') == 'metadata_not_printable'
    monkeypatch.setattr(guide_tiers, 'latest', lambda _: None)
    assert guide_tiers._hidden_reason('run-key', 'silver', 'bronze') == 'bronze'
    monkeypatch.setattr(guide_tiers, 'latest', lambda _: event)
    assert guide_tiers._hidden_reason('run-key', 'silver', 'bronze') == 'evidence_no_longer_supports_tier'
    stale = {**current_evidence(), 'run-key': {'changed': True}}
    monkeypatch.setattr(guide_tiers, 'current_evidence', lambda: stale)
    assert guide_tiers._hidden_reason('run-key', 'silver', 'bronze') == 'stale_evidence'
    monkeypatch.undo()
    monkeypatch.setattr(guide_tiers, 'TEMPLATES', ())
    with pytest.raises(RuntimeError, match='disagree with current R21 tiers'):
        template_tiers()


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
