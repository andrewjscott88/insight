"""Measure all hunt-guide kinds on disposable empty and synthetic databases (R01 and partial R02).

    python scripts/measure_hunt_guides.py --output guide-census.json

Only bundled catalogs and synthetic in-memory databases are used. The versioned partial quality score
measures documentation coverage, not efficacy, backend query execution or tenant readiness. Printed hunts
are counted by their current R21 tier; a tier is not a query run on real data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any

from insight import actor_archetypes
from insight.hunt_guide import HuntGuide
from insight.hunt_guide_coverage import guide_coverage
from insight.hunt_guide_sources import source_line
from insight.services.hunt_guides import _guide_parts
from insight.threat_library import Library

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.quality.fixture_db import (
    FIXTURE_VERSION,
    SAVED_KINDS,
    Subject,
    fixture_db,
    isolated_catalog,
    subjects,
)

from scripts import guide_quality_evidence as evidence_policy
from scripts.guide_archetypes import summarize_coverage
from scripts.guide_quality import summarize
from scripts.guide_tiers import hunt_tiers, summarize_tiers, template_tiers

FORMAT = 'insight-guide-census-5'
#: Census clock. Format 4 used FIXED_NOW (4 December 2026), which predates every R21 verification event
#: (21 December 2026), so no verification could exist at that time. Format 5 measures on 22 December. Guide
#: content is identical at both times; only scoring evidence and the recorded time differ (ADR 0088).
CENSUS_NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)
MAX_SECONDS = 120
HISTORICAL_COUNTS = {'actor': 178, 'theme': 13, 'industry': 15, 'software': 842}
_TECHNIQUE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
_URL = re.compile(r'https?://[^\s<>]+')


def _available(catalog: Library, technique_ids: Iterable[str]) -> tuple[set[str], set[str]]:
    """All mapped sources before display caps; mirror the guide's explicit parent fallback."""
    logs: set[str] = set()
    references: set[str] = set()
    for tid in technique_ids:
        references.add(f'https://attack.mitre.org/techniques/{tid.replace(".", "/")}/')
        context = catalog.techniques.get(tid)
        if (context is None or not context.detections) and '.' in tid:
            context = catalog.techniques.get(tid.split('.')[0])
        if context is not None:
            for detection in context.detections:
                references.add(detection.url)
                logs.update(catalog.data_components.get(c, c) for c in detection.components)
                logs.update(detection.log_sources)
    return logs, references


def metrics(
    guide: HuntGuide,
    subject: Subject,
    technique_ids: Iterable[str],
    catalog: Library,
    report_urls: Iterable[str] = (),
    tiers: dict[str, str] | None = None,
    records: dict[str, evidence_policy.VerificationRecord] | None = None,
    now: datetime = CENSUS_NOW,
) -> dict[str, Any]:
    """Count what the bounded DTO actually prints, keeping unknown verification states explicit."""
    known = set(technique_ids) | set(subject.technique_ids)
    logs, references = _available(catalog, known)
    references.update(url for url in (*subject.references, *report_urls) if url)
    sections = {section.title: section for section in guide.sections}
    lines = [line for section in guide.sections for line in section.lines]
    printed = ' '.join(' '.join(text.split()) for text in (guide.title, guide.summary, *lines))
    shown_urls = {url.rstrip('.,;') for line in lines for url in _URL.findall(line)}
    log_section = sections.get('Logs and data to gather')
    shown_logs = set(log_section.lines) & logs if log_section else set()
    technique_section = sections.get('Techniques and sources')
    shown_ids = {
        match.group()
        for line in (technique_section.lines if technique_section else ())
        if (match := _TECHNIQUE.match(line))
    }
    if extra := sections.get('Additional report techniques'):
        shown_ids.update(tid for line in extra.lines for tid in _TECHNIQUE.findall(line))
    covered = {
        tid
        for line in lines
        if line.startswith('Exact technique matches: ')
        for tid in _TECHNIQUE.findall(line)
    }
    if guide.hunts:
        covered = {row.id for row in guide_coverage(guide).techniques if row.hunt_status == 'example_shown'}
    examples = [query for section in guide.sections for query in section.queries]
    description = ' '.join(subject.description.split())
    source_section = sections.get('Catalog sources')
    printed_sources = set(source_section.lines) if source_section else set()
    group = catalog.groups.get(subject.ref) if subject.kind == 'actor' else None
    catalog_references = (
        {f'attack:{group.id}:reference:{number}' for number in range(1, len(group.references) + 1)}
        if group
        else set()
    )
    return {
        'playbooks': sum(bool(section.queries) for section in guide.sections),
        'query_examples': len(examples),
        'query_examples_by_language': dict(sorted(Counter(q.language for q in examples).items())),
        'runnable_hunts_by_tier': hunt_tiers(
            guide, tiers if tiers is not None else template_tier_map(template_tiers())
        ),
        'techniques': {
            'available': len(known),
            'shown': len(shown_ids),
            'playbook_covered': len(covered),
            'available_ids': sorted(known),
            'shown_ids': sorted(shown_ids),
            'playbook_covered_ids': sorted(covered),
        },
        'log_sources': {
            'shown': len(shown_logs),
            'available': len(logs),
            'shown_values': sorted(shown_logs),
            'available_values': sorted(logs),
        },
        'references': {
            'shown': len(shown_urls & references),
            'available': len(references),
            'additional_shown': len(shown_urls - references),
            'shown_urls': sorted(shown_urls),
            'available_urls': sorted(references),
        },
        'catalog_references': {
            'available': len(catalog_references),
            'shown': sum(
                source.source_id in catalog_references and source_line(source) in printed_sources
                for source in guide.catalog_sources
            ),
            'scope': 'Actor citation associations; primary catalog profiles excluded',
        },
        'description': {
            'available_characters': len(description),
            'complete_shown': description in printed if description else None,
        },
        'gqs': evidence_policy.score_guide(
            asdict(guide),
            now=now,
            records=records if records is not None else evidence_policy.current_records(now),
        ),
    }


def template_tier_map(state: dict[str, Any]) -> dict[str, str]:
    return {name: item['effective_tier'] for name, item in state['templates'].items()}


def census(now: datetime = CENSUS_NOW) -> dict[str, Any]:
    """Build every catalog choice twice and attempt saved-subject samples even on the empty database."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError('The census time needs an explicit UTC offset')
    now = now.astimezone(UTC)
    started = time.monotonic()
    rows: list[dict[str, Any]] = []
    tier_state = template_tiers()
    tier_map = template_tier_map(tier_state)
    records = evidence_policy.current_records(now)
    with isolated_catalog() as catalog:
        choices = subjects(catalog)
        counts = Counter(subject.kind for subject in choices)
        for seeded in (False, True):
            dataset = 'seeded' if seeded else 'empty'
            with fixture_db(catalog, seeded=seeded, now=now) as db:
                for subject in choices:
                    if time.monotonic() - started >= MAX_SECONDS:
                        raise RuntimeError('The complete guide census exceeded its 120-second budget')
                    row: dict[str, Any] = {'dataset': dataset, 'kind': subject.kind, 'ref': subject.ref}
                    group = catalog.groups.get(subject.ref) if subject.kind == 'actor' else None
                    labels = group.archetypes if group else ()
                    row.update(
                        archetypes=[label.tag for label in labels],
                        archetype_evidence=[asdict(label) for label in labels],
                        archetype_status=(
                            'not_applicable'
                            if subject.kind != 'actor'
                            else 'curated_static'
                            if labels
                            else 'unclassified_no_mapping'
                        ),
                    )
                    try:
                        guide, reports, techniques, _ = _guide_parts(
                            db, subject.kind, subject.ref, max_tlp='CLEAR', now=now
                        )
                    except LookupError:
                        if seeded or subject.kind not in SAVED_KINDS:
                            raise
                        row.update(status='subject_missing', metrics=None)
                    else:
                        # The fixture has one known source URL. Read the selected report metadata only.
                        from insight.models import Document

                        report_urls = [
                            doc.source_url
                            for report in reports
                            if (doc := db.get(Document, report.document_id)) is not None
                        ]
                        row.update(
                            status='built',
                            tlp=guide.tlp,
                            metrics=metrics(
                                guide, subject, techniques, catalog, report_urls, tier_map, records, now
                            ),
                        )
                    rows.append(row)
        mapping = actor_archetypes.catalog()
        catalog_info = {
            'edition': catalog.edition,
            'attack_version': catalog.attack_version,
            'sha256': hashlib.sha256(files('insight').joinpath('data/actors.json').read_bytes()).hexdigest(),
            'counts': dict(sorted(counts.items())),
            'historical_catalog_counts': HISTORICAL_COUNTS,
            'historical_count_deltas': {
                kind: counts[kind] - value for kind, value in HISTORICAL_COUNTS.items()
            },
            'archetypes': {
                'version': mapping.version,
                'sha256': mapping.sha256,
                'reviewed_on': mapping.reviewed_on,
                'notice': mapping.notice,
                'taxonomy': dict(mapping.definitions),
                'attack_version': mapping.attack_version,
                'attack_source_url': mapping.attack_url,
                'attack_source_sha256': mapping.attack_sha256,
                'bundled_catalog_sha256': mapping.bundled_catalog_sha256,
            },
        }
    if time.monotonic() - started >= MAX_SECONDS:
        raise RuntimeError('The complete guide census exceeded its 120-second budget')
    return {
        'format': FORMAT,
        'fixture': FIXTURE_VERSION,
        'now': now.isoformat(),
        'max_tlp': 'CLEAR',
        'catalog': catalog_info,
        'scope': {
            'database': 'disposable-in-memory-sqlite',
            'network': False,
            'available': 'Full relevant bundled catalog plus selected fixture evidence, before display caps',
            'description': 'Full normalized catalog or campaign description; absent means not applicable',
            'references': 'Technique/detection, catalog and report URLs; other printed URLs are separate',
            'catalog_references': 'Actor citation associations, counting the same source for each actor',
            'tier_verification': 'Printed hunts by current R21 effective tier; a tier is not query execution',
            'quality_score': 'R02 evidence policy over printed hunts; not efficacy, execution or readiness',
            'quality_limits': 'Verification and freshness use R21 events up to the census time only',
            'archetypes': 'Static ID labels; overlapping operational tags, not attribution or query evidence',
        },
        'summary': {
            dataset: {
                kind: dict(
                    sorted(
                        Counter(
                            row['status'] for row in rows if row['dataset'] == dataset and row['kind'] == kind
                        ).items()
                    )
                )
                for kind in sorted(counts)
            }
            for dataset in ('empty', 'seeded')
        },
        'tiers': tier_state,
        'tier_summary': summarize_tiers(rows),
        'verification_records': {
            name: {
                'tier': record.tier,
                'verified_on': record.verified_on,
                'reason': record.reason,
                'future_events': record.future_events,
            }
            for name, record in records.items()
        },
        'quality_summary': summarize(
            rows, policy=evidence_policy.POLICY, status='scored_with_structured_evidence', maximum=100
        ),
        'archetype_summary': summarize_coverage(rows),
        'guides': rows,
    }


def _timestamp(value: str) -> datetime:
    try:
        when = datetime.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Use an ISO-8601 date and time with a UTC offset') from error
    if when.tzinfo is None or when.utcoffset() is None:
        raise argparse.ArgumentTypeError('The census time needs an explicit UTC offset')
    return when.astimezone(UTC)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Write JSON here; omit to print it on standard output')
    parser.add_argument('--now', type=_timestamp, default=CENSUS_NOW)
    args = parser.parse_args(argv)
    started = time.monotonic()
    result = census(args.now)
    content = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + '\n'
    if args.output:
        args.output.write_text(content, encoding='utf-8')
    else:
        print(content, end='')
    print(
        f'Measured {len(result["guides"])} guide attempts in {time.monotonic() - started:.2f}s',
        file=sys.stderr,
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
