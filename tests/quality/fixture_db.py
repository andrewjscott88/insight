"""Disposable, deterministic hunt-guide census inputs; never open a configured database."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy.orm import Session

from insight import services
from insight.industries import INDUSTRIES
from insight.models import (
    ActorDocument,
    AuditEvent,
    Campaign,
    Document,
    DocumentTechnique,
    Entity,
    KEVRecord,
    Observation,
    SoftwareDocument,
    ThreatLink,
    database,
)
from insight.themes import THEMES
from insight.threat_library import Library, library

FIXED_NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)
FIXTURE_VERSION = 'guide-census-fixture-1'
SAVED_KINDS = frozenset({'document', 'cve', 'exploit', 'indicator', 'campaign'})
CVE = 'CVE-2099-99999'
INDICATOR = 'census.example.com'
REPORT_URL = 'https://census.example.com/synthetic-report'
CAMPAIGN_DESCRIPTION = 'A synthetic campaign for measuring saved-evidence hunt plans.'


def fixture_id(label: str) -> str:
    return str(uuid5(NAMESPACE_URL, f'{FIXTURE_VERSION}:{label}'))


@dataclass(frozen=True)
class Subject:
    kind: str
    ref: str
    description: str = ''
    references: tuple[str, ...] = ()
    technique_ids: tuple[str, ...] = ()


def subjects(catalog: Library) -> tuple[Subject, ...]:
    """Enumerate the complete bundled catalog, bypassing the interactive picker's 50-row cap."""
    found = [
        Subject(
            'actor',
            group.id,
            group.description,
            tuple(sorted({group.url, *(r.url for r in group.references)})),
            group.techniques,
        )
        for group in catalog.groups.values()
    ]
    found.extend(
        Subject('software', item.id, item.description, (item.url,), item.techniques)
        for item in catalog.software.values()
    )
    found.extend(
        Subject('theme', t.key, ' '.join((t.what, t.impact, t.check)), technique_ids=t.hunt_techniques)
        for t in THEMES
    )
    for industry in INDUSTRIES:
        groups = catalog.groups_for(industry.key)
        references = {
            url
            for group in groups
            for url in (
                group.url,
                *(r.url for r in group.references),
                *(claim.url for claim in group.claims_for(industry.key)),
            )
            if url
        }
        technique_ids = {tid for group in groups for tid in group.techniques}
        found.append(
            Subject(
                'industry',
                industry.key,
                industry.covers,
                tuple(sorted(references)),
                tuple(sorted(technique_ids)),
            )
        )
    found.extend(
        (
            Subject('document', fixture_id('report')),
            Subject('cve', CVE),
            Subject('exploit', CVE),
            Subject('indicator', fixture_id('indicator')),
            Subject('campaign', fixture_id('campaign'), CAMPAIGN_DESCRIPTION),
        )
    )
    return tuple(sorted(found, key=lambda s: (s.kind, s.ref)))


@contextmanager
def isolated_catalog() -> Iterator[Library]:
    """Use only bundled data and refuse sockets, restoring the caller's environment afterwards."""
    with TemporaryDirectory(prefix='insight-guide-census-') as directory, ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {'INSIGHT_DATA_DIR': directory}))
        for target in ('socket.getaddrinfo', 'socket.socket.connect', 'socket.socket.connect_ex'):
            stack.enter_context(patch(target, side_effect=RuntimeError('The guide census is offline')))
        library.cache_clear()
        try:
            yield library()
        finally:
            library.cache_clear()


def _seed(db: Session, catalog: Library, now: datetime) -> None:
    """One explicit synthetic report links to each catalog subject; it is never a real attribution."""
    when = (now - timedelta(days=1)).isoformat()
    report_id, campaign_id = fixture_id('report'), fixture_id('campaign')
    techniques = tuple(
        dict.fromkeys(('T1059.001', 'T1003.001', 'T1053.005', 'T1547.001', *sorted(catalog.techniques)[:13]))
    )
    body = ' '.join(
        (
            'Synthetic census only; no claim about real activity.',
            CVE,
            INDICATOR,
            *techniques,
            *(word for theme in THEMES for word in theme.words),
            *(industry.covers for industry in INDUSTRIES),
        )
    )
    digest = hashlib.sha256(body.encode()).hexdigest()
    db.add(
        Document(
            id=report_id,
            fingerprint=digest,
            content_hash=digest,
            title='Synthetic hunt-guide census sample',
            body=body,
            source_name='Synthetic census fixture',
            source_url=REPORT_URL,
            tlp='CLEAR',
            created_at=when,
            search_text=services.fold(body),
        )
    )
    db.add(
        Campaign(
            id=campaign_id,
            name='Synthetic census campaign',
            description=CAMPAIGN_DESCRIPTION,
            tlp='CLEAR',
            created_at=when,
            updated_at=when,
            actor='test:census',
        )
    )
    for kind, value, label in (('cve', CVE, 'cve'), ('domain', INDICATOR, 'indicator')):
        db.add(Entity(id=fixture_id(label), kind=kind, value=value))
    db.flush()
    for kind, value, label in (('cve', CVE, 'cve'), ('domain', INDICATOR, 'indicator')):
        start = body.index(value)
        db.add(
            Observation(
                id=fixture_id(f'observation:{kind}'),
                document_id=report_id,
                entity_id=fixture_id(label),
                evidence=value,
                start_offset=start,
                end_offset=start + len(value),
                review_status='accepted',
                reviewed_at=when,
            )
        )
    for tid in techniques:
        db.add(
            DocumentTechnique(
                id=fixture_id(f'tag:{tid}'),
                document_id=report_id,
                technique_id=tid,
                source='report',
                status='tagged',
                evidence=tid,
                actor='test:census',
                created_at=when,
            )
        )
    db.add(
        KEVRecord(
            cve=CVE,
            vendor='Synthetic vendor',
            product='Synthetic gateway',
            date_added=when[:10],
            due_date=now.date().isoformat(),
            required_action='Fixture only.',
        )
    )
    for group_id in sorted(catalog.groups):
        db.add(
            ActorDocument(
                id=fixture_id(f'actor:{group_id}'),
                group_ref=group_id,
                document_id=report_id,
                tlp='CLEAR',
                note='Synthetic association only.',
                created_at=when,
                actor='test:census',
            )
        )
    for item in sorted(catalog.software.values(), key=lambda s: s.id):
        db.add(
            SoftwareDocument(
                id=fixture_id(f'software:{item.id}'),
                software_id=item.id,
                software_name=item.name,
                software_type=item.type,
                document_id=report_id,
                tlp='CLEAR',
                created_at=when,
                updated_at=when,
                actor='test:census',
            )
        )
    db.add(
        ThreatLink(
            id=fixture_id('campaign-report'),
            campaign_id=campaign_id,
            document_id=report_id,
            tlp='CLEAR',
            created_at=when,
            updated_at=when,
            actor='test:census',
        )
    )
    db.add(
        AuditEvent(
            id=fixture_id('audit'),
            action='quality.fixture',
            object_id=FIXTURE_VERSION,
            detail='Synthetic in-memory guide census inputs',
            actor='test:census',
            created_at=when,
        )
    )
    db.flush()


@contextmanager
def fixture_db(catalog: Library, *, seeded: bool, now: datetime) -> Iterator[Session]:
    """Fully migrated in-memory SQLite only; dispose it on success or failure."""
    engine, sessions = database('sqlite://')
    try:
        with sessions.begin() as db:
            if seeded:
                _seed(db, catalog, now)
            yield db
    finally:
        engine.dispose()
