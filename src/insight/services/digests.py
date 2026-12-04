"""Bounded, read-only digest facts. No watch terms, notes, fetching, or writes."""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from ..digest_eligibility import article_eligibility
from ..digest_types import Cadence, Digest
from ..models import Document, DocumentTechnique, Entity, KEVRecord, Observation, SourceRun
from ..source_registry import SOURCES, Source, in_use
from ..themes import THEMES
from .brief import KEV_SOURCE, SCORED_SOURCES, BriefDocument, BriefKev
from .common import fold, like_pattern
from .lookups import cve_scores
from .sources import source_switches
from .techniques import TAGGED
from .tlp import _visible

if TYPE_CHECKING:
    from ..digest_facts import DigestData

_REPORT_CAP = 10_000
_MENTION_CAP = 20_000
_KEV_CAP = 1_000


def _summary(title: str, body: str) -> str:
    """Remove the RSS connector's repeated title; a title alone is not summary evidence."""
    return body.removeprefix(title + '\n\n')[:1_000] if body != title else ''


def _configured(source: Source) -> bool:
    """Presence only, matching connector requirements; never expose or validate a credential here."""
    if source.kind == 'abusech':
        return bool(os.environ.get('INSIGHT_ABUSECH_AUTH_KEY', ''))
    if source.kind == 'otx':
        return bool(os.environ.get('INSIGHT_OTX_API_KEY', '').strip())
    return True


def _checks(db: Session, end: str) -> tuple[tuple[str, str, str, str, str], ...]:
    switches = source_switches(db)
    used = [source for source in SOURCES.values() if in_use(source, switches)]
    checks = {}
    for key, attempt, success in db.execute(
        select(
            SourceRun.source_key,
            func.max(SourceRun.created_at),
            func.max(case((SourceRun.status == 'success', SourceRun.created_at), else_=None)),
        )
        .where(SourceRun.source_key.in_([s.key for s in used]), SourceRun.created_at < end)
        .group_by(SourceRun.source_key)
    ):
        status = db.scalar(
            select(SourceRun.status)
            .where(
                SourceRun.source_key == key,
                SourceRun.created_at == attempt,
            )
            .order_by(SourceRun.id)
            .limit(1)
        )
        checks[key] = (attempt or '', status or '', success or '')
    return tuple(
        (s.key, s.name, *checks.get(s.key, ('', '', '')))
        if _configured(s)
        else (s.key, s.name, '', 'not-configured', '')
        for s in used
    )


def _gather(
    db: Session, start: datetime, end: datetime, max_tlp: str | None, previous_cutoff: str | None = None
) -> DigestData:
    from ..brief_facts import DEMO
    from ..digest_facts import DigestData

    watch_start = end - timedelta(days=7)
    period_history = min(start - (end - start) * 4, watch_start)
    history = period_history.isoformat()
    if previous_cutoff is not None:
        history = min(history, previous_cutoff)
    # Known dates have day precision. Include older received reports which become eligible during
    # this period; RSS dates were not persisted and must never be guessed from their titles.
    day = period_history.date()
    day_end = (end - timedelta(microseconds=1)).date() + timedelta(days=1)
    release_lines: list[ColumnElement[bool]] = []
    while day < day_end:
        prefix = 'Released ' + day.isoformat()
        release_lines.extend((Document.body.like(prefix + '%'), Document.body.like('%\n' + prefix + '%')))
        day += timedelta(days=1)
    publisher_date = or_(
        and_(
            KEVRecord.date_added >= period_history.date().isoformat(),
            KEVRecord.date_added < day_end.isoformat(),
        ),
        and_(Document.source_key.in_(SCORED_SOURCES), or_(*release_lines)),
    )
    window = [
        Document.is_current.is_(True),
        or_(Document.created_at >= history, publisher_date),
        Document.created_at < end.isoformat(),
        *_visible(max_tlp),
    ]
    joined = and_(
        Document.source_key == KEV_SOURCE,
        Document.external_id == KEVRecord.cve,
        KEVRecord.changed_at < end.isoformat(),
    )
    rows = db.execute(
        select(
            Document.id,
            Document.title,
            Document.source_name,
            Document.source_key,
            Document.created_at,
            func.coalesce(KEVRecord.date_added, ''),
            Document.tlp,
            case((Document.source_key.in_(SCORED_SOURCES), Document.body), else_=''),
            Document.source_url,
            func.substr(Document.body, 1, 1_302),
        )
        .outerjoin(KEVRecord, joined)
        .where(*window)
        .order_by(Document.created_at.desc(), Document.id)
        .limit(_REPORT_CAP + 1)
    ).all()
    truncated = len(rows) > _REPORT_CAP
    rows = rows[:_REPORT_CAP]
    ids = [row[0] for row in rows]
    documents = tuple(
        BriefDocument(i, t, n, k, c, p[:10], b, u, _summary(t, summary))
        for i, t, n, k, c, p, _, b, u, summary in rows
    )
    themes = {}
    tagged = list(
        db.execute(
            select(DocumentTechnique.document_id, DocumentTechnique.technique_id).where(
                DocumentTechnique.document_id.in_(ids),
                DocumentTechnique.status == TAGGED,
            )
        )
    )
    for theme in THEMES:
        matches = set(
            db.scalars(
                select(Document.id).where(
                    Document.id.in_(ids),
                    or_(
                        *(Document.search_text.like(like_pattern(fold(w)), escape='\\') for w in theme.words)
                    ),
                )
            )
        )
        themes[theme.key] = matches | {doc for doc, technique in tagged if theme.has_technique(technique)}
    from ..digest_facts import _context_documents

    # The pure eligibility rule also admits trusted publisher dates from older received reports.
    # Use a temporary data view so mention gathering and composition cannot disagree on the watch set.
    context = DigestData(documents, {}, {}, {}, (), {}, (), '')
    context_ids = list(_context_documents(context, watch_start, end))
    pairs = list(
        db.execute(
            select(Observation.document_id, Entity.value)
            .join(Entity, Observation.entity_id == Entity.id)
            .where(
                Observation.document_id.in_(context_ids),
                Observation.review_status != 'rejected',
                Entity.kind == 'cve',
            )
            .distinct()
            .order_by(Entity.value, Observation.document_id)
            .limit(_MENTION_CAP + 1)
        )
    )
    truncated |= len(pairs) > _MENTION_CAP
    mentions: dict[str, set[str]] = {}
    for doc, cve in pairs[:_MENTION_CAP]:
        if re.fullmatch(r'CVE-\d{4}-\d{4,}', cve) and len(cve) <= 40:
            mentions.setdefault(cve, set()).add(doc)
    records = list(
        db.scalars(
            select(KEVRecord)
            .where(
                or_(KEVRecord.date_added >= watch_start.date().isoformat(), KEVRecord.cve.in_(mentions)),
                KEVRecord.changed_at < end.isoformat(),
            )
            .order_by(KEVRecord.date_added.desc(), KEVRecord.cve)
            .limit(_KEV_CAP + 1)
        )
    )
    truncated |= len(records) > _KEV_CAP
    kev = tuple(
        BriefKev(k.cve, k.vendor, k.product, k.date_added, k.due_date, '', ransomware=k.ransomware)
        for k in records[:_KEV_CAP]
        if re.fullmatch(r'CVE-\d{4}-\d{4,}', k.cve)
    )
    first = db.execute(
        select(
            Document.created_at,
            Document.title,
            Document.source_name,
            Document.id,
            Document.tlp,
            Document.source_key,
            Document.source_url,
            func.substr(Document.body, 1, 1_302),
        )
        .where(
            Document.is_current.is_(True),
            Document.created_at < end.isoformat(),
            *_visible(max_tlp),
        )
        .order_by(Document.created_at, Document.id)
        .limit(_REPORT_CAP + 1)
    ).all()
    oldest = next(
        (
            (created, key, label)
            for created, title, source, key, label, source_key, url, summary in first
            if (title, source) not in DEMO
            and article_eligibility(
                BriefDocument(key, title, source, source_key, created, '', '', url, _summary(title, summary))
            ).eligible
        ),
        None,
    )
    truncated |= oldest is None and len(first) > _REPORT_CAP
    return DigestData(
        documents,
        {r[0]: r[6] for r in rows},
        themes,
        mentions,
        kev,
        cve_scores(db, set(mentions) | {k.cve for k in kev}),
        _checks(db, end.isoformat()),
        oldest[0] if oldest else '',
        truncated,
        (oldest[1], oldest[2]) if oldest else None,
        previous_cutoff=previous_cutoff,
    )


def digest_preview(
    db: Session,
    *,
    cadence: Cadence,
    max_tlp: str | None,
    now: datetime | None = None,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
) -> Digest:
    """Build from stored facts within exact UTC bounds; explicit bounds support local calendar editions.

    All intervals are half-open. A historical cutoff uses only currently stored revisions and cached facts
    known by that cutoff; it cannot reconstruct superseded catalog/cache versions. Saved editions preserve
    what was actually issued. Neither preview nor publication syncs a source or calls an enrichment provider.
    """
    from ..digest import compose
    from .digest_editions import _previous_cutoff

    if cadence not in ('daily', 'weekly'):
        raise ValueError('Choose a daily or weekly digest')
    generated = now or datetime.now(UTC)
    end = window_end or generated
    start = window_start or end - timedelta(days=1 if cadence == 'daily' else 7)
    if any(value.tzinfo is None for value in (start, end, generated)):
        raise ValueError('Digest times must include a timezone')
    start, end, generated = (value.astimezone(UTC) for value in (start, end, generated))
    if not start < end <= generated or end - start > timedelta(days=8):
        raise ValueError('Digest window must end by now and cover at most eight days')
    previous = _previous_cutoff(db, cadence, end, max_tlp=max_tlp)
    return compose(
        _gather(db, start, end, max_tlp, previous), cadence=cadence, start=start, end=end, as_of=generated
    )
