"""Published public digests: fixed snapshots with live, fail-closed source visibility checks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import func, select, tuple_
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from ..digest_calendar import DigestCalendar, aware_utc, digest_cadence
from ..digest_types import Digest
from ..models import DigestEdition, Document, uid
from .audit import DEFAULT_ACTOR, audit
from .common import stamp
from .digests import digest_preview
from .tlp import visible_levels


@dataclass(frozen=True, slots=True)
class DigestEditionView:
    id: str
    cadence: str
    window_start: str
    window_end: str
    published_at: str
    timezone: str
    local_time: str
    status: str
    digest: Digest
    scheduled_for: str | None = None

    @property
    def archive_date(self) -> date:
        """The UTC day or Monday of the logical slot, including pre-slot editions."""
        return _archive_date(self.scheduled_for or self.window_end, self.cadence)


@dataclass(frozen=True, slots=True)
class DigestArchivePage:
    items: tuple[DigestEditionView, ...]
    next_offset: int | None


def _sources_visible(db: Session, digest: Digest) -> bool:
    """Check all contributors, including trend baselines, and the latest revision's handling label."""
    identifiers = list(set(digest.source_ids))
    for offset in range(0, len(identifiers), 200):
        wanted = identifiers[offset : offset + 200]
        documents = list(
            db.execute(
                select(Document.id, Document.tlp, Document.source_key, Document.external_id).where(
                    Document.id.in_(wanted)
                )
            )
        )
        if len(documents) != len(wanted) or any(d.tlp != 'CLEAR' for d in documents):
            return False
        items = {(d.source_key, d.external_id) for d in documents if d.source_key and d.external_id}
        if items:
            current = list(
                db.execute(
                    select(Document.tlp).where(
                        tuple_(Document.source_key, Document.external_id).in_(items),
                        Document.is_current.is_(True),
                    )
                )
            )
            if len(current) != len(items) or any(d.tlp != 'CLEAR' for d in current):
                return False
    return True


def _view(db: Session, row: DigestEdition, max_tlp: str | None) -> DigestEditionView:
    visible_levels(max_tlp)
    try:
        digest = Digest.model_validate_json(row.snapshot)
    except ValidationError as exc:
        raise LookupError('No such digest edition') from exc
    if (
        row.status != 'published'
        or digest.tlp != 'CLEAR'
        or digest.cadence != row.cadence
        or digest.window_start != row.window_start
        or digest.window_end != row.window_end
        or not _sources_visible(db, digest)
    ):
        raise LookupError('No such digest edition')
    return DigestEditionView(
        row.id,
        row.cadence,
        row.window_start,
        row.window_end,
        row.published_at,
        row.timezone,
        row.local_time,
        row.status,
        digest,
        row.scheduled_for,
    )


def _previous_cutoff(db: Session, cadence: str, end: datetime, *, max_tlp: str | None) -> str | None:
    """An earlier visible edition only; hidden snapshots must not reveal their dates through deltas."""
    candidates = db.scalars(
        select(DigestEdition)
        .where(
            DigestEdition.cadence == cadence,
            DigestEdition.status == 'published',
            DigestEdition.window_end < stamp(end),
            DigestEdition.published_at < stamp(end),
        )
        .order_by(DigestEdition.window_end.desc(), DigestEdition.id)
        .limit(20)
        .execution_options(populate_existing=True)
    )
    for row in candidates:
        try:
            return _view(db, row, max_tlp).window_end
        except LookupError:
            continue
    return None


def preview_digest_edition(
    db: Session,
    cadence: str,
    *,
    max_tlp: str | None,
    now: datetime | None = None,
    timezone: str = 'UTC',
    local_time: str = '00:00',
    weekday: int = 0,
    refresh_minutes: int = 0,
) -> Digest:
    """Read-only CLEAR preview for the latest completed local calendar slot."""
    visible_levels(max_tlp)
    moment = aware_utc(now or datetime.now(UTC))
    calendar = DigestCalendar(cadence, timezone, local_time, weekday, refresh_minutes)
    _, end = calendar.window(moment)
    start = end - timedelta(days=calendar.days)
    return digest_preview(
        db,
        cadence=digest_cadence(cadence),
        max_tlp='CLEAR',
        now=moment,
        window_start=start,
        window_end=end,
    )


def _publish_window(
    db: Session,
    calendar: DigestCalendar,
    *,
    max_tlp: str | None,
    now: datetime,
    start: datetime,
    end: datetime,
    scheduled_for: datetime | None = None,
    coverage: tuple[str, ...] = (),
) -> DigestEditionView:
    visible_levels(max_tlp)
    query = (
        select(DigestEdition)
        .execution_options(populate_existing=True)
        .where(
            DigestEdition.cadence == calendar.cadence,
            DigestEdition.scheduled_for == stamp(scheduled_for or end),
        )
    )
    if existing := db.scalar(query):
        return _view(db, existing, max_tlp)
    digest = digest_preview(
        db,
        cadence=digest_cadence(calendar.cadence),
        max_tlp='CLEAR',
        now=now,
        window_start=start,
        window_end=end,
    )
    if digest.tlp != 'CLEAR' or not _sources_visible(db, digest):
        raise ValueError('Only visible public sources may be published in a digest.')
    if coverage:
        digest = Digest.model_validate(digest.model_copy(update={'coverage': (*digest.coverage, *coverage)}))
    insert = sqlite.insert if db.get_bind().dialect.name == 'sqlite' else postgresql.insert
    # A normal INSERT starts SQLite's outer transaction; a first SAVEPOINT can commit on RELEASE.
    statement = insert(DigestEdition).values(
        id=uid(),
        cadence=calendar.cadence,
        window_start=stamp(start),
        window_end=stamp(end),
        published_at=stamp(now),
        timezone=calendar.timezone,
        local_time=calendar.local_time,
        status='published',
        snapshot=digest.model_dump_json(),
        actor=str(db.info.get('actor', DEFAULT_ACTOR)),
        scheduled_for=stamp(scheduled_for or end),
    )
    # Identical publishers can race on either the slot or the actual-window unique index.
    inserted = db.scalar(statement.on_conflict_do_nothing().returning(DigestEdition.id))
    row = db.scalar(query)
    if row is None:
        # An unrelated conflict (such as another slot owning this window) is not an idempotent retry.
        # Let the database raise its original constraint error without suppressing that conflict.
        inserted = db.scalar(statement.returning(DigestEdition.id))
        row = db.scalars(query).one()
    if inserted is not None:
        audit(
            db, 'digest.publish', row.id, f'{row.cadence} {row.window_start} to {row.window_end}; TLP:CLEAR'
        )
    return _view(db, row, max_tlp)


def publish_digest_edition(
    db: Session,
    cadence: str,
    *,
    max_tlp: str | None,
    now: datetime | None = None,
    timezone: str = 'UTC',
    local_time: str = '00:00',
    weekday: int = 0,
    refresh_minutes: int = 0,
) -> DigestEditionView:
    """Publish once per cadence/window. Repeated calls return the original, unchanged snapshot."""
    moment = aware_utc(now or datetime.now(UTC))
    calendar = DigestCalendar(cadence, timezone, local_time, weekday, refresh_minutes)
    _, end = calendar.window(moment)
    start = end - timedelta(days=calendar.days)
    from .digest_schedules import _manual_publication_guard

    if existing := _manual_publication_guard(db, cadence, end, moment, max_tlp):
        return existing
    return _publish_window(db, calendar, max_tlp=max_tlp, now=moment, start=start, end=end)


def get_digest_edition(db: Session, edition_id: str, *, max_tlp: str | None) -> DigestEditionView:
    """A stable archive ID. Withdrawn, missing or newly restricted editions all look missing."""
    visible_levels(max_tlp)
    row = db.scalar(
        select(DigestEdition).where(DigestEdition.id == edition_id).execution_options(populate_existing=True)
    )
    if row is None:
        raise LookupError('No such digest edition')
    return _view(db, row, max_tlp)


def _archive_date(slot: str, cadence: str) -> date:
    day = datetime.fromisoformat(slot).date()
    return day - timedelta(days=day.weekday()) if cadence == 'weekly' else day


def _compact_page(
    db: Session, cadence: str, max_tlp: str | None, limit: int, offset: int
) -> DigestArchivePage:
    # Stream just IDs and UTC slots. A week can have 84 refreshes. Only fetch snapshots until
    # one passes all visibility checks for its period, and charge each rejection to the page.
    slot = func.coalesce(DigestEdition.scheduled_for, DigestEdition.window_end)
    query = (
        select(DigestEdition.id, slot)
        .where(DigestEdition.cadence == cadence, DigestEdition.status == 'published')
        .order_by(slot.desc(), DigestEdition.id.desc())
        .offset(offset)
        .limit(10000 - offset + limit)
        .execution_options(yield_per=100)
    )
    found: list[DigestEditionView] = []
    checked = 0
    last: date | None = None
    with db.execute(query) as rows:
        for position, (key, timestamp) in enumerate(rows, start=offset):
            try:
                period = _archive_date(timestamp, cadence)
            except (TypeError, ValueError):
                period = None  # SQLite can contain damaged timestamp text.
            if period is not None and period == last:
                continue
            if checked == limit:
                return DigestArchivePage(tuple(found), position if position <= 10000 else None)
            checked += 1
            if period is None:
                continue
            try:
                found.append(get_digest_edition(db, key, max_tlp=max_tlp))
            except LookupError:
                continue
            last = period
    return DigestArchivePage(tuple(found), None)


def digest_archive_page(
    db: Session,
    *,
    max_tlp: str | None,
    cadence: str | None = None,
    limit: int = 20,
    offset: int = 0,
    compact: bool = False,
) -> DigestArchivePage:
    """Check at most ``limit`` snapshots. Compact pages skip the rest of each visible day or week.

    ``offset`` counts stored published rows, including those now hidden. Follow ``next_offset`` even
    after an empty page. Offsets are bounded at 10,000; stable edition IDs remain independently readable.
    """
    visible_levels(max_tlp)
    if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
        raise ValueError('Choose a page size from 1 to 100 and an offset from 0 to 10000.')
    if compact:
        return _compact_page(db, digest_cadence(cadence or ''), max_tlp, limit, offset)
    query = select(DigestEdition).where(DigestEdition.status == 'published')
    if cadence is not None:
        query = query.where(DigestEdition.cadence == digest_cadence(cadence))
    query = (
        query.order_by(DigestEdition.window_end.desc(), DigestEdition.id.desc())
        .offset(offset)
        .limit(limit + 1)
    )
    rows = list(db.scalars(query.execution_options(populate_existing=True)))
    found: list[DigestEditionView] = []
    for row in rows[:limit]:
        try:
            view = _view(db, row, max_tlp)
        except LookupError:
            continue
        found.append(view)
    next_offset = offset + limit
    return DigestArchivePage(
        tuple(found), next_offset if len(rows) > limit and next_offset <= 10000 else None
    )


def list_digest_editions(
    db: Session,
    *,
    max_tlp: str | None,
    cadence: str | None = None,
    limit: int = 20,
    offset: int = 0,
    compact: bool = False,
) -> list[DigestEditionView]:
    """Visible items on one bounded page. Use ``digest_archive_page`` to navigate older pages."""
    page = digest_archive_page(
        db, max_tlp=max_tlp, cadence=cadence, limit=limit, offset=offset, compact=compact
    )
    return list(page.items)


def withdraw_digest_edition(
    db: Session,
    edition_id: str,
    *,
    max_tlp: str | None,
    reason: str,
) -> None:
    """Withdraw without changing the saved snapshot or permitting a replacement under the same ID."""
    get_digest_edition(db, edition_id, max_tlp=max_tlp)
    if not reason.strip() or len(reason) > 500:
        raise ValueError('Give a withdrawal reason of 1 to 500 characters.')
    row = db.get(DigestEdition, edition_id)
    if row is None:
        raise LookupError('No such digest edition')
    row.status = 'withdrawn'
    audit(db, 'digest.withdraw', row.id, reason.strip())
