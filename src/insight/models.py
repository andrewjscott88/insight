"""Relational schema and database initialisation.

The schema is owned by Alembic migrations (``insight/migrations``); these models must stay in sync with them,
which ``tests/unit/test_migrations.py`` enforces. Timestamps are stored as ISO-8601 UTC strings (see
``docs/ARCHITECTURE.md`` for why the datetime-column conversion is deferred to the PostgreSQL milestone).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, TypeAlias
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Engine,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
    create_engine,
    event,
    false,
    select,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import TIMESTAMP
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    column_property,
    mapped_column,
    sessionmaker,
    synonym,
)
from sqlalchemy.pool import StaticPool
from sqlalchemy.types import TypeEngine

from .extraction import EXTRACTOR_VERSION
from .schemas import most_restrictive


def uid() -> str:
    """Return a new random UUID4 string primary key."""
    return str(uuid4())


def now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


class UtcTimestamp(TypeDecorator[str]):
    """A moment as an ISO-8601 UTC string in Python, stored as ``timestamptz`` on PostgreSQL (issue #11).

    Code keeps reading and writing the strings :func:`now` and ``services.stamp`` make, and comparing columns
    with such strings (``created_at >= since``). On PostgreSQL the database stores, compares and indexes real
    moments; on SQLite the column stays the text it always was (``DateTime`` there silently drops the offset,
    docs/ARCHITECTURE.md). A string without an offset is read as UTC, as legacy rows always were.
    """

    impl = String(40)
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == 'postgresql':
            return dialect.type_descriptor(TIMESTAMP(timezone=True))
        return dialect.type_descriptor(String(40))

    def process_bind_param(self, value: Any, dialect: Dialect) -> Any:
        if value is None or dialect.name != 'postgresql':
            return value
        moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)

    def process_result_value(self, value: Any, dialect: Dialect) -> str | None:
        if isinstance(value, datetime):
            moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
            return moment.astimezone(UTC).isoformat()
        return value  # type: ignore[no-any-return]


class Base(DeclarativeBase):
    pass


class Document(Base):
    """Immutable source text plus provenance.

    Documents synced from a curated source carry ``(source_key, external_id)``. When the publisher changes an
    item, a new revision is created (``supersedes_id`` points to the previous one) and only one revision per
    item is ``is_current``. Bodies are never edited in place because observations store exact offsets.
    """

    __tablename__ = 'documents'
    __table_args__ = (
        Index(
            'uq_documents_current_source_item',
            'source_key',
            'external_id',
            unique=True,
            sqlite_where=text('is_current = 1 AND external_id IS NOT NULL'),
            postgresql_where=text('is_current AND external_id IS NOT NULL'),
        ),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    reuse_changed_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    operator_publisher_metadata_only: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    source_name: Mapped[str] = mapped_column(String(160))
    source_url: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    status: Mapped[str] = mapped_column(String(20), default='new')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    extractor_version: Mapped[str] = mapped_column(String(40), default=EXTRACTOR_VERSION)
    source_key: Mapped[str | None] = mapped_column(String(80), default=None)
    external_id: Mapped[str | None] = mapped_column(String(500), default=None)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    supersedes_id: Mapped[str | None] = mapped_column(ForeignKey('documents.id'), default=None)
    #: Case-, accent- and width-folded copy of title, source and body (``services.fold``). Search runs on it,
    #: so results are identical on SQLite and PostgreSQL and independent of Unicode normal form.
    search_text: Mapped[str] = mapped_column(Text, default='', server_default='')
    #: True when a connector had to shorten the publisher's text (e.g. RSS summaries are capped at 500 chars).
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    #: The analyst's Admiralty credibility grade for what this report says (TIP 4.2, ADR 0033): 1 confirmed,
    #: 2 probably true, 3 possibly true, 4 doubtful, 5 improbable, 6 cannot be judged (the default). A new
    #: revision starts again at 6: the grade was about the old text.
    credibility: Mapped[int] = mapped_column(Integer, default=6, server_default='6')


class DocumentAttachment(Base):
    """Provenance of the original uploaded file. Insight retains only its digest and metadata."""

    __tablename__ = 'document_attachments'
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id', ondelete='CASCADE'), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(80))
    size_bytes: Mapped[int]
    page_count: Mapped[int]


class Entity(Base):
    __tablename__ = 'entities'
    __table_args__ = (UniqueConstraint('kind', 'value'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(20))
    value: Mapped[str] = mapped_column(Text)


class EntityAssessment(Base):
    """An analyst's verdict on an indicator: whether it is harmful, separate from whether it was copied right.

    Review (``Observation.review_status``) says a mention was extracted correctly; the verdict says what the
    indicator means. The verdict is global, but its reason may quote a restricted report, so it carries its
    own TLP label: a reader limited below that label does not see it. No row means the verdict is unknown.
    """

    __tablename__ = 'entity_assessments'
    entity_id: Mapped[str] = mapped_column(ForeignKey('entities.id'), primary_key=True)
    verdict: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    valid_until: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    decided_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80))


class Observation(Base):
    __tablename__ = 'observations'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id'), index=True)
    entity_id: Mapped[str] = mapped_column(ForeignKey('entities.id'), index=True)
    evidence: Mapped[str] = mapped_column(Text)
    start_offset: Mapped[int]
    end_offset: Mapped[int]
    review_status: Mapped[str] = mapped_column(String(20), default='unreviewed')
    #: When ``review_status`` last changed (``None``: never reviewed, or reviewed before 0.8). TAXII uses it
    #: so a client polling for new objects also gets indicators accepted after their report arrived.
    reviewed_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class DocumentTechnique(Base):
    """A MITRE ATT&CK technique on one report revision (ADR 0019).

    ``source`` is ``report`` (the ID is written in the text) or ``analyst`` (added by hand). ``status`` is
    ``tagged`` or ``removed``: a removed row is kept, so a new revision of the item does not bring it back.
    """

    __tablename__ = 'document_techniques'
    __table_args__ = (UniqueConstraint('document_id', 'technique_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id'), index=True)
    technique_id: Mapped[str] = mapped_column(String(16), index=True)
    source: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(10), default='tagged')
    evidence: Mapped[str] = mapped_column(Text, default='')
    actor: Mapped[str] = mapped_column(String(80), default='system')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class Note(Base):
    __tablename__ = 'notes'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id'), index=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class AuditEvent(Base):
    __tablename__ = 'audit_events'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    action: Mapped[str] = mapped_column(String(50))
    object_id: Mapped[str] = mapped_column(String(36))
    detail: Mapped[str] = mapped_column(Text, default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    #: Who acted: ``operator`` (browser session), ``api-key:<key id>``, ``cli``, ``connector:<source>`` or
    #: ``system``. Empty for events recorded before 0005. Taken from ``Session.info['actor']`` (see services).
    actor: Mapped[str] = mapped_column(String(80), default='', server_default='')


class KEVRecord(Base):
    __tablename__ = 'kev_records'
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor: Mapped[str] = mapped_column(Text)
    product: Mapped[str] = mapped_column(Text)
    date_added: Mapped[str] = mapped_column(String(30))
    due_date: Mapped[str] = mapped_column(String(30))
    required_action: Mapped[str] = mapped_column(Text)
    imported_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    #: CISA's name for the weakness, such as "Palo Alto Networks PAN-OS Command Injection Vulnerability".
    vulnerability_name: Mapped[str] = mapped_column(Text, default='', server_default='')
    #: ``knownRansomwareCampaignUse``: ``Known`` or ``Unknown`` (``''`` before migration 0013's first import).
    ransomware_use: Mapped[str] = mapped_column(String(20), default='', server_default='')
    notes: Mapped[str] = mapped_column(Text, default='', server_default='')
    #: Weakness types (``CWE-78``), comma-separated.
    cwes: Mapped[str] = mapped_column(Text, default='', server_default='')
    #: When the entry was added or any field last changed (``imported_at`` is rewritten at every sync). The
    #: TAXII KEV collection uses it as the object's version (ADR 0026).
    changed_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)

    @property
    def ransomware(self) -> bool:
        return self.ransomware_use == 'Known'


class WatchTerm(Base):
    __tablename__ = 'watch_terms'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    term: Mapped[str] = mapped_column(String(120), unique=True)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class SourceRun(Base):
    __tablename__ = 'source_runs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_key: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(20))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class Enrichment(Base):
    """One provider's cached context. The legacy cve column also holds IP entity UUIDs for GreyNoise."""

    __tablename__ = 'enrichments'
    __table_args__ = (UniqueConstraint('cve', 'provider'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    cve: Mapped[str] = mapped_column(String(40), index=True)
    subject = synonym('cve')
    provider: Mapped[str] = mapped_column(String(20))
    payload: Mapped[str] = mapped_column(Text)
    fetched_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class ExploitSignal(Base):
    """A report mentions public exploit code for a CVE nearby (TIP 3.3, ADR 0028): metadata only.

    ``signal`` is ``poc``, ``metasploit`` or ``exploit-db``. The report is the evidence; no exploit text,
    code or link is stored. Readers see a signal only through a report they may read.
    """

    __tablename__ = 'exploit_signals'
    __table_args__ = (UniqueConstraint('document_id', 'cve', 'signal'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey('documents.id', ondelete='CASCADE'), index=True
    )
    cve: Mapped[str] = mapped_column(String(40), index=True)
    signal: Mapped[str] = mapped_column(String(20))
    found_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class ApiKey(Base):
    """API key for scripts and SIEM integrations. Only the SHA-256 of the key is stored (``insight.apikeys``).

    Many independent credentials may be active. Rows are never deleted; rotations share a family so
    revocation also ends any overlapping credentials. Only migration 0036 sets ``legacy_access``.
    """

    __tablename__ = 'api_keys'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    key_id: Mapped[str] = mapped_column(String(12), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(100))
    access: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    expires_at: Mapped[str] = mapped_column(UtcTimestamp())
    last_used_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    revoked_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    #: Most restrictive TLP label this key may read or write; ``None`` means the instance limit only.
    max_tlp: Mapped[str | None] = mapped_column(String(20), default=None)
    owner_kind: Mapped[str] = mapped_column(String(10), default='person', server_default='person')
    owner: Mapped[str] = mapped_column(String(100), default='operator', server_default='operator')
    scopes: Mapped[str] = mapped_column(Text, default='[]', server_default='[]')
    source_networks: Mapped[str] = mapped_column(Text, default='[]', server_default='[]')
    #: Old access only for credentials carried through migration 0036, never issued by current code.
    legacy_access: Mapped[str | None] = mapped_column(String(20), default=None)
    family_id: Mapped[str] = mapped_column(String(36), default=uid, index=True)
    retire_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class OperatorSession(Base):
    """A signed-in browser (review B4), stored so that a restart keeps it and sign-out reaches everywhere.

    The cookie carries a random session ID. Only a hash of that ID, keyed to the current password, MFA
    setting and identity provider (``services.session_binding``), is stored: the database alone cannot sign
    anyone in, and changing any of them ends every session. Rows are deleted when a session ends; expired
    ones are deleted at the next sign-in.
    """

    __tablename__ = 'operator_sessions'
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    expires_at: Mapped[str] = mapped_column(UtcTimestamp(), index=True)
    #: The person signed in (ADR 0046); ``None`` for the built-in operator's password sign-in.
    user_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey('users.id', ondelete='CASCADE', name='fk_operator_sessions_user_id_users'),
        index=True,
        default=None,
    )


class User(Base):
    """A person who signs in through the organisation's identity provider (ADR 0046).

    The provider's issuer and subject identify them. ``role`` is ``viewer``, ``analyst`` or ``admin``, or
    ``None`` while they wait for an admin to approve them (signed in, but with no access). When the host maps
    provider groups to roles, ``role_from_groups`` is set and every sign-in sets the role again. The built-in
    operator (the password sign-in) has no row. Changing a role, disabling a person or removing them ends
    their sessions (``services.users``).
    """

    __tablename__ = 'users'
    __table_args__ = (UniqueConstraint('issuer', 'subject'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    issuer: Mapped[str] = mapped_column(String(500))
    subject: Mapped[str] = mapped_column(String(255))
    #: Only an address the provider says is verified; otherwise empty.
    email: Mapped[str] = mapped_column(String(320), default='', server_default='')
    display_name: Mapped[str] = mapped_column(String(200), default='', server_default='')
    role: Mapped[str | None] = mapped_column(String(20), default=None)
    role_from_groups: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    first_sign_in_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    last_sign_in_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


class OperatorMfa(Base):
    """The operator's TOTP second factor (at most one row; no row means MFA is off). See ``insight.totp``.

    The stored secret is a versioned encrypted envelope. The operator session secret protects it.
    ``last_step`` is the 30-second time step of the last accepted code, so a code can never be used twice.
    """

    __tablename__ = 'operator_mfa'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    secret: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    last_step: Mapped[int] = mapped_column(default=0)


class Job(Base):
    """A unit of background work, such as one scheduled source sync (``insight.jobs`` runs them).

    At most one job per ``(kind, key)`` is queued or running at a time (a partial unique index), so a schedule
    and a person pressing *Sync now* never start the same source twice. Finished jobs are kept for a while as
    a record, then pruned.
    """

    __tablename__ = 'jobs'
    __table_args__ = (
        Index(
            'uq_jobs_active',
            'kind',
            'key',
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
        Index('ix_jobs_due', 'status', 'run_after'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(40))
    key: Mapped[str] = mapped_column(String(120))
    #: ``queued``, ``running``, ``succeeded`` or ``failed``.
    status: Mapped[str] = mapped_column(String(20))
    attempts: Mapped[int] = mapped_column(default=0)
    max_attempts: Mapped[int] = mapped_column(default=3)
    run_after: Mapped[str] = mapped_column(UtcTimestamp())
    started_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    finished_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    message: Mapped[str] = mapped_column(Text, default='')
    actor: Mapped[str] = mapped_column(String(80), default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    scheduled_for: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class Schedule(Base):
    """How often a source syncs by itself. No row, or ``enabled`` false, means never (the default)."""

    __tablename__ = 'schedules'
    source_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    interval_minutes: Mapped[int] = mapped_column(default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    next_run_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class DigestEdition(Base):
    """An immutable, public digest snapshot; withdrawal changes only its visibility."""

    __tablename__ = 'digest_editions'
    __table_args__ = (
        UniqueConstraint('cadence', 'window_start', 'window_end', name='uq_digest_editions_window'),
        UniqueConstraint('cadence', 'scheduled_for', name='uq_digest_editions_slot'),
        CheckConstraint("cadence IN ('daily', 'weekly')", name='ck_digest_editions_cadence'),
        CheckConstraint("status IN ('published', 'withdrawn')", name='ck_digest_editions_status'),
        Index('ix_digest_editions_published_at', 'published_at'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    cadence: Mapped[str] = mapped_column(String(10))
    window_start: Mapped[str] = mapped_column(UtcTimestamp())
    window_end: Mapped[str] = mapped_column(UtcTimestamp())
    published_at: Mapped[str] = mapped_column(UtcTimestamp())
    timezone: Mapped[str] = mapped_column(String(80))
    local_time: Mapped[str] = mapped_column(String(5))
    status: Mapped[str] = mapped_column(String(12), default='published')
    snapshot: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(80))
    scheduled_for: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class DigestSchedule(Base):
    """An explicitly enabled calendar. No row means off; generation invalidates queued jobs."""

    __tablename__ = 'digest_schedules'
    __table_args__ = (
        CheckConstraint("cadence IN ('daily', 'weekly')", name='ck_digest_schedules_cadence'),
        CheckConstraint('weekday >= 0 AND weekday <= 6', name='ck_digest_schedules_weekday'),
        CheckConstraint('refresh_minutes IN (0, 120)', name='ck_digest_schedules_refresh'),
    )
    cadence: Mapped[str] = mapped_column(String(10), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    timezone: Mapped[str] = mapped_column(String(80))
    local_time: Mapped[str] = mapped_column(String(5))
    weekday: Mapped[int] = mapped_column(Integer, default=0)
    refresh_minutes: Mapped[int] = mapped_column(Integer, default=0, server_default=text('0'))
    generation: Mapped[str] = mapped_column(String(36), default=uid)
    next_run_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class DigestCollectionBatch(Base):
    """One durable source collection shared by digest calendars at the same logical slot."""

    __tablename__ = 'digest_collection_batches'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    slot_at: Mapped[str] = mapped_column(UtcTimestamp(), unique=True)
    deadline_at: Mapped[str] = mapped_column(UtcTimestamp())
    status: Mapped[str] = mapped_column(String(20), default='collecting')
    reason: Mapped[str] = mapped_column(String(40), default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    capture_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    epss_required: Mapped[bool] = mapped_column(Boolean, default=False)
    epss_switch_updated_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    epss_targets: Mapped[str | None] = mapped_column(Text, default=None)
    enrichment_started_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class DigestCollectionSource(Base):
    """Exact prerequisite identity; successful completion survives normal job-history pruning."""

    __tablename__ = 'digest_collection_sources'
    batch_id: Mapped[str] = mapped_column(ForeignKey('digest_collection_batches.id'), primary_key=True)
    source_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    schedule_updated_at: Mapped[str] = mapped_column(UtcTimestamp())
    switch_updated_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    source_revision: Mapped[int | None] = mapped_column(Integer, default=None)
    job_id: Mapped[str | None] = mapped_column(String(36), default=None)
    completed_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class DigestRun(Base):
    """One logical calendar slot, independent of the collection's variable completion time."""

    __tablename__ = 'digest_runs'
    __table_args__ = (UniqueConstraint('cadence', 'slot_at', name='uq_digest_runs_slot'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    cadence: Mapped[str] = mapped_column(String(10))
    generation: Mapped[str] = mapped_column(String(36))
    slot_start: Mapped[str] = mapped_column(UtcTimestamp())
    slot_at: Mapped[str] = mapped_column(UtcTimestamp())
    batch_id: Mapped[str] = mapped_column(ForeignKey('digest_collection_batches.id'))
    status: Mapped[str] = mapped_column(String(20), default='waiting')
    effective_start: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    gap_start: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    edition_id: Mapped[str | None] = mapped_column(ForeignKey('digest_editions.id'), default=None)


class AlertTarget(Base):
    """Where alerts go: a webhook (JSON or chat style) or an e-mail address (ADR 0022).

    Set only from the workspace, never with an API key. ``secret`` signs JSON webhooks; ``max_tlp`` is the
    most restrictive label whose report titles may be sent there (stricter reports are announced untitled).
    """

    __tablename__ = 'alert_targets'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(10))  # webhook | email
    style: Mapped[str] = mapped_column(String(10))  # json | chat | email
    address: Mapped[str] = mapped_column(String(2048))
    secret: Mapped[str] = mapped_column(String(80), default='')
    max_tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')
    last_status: Mapped[str] = mapped_column(String(10), default='')
    last_sent_at: Mapped[str] = mapped_column(String(40), default='')
    last_error: Mapped[str] = mapped_column(String(300), default='')


class Alert(Base):
    """One alert for one target: queued when it fires, then sent by the job runner (``insight.alerts``).

    ``dedupe_key`` makes an alert fire once per target: a new revision of the same item, or the same KEV entry
    seen again, adds nothing.
    """

    __tablename__ = 'alerts'
    __table_args__ = (
        UniqueConstraint('target_id', 'dedupe_key'),
        Index('ix_alerts_due', 'status', 'next_attempt_at'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    target_id: Mapped[str] = mapped_column(ForeignKey('alert_targets.id'), index=True)
    trigger: Mapped[str] = mapped_column(String(10))  # watch | kev | test
    dedupe_key: Mapped[str] = mapped_column(String(300))
    subject: Mapped[str] = mapped_column(String(200))
    document_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(10), default='pending')  # pending | sent | failed
    attempts: Mapped[int] = mapped_column(default=0)
    next_attempt_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    sent_at: Mapped[str] = mapped_column(String(40), default='')
    error: Mapped[str] = mapped_column(String(300), default='')


class OperatorSource(Base):
    """Operator-approved feed configuration. Reports keep this key even if the source is deleted."""

    __tablename__ = 'operator_sources'
    key: Mapped[str] = mapped_column(String(35), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(20))
    url: Mapped[str] = mapped_column(Text)
    collection_id: Mapped[str | None] = mapped_column(String(250), default=None)
    credential_env: Mapped[str | None] = mapped_column(String(55), default=None)
    tlp: Mapped[str] = mapped_column(String(20))
    reuse: Mapped[str] = mapped_column(String(20))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80))
    history_visible_since: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class SourceSwitch(Base):
    """Whether the operator uses a curated source. No row means its default: on, except optional sources."""

    __tablename__ = 'source_switches'
    source_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class LookupFailure(Base):
    """A CVE a provider could not answer for (review M2): it is not looked up by itself again until
    ``retry_at`` (1 hour after the first failure, doubling up to 7 days), so it cannot hold up the rest."""

    __tablename__ = 'lookup_failures'
    provider: Mapped[str] = mapped_column(String(10), primary_key=True)
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    failures: Mapped[int] = mapped_column(default=1)
    message: Mapped[str] = mapped_column(String(200), default='')
    failed_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    retry_at: Mapped[str] = mapped_column(UtcTimestamp(), index=True)


class ThreatActor(Base):
    """A threat actor the analyst created (TIP 2.5, minimum for TIP 2.10; ADR 0025).

    Insight never creates one by itself, and never from shared indicators. ``attack_group_id`` optionally
    says which MITRE ATT&CK group (``G0016``) the analyst considers the same actor: the guide then shows that
    group's catalog data, labelled as coming from ATT&CK. ``aliases`` is one name per line.
    """

    __tablename__ = 'threat_actors'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(120))
    aliases: Mapped[str] = mapped_column(Text, default='')
    description: Mapped[str] = mapped_column(Text, default='')
    attack_group_id: Mapped[str | None] = mapped_column(String(10), default=None)
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class ActorAliasDecision(Base):
    """An analyst's review of one exact sourced catalog candidate; never a group merge."""

    __tablename__ = 'actor_alias_decisions'
    __table_args__ = (
        UniqueConstraint('group_ref', 'candidate_id'),
        CheckConstraint("decision IN ('approved', 'rejected')", name='actor_alias_decision'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    group_ref: Mapped[str] = mapped_column(String(5), index=True)
    candidate_id: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(12))
    reason: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')
    revision: Mapped[int] = mapped_column(Integer, default=1)


class ActorDocument(Base):
    """A report the analyst linked to a group (``group_ref``: an ATT&CK ID such as ``G0016``, or a
    :class:`ThreatActor` ID). An explicit analyst decision, never inferred."""

    __tablename__ = 'actor_documents'
    __table_args__ = (UniqueConstraint('group_ref', 'document_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    group_ref: Mapped[str] = mapped_column(String(36), index=True)
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id'), index=True)
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR', server_default='CLEAR')
    note: Mapped[str] = mapped_column(Text, default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class SoftwareDocument(Base):
    """An explicit software/report association; snapshots preserve retired catalog links."""

    __tablename__ = 'software_documents'
    __table_args__ = (UniqueConstraint('software_id', 'document_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    software_id: Mapped[str] = mapped_column(String(16), index=True)
    software_name: Mapped[str] = mapped_column(Text)
    software_type: Mapped[str] = mapped_column(String(10))
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id', ondelete='CASCADE'), index=True)
    tlp: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class Campaign(Base):
    """A campaign an analyst explicitly tracks."""

    __tablename__ = 'campaigns'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(120))
    aliases: Mapped[str] = mapped_column(Text, default='')
    description: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class ActorCampaign(Base):
    """An analyst's explicit group/campaign association, never inferred from shared evidence."""

    __tablename__ = 'actor_campaigns'
    __table_args__ = (UniqueConstraint('group_ref', 'campaign_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    group_ref: Mapped[str] = mapped_column(String(36), index=True)
    campaign_id: Mapped[str] = mapped_column(ForeignKey('campaigns.id', ondelete='CASCADE'), index=True)
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    note: Mapped[str] = mapped_column(Text, default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class Case(Base):
    """An intelligence product in progress (TIP 3.8, 4.4; ADR 0029, 0036): its evidence (reports, indicators,
    actors, campaigns), working notes, and the product itself: a bottom line up front, key judgements, the
    analysis (``summary``) and intelligence gaps. Publishing stores a numbered version (``CaseVersion``).

    ``tlp`` is at least as restrictive as every item, judgement and gap ever added; removing one never lowers
    it, because the text may have been written with it in view.
    """

    __tablename__ = 'cases'
    __table_args__ = (CheckConstraint("status IN ('open', 'closed')", name='case_status'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    title: Mapped[str] = mapped_column(String(200))
    summary: Mapped[str] = mapped_column(Text, default='')
    status: Mapped[str] = mapped_column(String(10), default='open', index=True)
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    closed_at: Mapped[str | None] = mapped_column(UtcTimestamp())
    close_note: Mapped[str] = mapped_column(Text, default='')
    actor: Mapped[str] = mapped_column(String(80), default='')
    #: ``assessment``, ``alert``, ``profile`` or ``summary`` (TIP 4.4).
    product_type: Mapped[str] = mapped_column(String(12), default='assessment', server_default='assessment')
    audience: Mapped[str] = mapped_column(String(200), default='', server_default='')
    #: Bottom line up front: the answer, in a few sentences, before anything else.
    bluf: Mapped[str] = mapped_column(Text, default='', server_default='')
    #: How many times it was published; the latest is ``version``.
    version: Mapped[int] = mapped_column(Integer, default=0, server_default='0')
    published_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)


class CaseItem(Base):
    """A report, indicator, actor, campaign or note in a case. Deleting the target removes the item."""

    __tablename__ = 'case_items'
    __table_args__ = (
        CheckConstraint(
            "kind IN ('document', 'indicator', 'actor', 'campaign', 'note')", name='case_item_kind'
        ),
        CheckConstraint(
            '(CASE WHEN document_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN entity_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN actor_id IS NULL THEN 0 ELSE 1 END + '
            "CASE WHEN campaign_id IS NULL THEN 0 ELSE 1 END) = CASE WHEN kind = 'note' THEN 0 ELSE 1 END",
            name='one_case_target',
        ),
        UniqueConstraint('case_id', 'document_id'),
        UniqueConstraint('case_id', 'entity_id'),
        UniqueConstraint('case_id', 'actor_id'),
        UniqueConstraint('case_id', 'campaign_id'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id', ondelete='CASCADE'), index=True)
    kind: Mapped[str] = mapped_column(String(12))
    document_id: Mapped[str | None] = mapped_column(
        ForeignKey('documents.id', ondelete='CASCADE'), index=True
    )
    entity_id: Mapped[str | None] = mapped_column(ForeignKey('entities.id', ondelete='CASCADE'), index=True)
    actor_id: Mapped[str | None] = mapped_column(
        ForeignKey('threat_actors.id', ondelete='CASCADE'), index=True
    )
    campaign_id: Mapped[str | None] = mapped_column(
        ForeignKey('campaigns.id', ondelete='CASCADE'), index=True
    )
    note: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    added_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class SourceRating(Base):
    """The analyst's Admiralty reliability grade for a source (TIP 4.2, ADR 0033), keyed by the reports'
    source name: A completely reliable, B usually reliable, C fairly reliable, D not usually reliable, E
    unreliable, F cannot be judged. An unrated source counts as F. ``half_life_days`` overrides how fast
    indicators from it age (``None``: the indicator type's default)."""

    __tablename__ = 'source_ratings'
    __table_args__ = (
        CheckConstraint("reliability IN ('A', 'B', 'C', 'D', 'E', 'F')", name='source_reliability'),
        CheckConstraint(
            'half_life_days IS NULL OR half_life_days BETWEEN 1 AND 3650', name='source_half_life'
        ),
    )
    source_name: Mapped[str] = mapped_column(String(160), primary_key=True)
    reliability: Mapped[str] = mapped_column(String(1), default='F')
    half_life_days: Mapped[int | None] = mapped_column(Integer, default=None)
    note: Mapped[str] = mapped_column(Text, default='')
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class CaseJudgement(Base):
    """A key judgement of a product (TIP 4.4, ADR 0036): a statement, how likely it is in ICD 203's estimative
    terms, the analyst's confidence, and the evidence in the product that supports it."""

    __tablename__ = 'case_judgements'
    __table_args__ = (
        CheckConstraint(
            "likelihood IN ('almost-no-chance', 'very-unlikely', 'unlikely', 'roughly-even-chance', "
            "'likely', 'very-likely', 'almost-certain')",
            name='judgement_likelihood',
        ),
        CheckConstraint("confidence IN ('low', 'moderate', 'high')", name='judgement_confidence'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id', ondelete='CASCADE'), index=True)
    position: Mapped[int] = mapped_column(Integer, default=0)
    statement: Mapped[str] = mapped_column(Text)
    likelihood: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[str] = mapped_column(String(10))
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class CaseJudgementItem(Base):
    """One piece of the product's evidence (a case item) that supports a key judgement."""

    __tablename__ = 'case_judgement_items'
    __table_args__ = (UniqueConstraint('judgement_id', 'item_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    judgement_id: Mapped[str] = mapped_column(
        ForeignKey('case_judgements.id', ondelete='CASCADE'), index=True
    )
    item_id: Mapped[str] = mapped_column(ForeignKey('case_items.id', ondelete='CASCADE'), index=True)


class CaseGap(Base):
    """An intelligence gap: a question the product cannot answer yet, optionally asked as an RFI."""

    __tablename__ = 'case_gaps'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id', ondelete='CASCADE'), index=True)
    question: Mapped[str] = mapped_column(Text)
    requirement_id: Mapped[str | None] = mapped_column(
        ForeignKey('requirements.id', ondelete='SET NULL'), index=True, default=None
    )
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class CaseVersion(Base):
    """A published version of a product: exactly what was issued, kept as it was (``insight-product-1``)."""

    __tablename__ = 'case_versions'
    __table_args__ = (UniqueConstraint('case_id', 'version'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id', ondelete='CASCADE'), index=True)
    version: Mapped[int] = mapped_column(Integer)
    tlp: Mapped[str] = mapped_column(String(20))
    published_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')
    snapshot: Mapped[str] = mapped_column(Text)


class Requirement(Base):
    """An intelligence requirement (TIP 4.1, ADR 0032): a question someone needs answered.

    ``pir``: a priority intelligence requirement; ``ir``: a narrower requirement under a PIR (``parent_id``);
    ``rfi``: a one-off request for information, which an API key with ``read-feedback`` access may file. The
    label is the most restrictive of the text, the criteria and the cited reports; removing one never lowers
    it.
    """

    __tablename__ = 'requirements'
    __table_args__ = (
        CheckConstraint("kind IN ('pir', 'ir', 'rfi')", name='requirement_kind'),
        CheckConstraint("status IN ('open', 'answered', 'retired')", name='requirement_status'),
        CheckConstraint("priority IN ('high', 'medium', 'low')", name='requirement_priority'),
        CheckConstraint("kind = 'ir' OR parent_id IS NULL", name='only_irs_have_parents'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(4))
    parent_id: Mapped[str | None] = mapped_column(ForeignKey('requirements.id'), index=True, default=None)
    question: Mapped[str] = mapped_column(String(300))
    context: Mapped[str] = mapped_column(Text, default='')
    stakeholder: Mapped[str] = mapped_column(String(120), default='')
    priority: Mapped[str] = mapped_column(String(6), default='medium')
    status: Mapped[str] = mapped_column(String(10), default='open', index=True)
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    due_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    answer: Mapped[str] = mapped_column(Text, default='')
    answered_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    #: The requester's own reference, such as a hunt ID in the tool that asked (RFIs from API keys).
    external_ref: Mapped[str] = mapped_column(String(200), default='')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class RequirementCriterion(Base):
    """What makes a report relevant to a requirement: a term in its text, a CVE it mentions, an ATT&CK
    technique tagged on it, or a link to a threat group or campaign. Matches are computed on read."""

    __tablename__ = 'requirement_criteria'
    __table_args__ = (
        CheckConstraint(
            "kind IN ('term', 'cve', 'technique', 'group', 'campaign')", name='requirement_criterion_kind'
        ),
        UniqueConstraint('requirement_id', 'kind', 'value'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    requirement_id: Mapped[str] = mapped_column(ForeignKey('requirements.id', ondelete='CASCADE'), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    value: Mapped[str] = mapped_column(String(120))
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    added_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class RequirementEvidence(Base):
    """A report an analyst cites as evidence for a requirement's answer. Deleting the report removes it."""

    __tablename__ = 'requirement_evidence'
    __table_args__ = (UniqueConstraint('requirement_id', 'document_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    requirement_id: Mapped[str] = mapped_column(ForeignKey('requirements.id', ondelete='CASCADE'), index=True)
    document_id: Mapped[str] = mapped_column(ForeignKey('documents.id', ondelete='CASCADE'), index=True)
    note: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    added_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class ThreatLink(Base):
    """One explicit link. Actor/report links stay in actor_documents for existing guides."""

    __tablename__ = 'threat_links'
    __table_args__ = (
        CheckConstraint('(actor_id IS NULL) <> (campaign_id IS NULL)', name='one_threat_subject'),
        CheckConstraint(
            '(CASE WHEN document_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN entity_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN technique_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN software_id IS NULL THEN 0 ELSE 1 END) = 1',
            name='one_threat_target',
        ),
        CheckConstraint('actor_id IS NULL OR document_id IS NULL', name='existing_actor_reports'),
        UniqueConstraint('actor_id', 'entity_id'),
        UniqueConstraint('actor_id', 'technique_id'),
        UniqueConstraint('actor_id', 'software_id'),
        UniqueConstraint('campaign_id', 'document_id'),
        UniqueConstraint('campaign_id', 'entity_id'),
        UniqueConstraint('campaign_id', 'technique_id'),
        UniqueConstraint('campaign_id', 'software_id'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    actor_id: Mapped[str | None] = mapped_column(
        ForeignKey('threat_actors.id', ondelete='CASCADE'), index=True
    )
    campaign_id: Mapped[str | None] = mapped_column(
        ForeignKey('campaigns.id', ondelete='CASCADE'), index=True
    )
    document_id: Mapped[str | None] = mapped_column(
        ForeignKey('documents.id', ondelete='CASCADE'), index=True
    )
    entity_id: Mapped[str | None] = mapped_column(ForeignKey('entities.id', ondelete='CASCADE'), index=True)
    technique_id: Mapped[str | None] = mapped_column(String(16), index=True)
    software_id: Mapped[str | None] = mapped_column(String(16), index=True)
    software_name: Mapped[str] = mapped_column(Text, default='', server_default='')
    software_type: Mapped[str] = mapped_column(String(10), default='', server_default='')
    tlp: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class IndustryClaim(Base):
    """The analyst's own industry mapping for a group: ``added`` with a citation, or ``removed`` (a catalog
    claim the analyst disagrees with, with the reason). Labelled TLP because the reason may quote a report."""

    __tablename__ = 'industry_claims'
    __table_args__ = (UniqueConstraint('group_ref', 'industry'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    group_ref: Mapped[str] = mapped_column(String(36), index=True)
    industry: Mapped[str] = mapped_column(String(40))
    decision: Mapped[str] = mapped_column(String(10))  # added | removed
    citation_url: Mapped[str] = mapped_column(Text, default='')
    document_id: Mapped[str | None] = mapped_column(ForeignKey('documents.id'), default=None)
    reason: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')
    subject_tlp = column_property(
        select(ThreatActor.tlp)
        .where(ThreatActor.id == group_ref)
        .correlate_except(ThreatActor)
        .scalar_subquery()
    )
    source_tlp = column_property(
        select(Document.tlp).where(Document.id == document_id).correlate_except(Document).scalar_subquery()
    )

    @property
    def effective_tlp(self) -> str:
        return most_restrictive(self.tlp, self.source_tlp or 'CLEAR', self.subject_tlp or 'CLEAR')


class DetectionRule(Base):
    """A YARA, Sigma, Suricata or Snort rule carried as text (TIP 2.7, 4.3). Insight never runs it."""

    __tablename__ = 'detection_rules'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(10))  # yara | sigma | suricata | snort
    name: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    source_url: Mapped[str] = mapped_column(Text, default='')
    licence: Mapped[str] = mapped_column(String(120), default='')
    content_hash: Mapped[str] = mapped_column(String(64), unique=True)
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class RuleLink(Base):
    """An explicit rule association with a group, technique, report, CVE or malware family."""

    __tablename__ = 'rule_links'
    __table_args__ = (UniqueConstraint('rule_id', 'target_kind', 'target_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    rule_id: Mapped[str] = mapped_column(ForeignKey('detection_rules.id'), index=True)
    target_kind: Mapped[str] = mapped_column(String(12))
    target_id: Mapped[str] = mapped_column(String(36), index=True)
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class Hunt(Base):
    """A threat hunt started from a group's threat guide (TIP 2.10): the record that makes it repeatable."""

    __tablename__ = 'hunts'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    group_ref: Mapped[str] = mapped_column(String(36), index=True)
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(10), default='open')  # open | closed
    summary: Mapped[str] = mapped_column(Text, default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')
    subject_tlp = column_property(
        select(ThreatActor.tlp)
        .where(ThreatActor.id == group_ref)
        .correlate_except(ThreatActor)
        .scalar_subquery()
    )

    @property
    def effective_tlp(self) -> str:
        return most_restrictive(self.tlp, self.subject_tlp or 'CLEAR')


class HuntCheck(Base):
    """One hypothesis of a hunt (one ATT&CK technique): what was checked, when, and the result."""

    __tablename__ = 'hunt_checks'
    __table_args__ = (UniqueConstraint('hunt_id', 'technique_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    hunt_id: Mapped[str] = mapped_column(ForeignKey('hunts.id'), index=True)
    technique_id: Mapped[str] = mapped_column(String(16))
    #: ``not-checked``, ``nothing-found``, ``suspicious`` or ``confirmed``.
    result: Mapped[str] = mapped_column(String(20), default='not-checked')
    data_checked: Mapped[str] = mapped_column(Text, default='')
    period_start: Mapped[str] = mapped_column(String(40), default='')
    period_end: Mapped[str] = mapped_column(String(40), default='')
    notes: Mapped[str] = mapped_column(Text, default='')
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class TelemetryEnvironment(Base):
    """A named scope for an analyst's inventory of available telemetry (R30)."""

    __tablename__ = 'telemetry_environments'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(120))
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class TelemetryBackend(Base):
    """A query language and schema profile available in one environment."""

    __tablename__ = 'telemetry_backends'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    environment_id: Mapped[str] = mapped_column(
        ForeignKey('telemetry_environments.id', ondelete='CASCADE'), index=True
    )
    language: Mapped[str] = mapped_column(String(32))
    schema_profile: Mapped[str] = mapped_column(String(80))
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class TelemetrySource(Base):
    """Declared coverage and retention for one product. This inventory holds no collected events."""

    __tablename__ = 'telemetry_sources'
    __table_args__ = (
        CheckConstraint('coverage_percent BETWEEN 0 AND 100', name='telemetry_source_coverage'),
        CheckConstraint('retention_days BETWEEN 0 AND 36500', name='telemetry_source_retention'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    environment_id: Mapped[str] = mapped_column(
        ForeignKey('telemetry_environments.id', ondelete='CASCADE'), index=True
    )
    telemetry_family: Mapped[str] = mapped_column(String(80))
    product: Mapped[str] = mapped_column(String(120))
    data_components: Mapped[list[str]] = mapped_column(JSON(none_as_null=True))
    platforms: Mapped[list[str]] = mapped_column(JSON(none_as_null=True))
    coverage_percent: Mapped[int] = mapped_column(Integer)
    retention_days: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(120))
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class HuntPackage(Base):
    """A hunt package (TIP 4.3, ADR 0034): a hypothesis to hunt for, with the ATT&CK techniques, indicators,
    detection rules and reports behind it, prepared for a hunt tool and served over TAXII once published.

    ``draft`` packages are not served; ``published`` ones are; ``retired`` ones are served as revoked STIX
    objects, so hunt tools learn they were withdrawn. ``publication`` counts how often it was published after
    being retired: each publication gets new STIX IDs, because a revoked STIX object never comes back. The
    label is the most restrictive of the text, the group and the items; removing an item never lowers it.
    """

    __tablename__ = 'hunt_packages'
    __table_args__ = (
        CheckConstraint("status IN ('draft', 'published', 'retired')", name='hunt_package_status'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    title: Mapped[str] = mapped_column(String(200))
    hypothesis: Mapped[str] = mapped_column(Text)
    #: An ATT&CK group ID (``G0016``) or an analyst actor's ID, or ``None``.
    group_ref: Mapped[str | None] = mapped_column(String(36), default=None)
    status: Mapped[str] = mapped_column(String(10), default='draft', index=True)
    publication: Mapped[int] = mapped_column(Integer, default=0, server_default='0')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    published_at: Mapped[str | None] = mapped_column(UtcTimestamp(), default=None)
    actor: Mapped[str] = mapped_column(String(80), default='')


class HuntGuideSnapshot(Base):
    """Immutable, explicitly reviewed guide membership attached to a saved package (ADR 0080)."""

    __tablename__ = 'hunt_guide_snapshots'
    __table_args__ = (
        UniqueConstraint('package_id', 'revision'),
        CheckConstraint('revision >= 1 AND revision <= 32', name='hunt_guide_snapshot_revision'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    package_id: Mapped[str] = mapped_column(ForeignKey('hunt_packages.id', ondelete='CASCADE'), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    schema_version: Mapped[str] = mapped_column(String(80))
    tlp: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[str] = mapped_column(UtcTimestamp())
    valid_until: Mapped[str] = mapped_column(UtcTimestamp())
    payload: Mapped[str] = mapped_column(Text)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    actor: Mapped[str] = mapped_column(String(80))


class HuntPackageItem(Base):
    """An ATT&CK technique, indicator, detection rule or report in a hunt package. Deleting the target removes
    the item (and marks the package changed first, so TAXII clients get a new version)."""

    __tablename__ = 'hunt_package_items'
    __table_args__ = (
        CheckConstraint(
            "kind IN ('technique', 'indicator', 'rule', 'document')", name='hunt_package_item_kind'
        ),
        CheckConstraint(
            '(CASE WHEN technique_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN entity_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN rule_id IS NULL THEN 0 ELSE 1 END + '
            'CASE WHEN document_id IS NULL THEN 0 ELSE 1 END) = 1',
            name='one_hunt_package_target',
        ),
        UniqueConstraint('package_id', 'technique_id'),
        UniqueConstraint('package_id', 'entity_id'),
        UniqueConstraint('package_id', 'rule_id'),
        UniqueConstraint('package_id', 'document_id'),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    package_id: Mapped[str] = mapped_column(ForeignKey('hunt_packages.id', ondelete='CASCADE'), index=True)
    kind: Mapped[str] = mapped_column(String(12))
    technique_id: Mapped[str | None] = mapped_column(String(16), default=None)
    entity_id: Mapped[str | None] = mapped_column(
        ForeignKey('entities.id', ondelete='CASCADE'), index=True, default=None
    )
    rule_id: Mapped[str | None] = mapped_column(
        ForeignKey('detection_rules.id', ondelete='CASCADE'), index=True, default=None
    )
    document_id: Mapped[str | None] = mapped_column(
        ForeignKey('documents.id', ondelete='CASCADE'), index=True, default=None
    )
    tlp: Mapped[str] = mapped_column(String(20), default='CLEAR')
    added_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class Sighting(Base):
    """A hunt tool (or an analyst) saw a known indicator in its own data (TIP 4.2, ADR 0035): when, how often
    and where. A sighting is intelligence, not response: nothing here records what was done about it. It is
    the strongest confidence signal (ADR 0033); deleting the indicator deletes its sightings."""

    __tablename__ = 'sightings'
    __table_args__ = (CheckConstraint('count >= 1', name='sighting_count'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    entity_id: Mapped[str] = mapped_column(ForeignKey('entities.id', ondelete='CASCADE'), index=True)
    hunt_package_id: Mapped[str | None] = mapped_column(
        ForeignKey('hunt_packages.id', ondelete='SET NULL'), index=True, default=None
    )
    first_seen: Mapped[str] = mapped_column(UtcTimestamp())
    last_seen: Mapped[str] = mapped_column(UtcTimestamp())
    count: Mapped[int] = mapped_column(Integer, default=1)
    #: Where it was seen, in the reporter's words (a site, a network, a data set).
    location: Mapped[str] = mapped_column(String(120), default='')
    #: What saw it (a hunt tool, a sensor), in the reporter's words.
    observer: Mapped[str] = mapped_column(String(120), default='')
    note: Mapped[str] = mapped_column(Text, default='')
    external_ref: Mapped[str] = mapped_column(String(200), default='')
    tlp: Mapped[str] = mapped_column(String(20), default='AMBER')
    created_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)
    actor: Mapped[str] = mapped_column(String(80), default='')


class FetchState(Base):
    """What a source URL returned last time, so the next fetch can be skipped when nothing changed.

    ``etag`` and ``last_modified`` go back as ``If-None-Match`` / ``If-Modified-Since``, and
    ``payload_sha256`` catches servers that ignore them. ``insight_version`` makes a new release re-read every
    source once, in case its parsing changed.
    """

    __tablename__ = 'fetch_state'
    url: Mapped[str] = mapped_column(String(500), primary_key=True)
    etag: Mapped[str] = mapped_column(String(200), default='')
    last_modified: Mapped[str] = mapped_column(String(100), default='')
    payload_sha256: Mapped[str] = mapped_column(String(64), default='')
    insight_version: Mapped[str] = mapped_column(String(40), default='')
    #: Where a paged feed resumes (OTX: JSON from ``otx.Cursor``); ``''`` for feeds read whole (issue #11).
    cursor: Mapped[str] = mapped_column(Text, default='', server_default='')
    updated_at: Mapped[str] = mapped_column(UtcTimestamp(), default=now)


SessionFactory: TypeAlias = sessionmaker[Session]


def _is_memory_sqlite(url: str) -> bool:
    return url in {'sqlite://', 'sqlite:///:memory:'} or 'mode=memory' in url


def shares_one_connection(factory: SessionFactory) -> bool:
    """Whether every session of ``factory`` uses the same connection (in-memory SQLite), which two threads
    must never use at once: the job runner's lanes then take turns instead of running side by side (L5)."""
    engine = factory.kw.get('bind')
    return isinstance(getattr(engine, 'pool', None), StaticPool)


def database(
    url: str, *, migrate: bool = True, session_secret: str | None = None
) -> tuple[Engine, SessionFactory]:
    """Create the engine and apply pending migrations (unless ``migrate=False``)."""
    is_sqlite = url.startswith('sqlite')
    options: dict[str, Any] = {}
    if is_sqlite:
        options['connect_args'] = {'check_same_thread': False}
        if _is_memory_sqlite(url):
            # Each new connection to ``:memory:`` is a brand-new empty database; share one connection.
            options['poolclass'] = StaticPool
    engine = create_engine(url, **options)
    if is_sqlite:

        @event.listens_for(engine, 'connect')
        def sqlite_config(dbapi_connection: Any, _record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute('PRAGMA foreign_keys=ON')
                cursor.execute('PRAGMA busy_timeout=5000')
            finally:
                cursor.close()

    if migrate:
        from .migrations import upgrade  # Deferred: the migration environment imports this module.

        upgrade(engine, session_secret=session_secret)
    return engine, sessionmaker(engine, expire_on_commit=False)
