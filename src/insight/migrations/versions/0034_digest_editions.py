"""Immutable public digest editions and opt-in calendars.

Revision ID: 0034
Revises: 0033
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0034'
down_revision: str | None = '0033'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    timestamp = sa.String(40).with_variant(sa.TIMESTAMP(timezone=True), 'postgresql')
    op.add_column('jobs', sa.Column('scheduled_for', timestamp, nullable=True))
    op.create_table(
        'digest_editions',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('cadence', sa.String(10), nullable=False),
        sa.Column('window_start', timestamp, nullable=False),
        sa.Column('window_end', timestamp, nullable=False),
        sa.Column('published_at', timestamp, nullable=False),
        sa.Column('timezone', sa.String(80), nullable=False),
        sa.Column('local_time', sa.String(5), nullable=False),
        sa.Column('status', sa.String(12), nullable=False),
        sa.Column('snapshot', sa.Text(), nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
        sa.Column('scheduled_for', timestamp, nullable=True),
        sa.UniqueConstraint('cadence', 'window_start', 'window_end', name='uq_digest_editions_window'),
        sa.UniqueConstraint('cadence', 'scheduled_for', name='uq_digest_editions_slot'),
        sa.CheckConstraint("cadence IN ('daily', 'weekly')", name='ck_digest_editions_cadence'),
        sa.CheckConstraint("status IN ('published', 'withdrawn')", name='ck_digest_editions_status'),
    )
    op.create_index('ix_digest_editions_published_at', 'digest_editions', ['published_at'])
    op.create_table(
        'digest_schedules',
        sa.Column('cadence', sa.String(10), primary_key=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('timezone', sa.String(80), nullable=False),
        sa.Column('local_time', sa.String(5), nullable=False),
        sa.Column('weekday', sa.Integer(), nullable=False),
        sa.Column('generation', sa.String(36), nullable=False),
        sa.Column('next_run_at', timestamp, nullable=True),
        sa.Column('updated_at', timestamp, nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
        sa.CheckConstraint("cadence IN ('daily', 'weekly')", name='ck_digest_schedules_cadence'),
        sa.CheckConstraint('weekday >= 0 AND weekday <= 6', name='ck_digest_schedules_weekday'),
    )
    op.create_table(
        'digest_collection_batches',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('slot_at', timestamp, nullable=False, unique=True),
        sa.Column('deadline_at', timestamp, nullable=False),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('reason', sa.String(40), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('capture_at', timestamp, nullable=True),
        sa.Column('epss_required', sa.Boolean(), nullable=False),
        sa.Column('epss_switch_updated_at', timestamp, nullable=True),
        sa.Column('epss_targets', sa.Text(), nullable=True),
        sa.Column('enrichment_started_at', timestamp, nullable=True),
    )
    op.create_table(
        'digest_collection_sources',
        sa.Column('batch_id', sa.String(36), sa.ForeignKey('digest_collection_batches.id'), primary_key=True),
        sa.Column('source_key', sa.String(80), primary_key=True),
        sa.Column('schedule_updated_at', timestamp, nullable=False),
        sa.Column('switch_updated_at', timestamp, nullable=True),
        sa.Column('source_revision', sa.Integer(), nullable=True),
        sa.Column('job_id', sa.String(36), nullable=True),
        sa.Column('completed_at', timestamp, nullable=True),
    )
    op.create_table(
        'digest_runs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('cadence', sa.String(10), nullable=False),
        sa.Column('generation', sa.String(36), nullable=False),
        sa.Column('slot_start', timestamp, nullable=False),
        sa.Column('slot_at', timestamp, nullable=False),
        sa.Column('batch_id', sa.String(36), sa.ForeignKey('digest_collection_batches.id'), nullable=False),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('effective_start', timestamp, nullable=True),
        sa.Column('gap_start', timestamp, nullable=True),
        sa.Column('edition_id', sa.String(36), sa.ForeignKey('digest_editions.id'), nullable=True),
        sa.UniqueConstraint('cadence', 'slot_at', name='uq_digest_runs_slot'),
    )


def downgrade() -> None:
    op.drop_table('digest_runs')
    op.drop_table('digest_collection_sources')
    op.drop_table('digest_collection_batches')
    op.drop_table('digest_schedules')
    op.drop_index('ix_digest_editions_published_at', table_name='digest_editions')
    op.drop_table('digest_editions')
    op.drop_column('jobs', 'scheduled_for')
