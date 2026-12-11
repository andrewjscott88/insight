"""Immutable package guide comparison captures (ADR 0080).

Revision ID: 0037
Revises: 0036
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0037'
down_revision: str | None = '0036'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True) if op.get_bind().dialect.name == 'postgresql' else sa.String(40)
    op.create_table(
        'hunt_guide_snapshots',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column(
            'package_id', sa.String(36), sa.ForeignKey('hunt_packages.id', ondelete='CASCADE'), nullable=False
        ),
        sa.Column('revision', sa.Integer(), nullable=False),
        sa.Column('content_hash', sa.String(64), nullable=False),
        sa.Column('schema_version', sa.String(80), nullable=False),
        sa.Column('tlp', sa.String(20), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('valid_until', timestamp, nullable=False),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('payload_sha256', sa.String(64), nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
        sa.UniqueConstraint('package_id', 'revision'),
        sa.CheckConstraint('revision >= 1 AND revision <= 32', name='hunt_guide_snapshot_revision'),
    )
    op.create_index('ix_hunt_guide_snapshots_package_id', 'hunt_guide_snapshots', ['package_id'])
    op.create_index('ix_hunt_guide_snapshots_content_hash', 'hunt_guide_snapshots', ['content_hash'])


def downgrade() -> None:
    op.drop_index('ix_hunt_guide_snapshots_content_hash', table_name='hunt_guide_snapshots')
    op.drop_index('ix_hunt_guide_snapshots_package_id', table_name='hunt_guide_snapshots')
    op.drop_table('hunt_guide_snapshots')
