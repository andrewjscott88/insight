"""Environment, backend and source metadata for telemetry inventories (R30).

Revision ID: 0039
Revises: 0038
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0039'
down_revision: str | None = '0038'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    timestamp = sa.String(40).with_variant(sa.TIMESTAMP(timezone=True), 'postgresql')
    op.create_table(
        'telemetry_environments',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('tlp', sa.String(20), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('updated_at', timestamp, nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
    )
    op.create_table(
        'telemetry_backends',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column(
            'environment_id',
            sa.String(36),
            sa.ForeignKey('telemetry_environments.id', ondelete='CASCADE'),
            nullable=False,
        ),
        sa.Column('language', sa.String(32), nullable=False),
        sa.Column('schema_profile', sa.String(80), nullable=False),
        sa.Column('tlp', sa.String(20), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('updated_at', timestamp, nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
    )
    op.create_index('ix_telemetry_backends_environment_id', 'telemetry_backends', ['environment_id'])
    op.create_table(
        'telemetry_sources',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column(
            'environment_id',
            sa.String(36),
            sa.ForeignKey('telemetry_environments.id', ondelete='CASCADE'),
            nullable=False,
        ),
        sa.Column('telemetry_family', sa.String(80), nullable=False),
        sa.Column('product', sa.String(120), nullable=False),
        sa.Column('data_components', sa.JSON(none_as_null=True), nullable=False),
        sa.Column('platforms', sa.JSON(none_as_null=True), nullable=False),
        sa.Column('coverage_percent', sa.Integer(), nullable=False),
        sa.Column('retention_days', sa.Integer(), nullable=False),
        sa.Column('owner', sa.String(120), nullable=False),
        sa.Column('tlp', sa.String(20), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('updated_at', timestamp, nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
        sa.CheckConstraint('coverage_percent BETWEEN 0 AND 100', name='telemetry_source_coverage'),
        sa.CheckConstraint('retention_days BETWEEN 0 AND 36500', name='telemetry_source_retention'),
    )
    op.create_index('ix_telemetry_sources_environment_id', 'telemetry_sources', ['environment_id'])


def downgrade() -> None:
    op.drop_index('ix_telemetry_sources_environment_id', table_name='telemetry_sources')
    op.drop_table('telemetry_sources')
    op.drop_index('ix_telemetry_backends_environment_id', table_name='telemetry_backends')
    op.drop_table('telemetry_backends')
    op.drop_table('telemetry_environments')
