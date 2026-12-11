"""Source-bound analyst decisions for actor alias candidates (ADR 0076).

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
        'actor_alias_decisions',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_ref', sa.String(5), nullable=False),
        sa.Column('candidate_id', sa.String(64), nullable=False),
        sa.Column('decision', sa.String(12), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('tlp', sa.String(20), nullable=False),
        sa.Column('created_at', timestamp, nullable=False),
        sa.Column('actor', sa.String(80), nullable=False),
        sa.Column('revision', sa.Integer(), nullable=False),
        sa.UniqueConstraint('group_ref', 'candidate_id'),
        sa.CheckConstraint("decision IN ('approved', 'rejected')", name='actor_alias_decision'),
    )
    op.create_index('ix_actor_alias_decisions_group_ref', 'actor_alias_decisions', ['group_ref'])


def downgrade() -> None:
    op.drop_index('ix_actor_alias_decisions_group_ref', table_name='actor_alias_decisions')
    op.drop_table('actor_alias_decisions')
