"""Named, scoped credentials with bounded rotation overlap (ADR 0053).

Revision ID: 0036
Revises: 0035
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import uuid4

import sqlalchemy as sa
from alembic import op

revision: str = '0036'
down_revision: str | None = '0035'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True) if op.get_bind().dialect.name == 'postgresql' else sa.String(40)
    with op.batch_alter_table('api_keys') as batch:
        batch.add_column(sa.Column('owner_kind', sa.String(10), nullable=False, server_default='person'))
        batch.add_column(sa.Column('owner', sa.String(100), nullable=False, server_default='operator'))
        batch.add_column(sa.Column('scopes', sa.Text(), nullable=False, server_default='[]'))
        batch.add_column(sa.Column('source_networks', sa.Text(), nullable=False, server_default='[]'))
        batch.add_column(sa.Column('legacy_access', sa.String(20), nullable=True))
        batch.add_column(sa.Column('family_id', sa.String(36), nullable=True))
        batch.add_column(sa.Column('retire_at', timestamp, nullable=True))
    # Preserve the precise old access boundary, including read-only MCP. Only existing rows get it.
    op.execute(sa.text('UPDATE api_keys SET legacy_access = access, family_id = id'))
    with op.batch_alter_table('api_keys') as batch:
        batch.alter_column('family_id', existing_type=sa.String(36), nullable=False)
        batch.create_index('ix_api_keys_family_id', ['family_id'])


def downgrade() -> None:
    # Old code cannot express scopes, IP restrictions, or overlap. Revoke every scoped credential rather
    # than silently broadening it; preserve a migrated original only if it was never changed/rotated.
    bind = op.get_bind()
    stamp: object = datetime.now(UTC) if bind.dialect.name == 'postgresql' else datetime.now(UTC).isoformat()
    rows = bind.execute(
        sa.text(
            'SELECT id, key_id FROM api_keys WHERE (legacy_access IS NULL OR retire_at IS NOT NULL) '
            'AND revoked_at IS NULL'
        )
    ).mappings()
    for row in rows:
        bind.execute(
            sa.text('UPDATE api_keys SET revoked_at = :stamp WHERE id = :id'),
            {'stamp': stamp, 'id': row['id']},
        )
        bind.execute(
            sa.text(
                'INSERT INTO audit_events (id, action, object_id, detail, created_at, actor) '
                'VALUES (:id, :action, :object_id, :detail, :stamp, :actor)'
            ),
            {
                'id': str(uuid4()),
                'action': 'api_key.revoke',
                'object_id': row['id'],
                'detail': 'Scoped credential revoked for downgrade to 0035',
                'stamp': stamp,
                'actor': 'migration:0036',
            },
        )
    with op.batch_alter_table('api_keys') as batch:
        batch.drop_index('ix_api_keys_family_id')
        for column in (
            'retire_at',
            'family_id',
            'legacy_access',
            'source_networks',
            'scopes',
            'owner',
            'owner_kind',
        ):
            batch.drop_column(column)
