"""Optional two-hour UTC refresh for rolling daily and weekly digests.

Revision ID: 0035
Revises: 0034
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0035'
down_revision: str | None = '0034'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('digest_schedules') as batch:
        batch.add_column(sa.Column('refresh_minutes', sa.Integer(), nullable=False, server_default='0'))
        batch.create_check_constraint('ck_digest_schedules_refresh', 'refresh_minutes IN (0, 120)')


def downgrade() -> None:
    # Old code cannot represent this mode. Leave legacy calendars intact and fail closed for new ones.
    op.execute(
        sa.text('UPDATE digest_schedules SET enabled = false, next_run_at = NULL WHERE refresh_minutes=120')
    )
    # The previous source-settings UI also cannot represent an enabled 120-minute interval.
    op.execute(sa.text('UPDATE schedules SET enabled = false, next_run_at = NULL WHERE interval_minutes=120'))
    with op.batch_alter_table('digest_schedules') as batch:
        batch.drop_constraint('ck_digest_schedules_refresh', type_='check')
        batch.drop_column('refresh_minutes')
