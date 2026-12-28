"""remove authorization validity window

Revision ID: 0ca769c02b2f
Revises: 359f22f30199
Create Date: 2026-12-27 23:49:33.474272
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0ca769c02b2f'
down_revision: str | None = '359f22f30199'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('authorization_records', schema=None) as batch_op:
        batch_op.drop_column('valid_from')
        batch_op.drop_column('valid_until')


def downgrade() -> None:
    with op.batch_alter_table('authorization_records', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'valid_until',
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("'1970-01-01 00:00:00'"),
            )
        )
        batch_op.add_column(
            sa.Column(
                'valid_from',
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("'1970-01-01 00:00:00'"),
            )
        )
