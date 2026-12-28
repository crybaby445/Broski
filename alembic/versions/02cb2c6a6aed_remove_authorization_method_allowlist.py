"""remove authorization method allowlist

Revision ID: 02cb2c6a6aed
Revises: d92fd6799dc5
Create Date: 2026-12-28 02:01:24.905379
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '02cb2c6a6aed'
down_revision: str | None = 'd92fd6799dc5'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('authorization_records', schema=None) as batch_op:
        batch_op.drop_column('allowed_methods')


def downgrade() -> None:
    with op.batch_alter_table('authorization_records', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'allowed_methods',
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )
