"""plan preflight decisions and limits

Revision ID: 3242cc045528
Revises: b48e97a4ee62
Create Date: 2026-12-27 22:45:38.044669
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '3242cc045528'
down_revision: str | None = 'b48e97a4ee62'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'cycle_count', sa.Integer(), nullable=False, server_default='0'
            )
        )
        batch_op.add_column(
            sa.Column(
                'replan_count', sa.Integer(), nullable=False, server_default='0'
            )
        )
        batch_op.add_column(
            sa.Column(
                'max_cycles', sa.Integer(), nullable=False, server_default='4'
            )
        )
        batch_op.add_column(
            sa.Column(
                'max_replans', sa.Integer(), nullable=False, server_default='2'
            )
        )
        batch_op.add_column(
            sa.Column('deadline_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                'preflight',
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'{}'"),
            )
        )
        batch_op.add_column(
            sa.Column(
                'last_decision',
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'{}'"),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.drop_column('last_decision')
        batch_op.drop_column('preflight')
        batch_op.drop_column('deadline_at')
        batch_op.drop_column('max_replans')
        batch_op.drop_column('max_cycles')
        batch_op.drop_column('replan_count')
        batch_op.drop_column('cycle_count')
