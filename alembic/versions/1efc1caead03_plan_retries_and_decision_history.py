"""plan retries and decision history

Revision ID: 1efc1caead03
Revises: 3242cc045528
Create Date: 2026-12-27 22:55:20.558829
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '1efc1caead03'
down_revision: str | None = '3242cc045528'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'max_task_retries',
                sa.Integer(),
                nullable=False,
                server_default='1',
            )
        )
        batch_op.add_column(
            sa.Column(
                'decision_history',
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )

    with op.batch_alter_table('plan_tasks', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'attempt_count',
                sa.Integer(),
                nullable=False,
                server_default='1',
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('plan_tasks', schema=None) as batch_op:
        batch_op.drop_column('attempt_count')

    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.drop_column('decision_history')
        batch_op.drop_column('max_task_retries')
