"""agent goal controls: pause requested and success criteria review ack

Revision ID: agent_goal_controls_001
Revises: agent_messages_001
Create Date: 2026-12-28 21:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'agent_goal_controls_001'
down_revision: str | None = 'agent_messages_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('agent_campaigns', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'review_acknowledged',
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
    with op.batch_alter_table('agent_sessions', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'pause_requested',
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('agent_sessions', schema=None) as batch_op:
        batch_op.drop_column('pause_requested')
    with op.batch_alter_table('agent_campaigns', schema=None) as batch_op:
        batch_op.drop_column('review_acknowledged')
