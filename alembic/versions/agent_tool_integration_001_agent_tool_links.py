"""agent tool integration: action job and approval links

Revision ID: agent_tool_integration_001
Revises: agent_runtime_001
Create Date: 2026-12-28 18:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'agent_tool_integration_001'
down_revision: str | None = 'agent_runtime_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('agent_actions', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('tool_job_id', sa.String(length=36), nullable=True)
        )
        batch_op.add_column(
            sa.Column('approval_request_id', sa.String(length=36), nullable=True)
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_tool_job_id'), ['tool_job_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_approval_request_id'),
            ['approval_request_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('agent_actions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_actions_approval_request_id'))
        batch_op.drop_index(batch_op.f('ix_agent_actions_tool_job_id'))
        batch_op.drop_column('approval_request_id')
        batch_op.drop_column('tool_job_id')
