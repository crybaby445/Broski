"""agent messages and versioned blackboard

Revision ID: agent_messages_001
Revises: agent_tool_integration_001
Create Date: 2026-12-28 19:30:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'agent_messages_001'
down_revision: str | None = 'agent_tool_integration_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'agent_messages',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('from_session_id', sa.String(length=36), nullable=True),
        sa.Column('to_session_id', sa.String(length=36), nullable=True),
        sa.Column('to_agent_id', sa.String(length=64), nullable=True),
        sa.Column('topic', sa.String(length=128), nullable=True),
        sa.Column('kind', sa.String(length=32), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('correlation_id', sa.String(length=64), nullable=True),
        sa.Column('parent_message_id', sa.String(length=36), nullable=True),
        sa.Column('idempotency_key', sa.String(length=128), nullable=True),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('processed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'processed', 'failed', 'cancelled')",
            name='ck_agent_messages_status',
        ),
        sa.CheckConstraint(
            "kind IN ('delegate', 'result', 'handoff', 'question', 'answer', 'status')",
            name='ck_agent_messages_kind',
        ),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(
            ['from_session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['to_session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'campaign_id', 'idempotency_key', name='uq_agent_messages_idempotency'
        ),
    )
    with op.batch_alter_table('agent_messages', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_messages_campaign_id'), ['campaign_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_project_id'), ['project_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_from_session_id'),
            ['from_session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_to_session_id'),
            ['to_session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_to_agent_id'), ['to_agent_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_topic'), ['topic'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_correlation_id'),
            ['correlation_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_messages_created_at'), ['created_at'], unique=False
        )

    op.create_table(
        'agent_blackboard',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('namespace', sa.String(length=128), nullable=False),
        sa.Column('key', sa.String(length=128), nullable=False),
        sa.Column('value', sa.JSON(), nullable=True),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('updated_by_session_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(
            ['updated_by_session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'campaign_id',
            'namespace',
            'key',
            name='uq_agent_blackboard_campaign_namespace_key',
        ),
    )
    with op.batch_alter_table('agent_blackboard', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_blackboard_campaign_id'),
            ['campaign_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_blackboard_project_id'),
            ['project_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_blackboard_updated_by_session_id'),
            ['updated_by_session_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('agent_blackboard', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_blackboard_updated_by_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_blackboard_project_id'))
        batch_op.drop_index(batch_op.f('ix_agent_blackboard_campaign_id'))
    op.drop_table('agent_blackboard')

    with op.batch_alter_table('agent_messages', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_messages_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_correlation_id'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_topic'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_to_agent_id'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_to_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_from_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_project_id'))
        batch_op.drop_index(batch_op.f('ix_agent_messages_campaign_id'))
    op.drop_table('agent_messages')
