"""agent runtime core: campaigns, sessions, actions, budgets, ledger, entity links

Revision ID: agent_runtime_001
Revises: exploitation_execution_001
Create Date: 2026-12-28 17:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'agent_runtime_001'
down_revision: str | None = 'exploitation_execution_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'agent_campaigns',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('objective', sa.Text(), nullable=False),
        sa.Column('success_criteria', sa.JSON(), nullable=False),
        sa.Column('constraints', sa.JSON(), nullable=False),
        sa.Column('stop_criteria', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=True),
        sa.Column('termination_reason', sa.String(length=64), nullable=True),
        sa.Column('state', sa.JSON(), nullable=False),
        sa.Column('state_version', sa.Integer(), nullable=False),
        sa.Column('no_progress_threshold', sa.Integer(), nullable=False),
        sa.Column('no_progress_action', sa.String(length=16), nullable=False),
        sa.Column('deadline_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_by', sa.String(length=128), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'completed', 'terminated', 'blocked', 'cancelled', "
            "'failed')",
            name='ck_agent_campaigns_status',
        ),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN ('completed', 'terminated', 'blocked', "
            "'cancelled', 'failed')",
            name='ck_agent_campaigns_outcome',
        ),
        sa.CheckConstraint(
            "no_progress_action IN ('pause', 'terminate')",
            name='ck_agent_campaigns_no_progress_action',
        ),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_campaigns', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_campaigns_project_id'), ['project_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_campaigns_created_at'), ['created_at'], unique=False
        )

    op.create_table(
        'agent_sessions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('parent_session_id', sa.String(length=36), nullable=True),
        sa.Column('agent_definition_id', sa.String(length=64), nullable=False),
        sa.Column('goal', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=True),
        sa.Column('termination_reason', sa.String(length=64), nullable=True),
        sa.Column('suspension_reason', sa.String(length=64), nullable=True),
        sa.Column('turn_count', sa.Integer(), nullable=False),
        sa.Column('action_count', sa.Integer(), nullable=False),
        sa.Column('progress_streak', sa.Integer(), nullable=False),
        sa.Column('last_decision', sa.JSON(), nullable=False),
        sa.Column('result_summary', sa.JSON(), nullable=False),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('provider', sa.String(length=64), nullable=True),
        sa.Column('model', sa.String(length=128), nullable=True),
        sa.Column('skill_id', sa.String(length=128), nullable=True),
        sa.Column('skill_version', sa.String(length=32), nullable=True),
        sa.Column('llm_used', sa.Boolean(), nullable=False),
        sa.Column('llm_calls', sa.Integer(), nullable=False),
        sa.Column('llm_total_tokens', sa.Integer(), nullable=False),
        sa.Column('lease_owner', sa.String(length=128), nullable=True),
        sa.Column('lease_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cancel_requested', sa.Boolean(), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('created', 'thinking', 'acting', 'waiting_approval', "
            "'waiting_child', 'waiting_message', 'waiting_human', 'completed', "
            "'terminated', 'blocked', 'cancelled', 'failed')",
            name='ck_agent_sessions_status',
        ),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN ('completed', 'terminated', 'blocked', "
            "'cancelled', 'failed')",
            name='ck_agent_sessions_outcome',
        ),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(
            ['parent_session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_sessions', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_sessions_campaign_id'), ['campaign_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_sessions_project_id'), ['project_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_sessions_parent_session_id'),
            ['parent_session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_sessions_lease_expires_at'),
            ['lease_expires_at'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_sessions_created_at'), ['created_at'], unique=False
        )

    op.create_table(
        'agent_budget_grants',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=True),
        sa.Column('parent_grant_id', sa.String(length=36), nullable=True),
        sa.Column('max_turns', sa.Integer(), nullable=True),
        sa.Column('max_tool_calls', sa.Integer(), nullable=True),
        sa.Column('max_tokens', sa.Integer(), nullable=True),
        sa.Column('max_cost_micros', sa.Integer(), nullable=True),
        sa.Column('max_runtime_seconds', sa.Integer(), nullable=True),
        sa.Column('max_child_agents', sa.Integer(), nullable=True),
        sa.Column('max_delegation_depth', sa.Integer(), nullable=True),
        sa.Column('max_concurrent_tasks', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['parent_grant_id'], ['agent_budget_grants.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['session_id'], ['agent_sessions.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_budget_grants', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_budget_grants_campaign_id'),
            ['campaign_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_grants_session_id'),
            ['session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_grants_parent_grant_id'),
            ['parent_grant_id'],
            unique=False,
        )

    op.create_table(
        'agent_actions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=False),
        sa.Column('turn', sa.Integer(), nullable=False),
        sa.Column('action_type', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=24), nullable=False),
        sa.Column('request', sa.JSON(), nullable=False),
        sa.Column('action_fingerprint', sa.String(length=64), nullable=True),
        sa.Column('result', sa.JSON(), nullable=True),
        sa.Column('progress_delta', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('proposed', 'succeeded', 'failed', 'denied', 'invalid', "
            "'suspended', 'duplicate', 'unavailable')",
            name='ck_agent_actions_status',
        ),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['session_id'], ['agent_sessions.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_actions', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_actions_campaign_id'), ['campaign_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_session_id'), ['session_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_action_type'), ['action_type'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_action_fingerprint'),
            ['action_fingerprint'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_actions_created_at'), ['created_at'], unique=False
        )

    op.create_table(
        'agent_budget_reservations',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('grant_id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=True),
        sa.Column('dimension', sa.String(length=32), nullable=False),
        sa.Column('amount', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('reason', sa.String(length=128), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'consumed', 'released')",
            name='ck_agent_budget_reservations_status',
        ),
        sa.CheckConstraint(
            "amount >= 0", name='ck_agent_budget_reservations_amount'
        ),
        sa.ForeignKeyConstraint(
            ['grant_id'], ['agent_budget_grants.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_budget_reservations', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_budget_reservations_grant_id'),
            ['grant_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_reservations_campaign_id'),
            ['campaign_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_reservations_session_id'),
            ['session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_reservations_dimension'),
            ['dimension'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_budget_reservations_created_at'),
            ['created_at'],
            unique=False,
        )

    op.create_table(
        'agent_usage_events',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=True),
        sa.Column('grant_id', sa.String(length=36), nullable=True),
        sa.Column('reservation_id', sa.String(length=36), nullable=True),
        sa.Column('dimension', sa.String(length=32), nullable=False),
        sa.Column('amount', sa.Integer(), nullable=False),
        sa.Column('reason', sa.String(length=128), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('amount >= 0', name='ck_agent_usage_events_amount'),
        sa.ForeignKeyConstraint(
            ['campaign_id'], ['agent_campaigns.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['grant_id'], ['agent_budget_grants.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['reservation_id'], ['agent_budget_reservations.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('agent_usage_events', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_campaign_id'),
            ['campaign_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_session_id'),
            ['session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_grant_id'),
            ['grant_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_reservation_id'),
            ['reservation_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_dimension'),
            ['dimension'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_agent_usage_events_created_at'),
            ['created_at'],
            unique=False,
        )

    op.create_table(
        'entity_links',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('from_type', sa.String(length=64), nullable=False),
        sa.Column('from_id', sa.String(length=128), nullable=False),
        sa.Column('relation', sa.String(length=64), nullable=False),
        sa.Column('to_type', sa.String(length=64), nullable=False),
        sa.Column('to_id', sa.String(length=128), nullable=False),
        sa.Column('source_session_id', sa.String(length=36), nullable=True),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(
            ['source_session_id'], ['agent_sessions.id'], ondelete='SET NULL'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('entity_links', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_entity_links_project_id'), ['project_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_entity_links_relation'), ['relation'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_entity_links_source_session_id'),
            ['source_session_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_entity_links_created_at'), ['created_at'], unique=False
        )

    with op.batch_alter_table('plan_tasks', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('agent_session_id', sa.String(length=36), nullable=True)
        )
        batch_op.create_index(
            batch_op.f('ix_plan_tasks_agent_session_id'),
            ['agent_session_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('plan_tasks', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_plan_tasks_agent_session_id'))
        batch_op.drop_column('agent_session_id')

    with op.batch_alter_table('entity_links', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_entity_links_created_at'))
        batch_op.drop_index(batch_op.f('ix_entity_links_source_session_id'))
        batch_op.drop_index(batch_op.f('ix_entity_links_relation'))
        batch_op.drop_index(batch_op.f('ix_entity_links_project_id'))
    op.drop_table('entity_links')

    with op.batch_alter_table('agent_usage_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_dimension'))
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_reservation_id'))
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_grant_id'))
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_usage_events_campaign_id'))
    op.drop_table('agent_usage_events')

    with op.batch_alter_table('agent_budget_reservations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_budget_reservations_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_reservations_dimension'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_reservations_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_reservations_campaign_id'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_reservations_grant_id'))
    op.drop_table('agent_budget_reservations')

    with op.batch_alter_table('agent_actions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_actions_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_actions_action_fingerprint'))
        batch_op.drop_index(batch_op.f('ix_agent_actions_action_type'))
        batch_op.drop_index(batch_op.f('ix_agent_actions_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_actions_campaign_id'))
    op.drop_table('agent_actions')

    with op.batch_alter_table('agent_budget_grants', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_budget_grants_parent_grant_id'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_grants_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_budget_grants_campaign_id'))
    op.drop_table('agent_budget_grants')

    with op.batch_alter_table('agent_sessions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_sessions_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_sessions_lease_expires_at'))
        batch_op.drop_index(batch_op.f('ix_agent_sessions_parent_session_id'))
        batch_op.drop_index(batch_op.f('ix_agent_sessions_project_id'))
        batch_op.drop_index(batch_op.f('ix_agent_sessions_campaign_id'))
    op.drop_table('agent_sessions')

    with op.batch_alter_table('agent_campaigns', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_campaigns_created_at'))
        batch_op.drop_index(batch_op.f('ix_agent_campaigns_project_id'))
    op.drop_table('agent_campaigns')
