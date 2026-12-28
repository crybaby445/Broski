"""plan archive checkpoints and approval metadata

Revision ID: 359f22f30199
Revises: 533db31f892f
Create Date: 2026-12-27 23:41:28.972235
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '359f22f30199'
down_revision: str | None = '533db31f892f'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'plan_checkpoints',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('plan_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('cycle', sa.Integer(), nullable=False),
        sa.Column('node', sa.String(length=64), nullable=False),
        sa.Column('state', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['plan_id'], ['assessment_plans.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('plan_checkpoints', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_plan_checkpoints_created_at'),
            ['created_at'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_plan_checkpoints_plan_id'),
            ['plan_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_plan_checkpoints_project_id'),
            ['project_id'],
            unique=False,
        )

    with op.batch_alter_table('approval_requests', schema=None) as batch_op:
        batch_op.add_column(sa.Column('action', sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column('requesting_agent', sa.String(length=128), nullable=True)
        )
        batch_op.add_column(sa.Column('task_id', sa.String(length=36), nullable=True))

    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'workflow_version',
                sa.String(length=16),
                nullable=False,
                server_default='1',
            )
        )
        batch_op.add_column(
            sa.Column('finalized_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('archived_by', sa.String(length=128), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.drop_column('archived_by')
        batch_op.drop_column('archived_at')
        batch_op.drop_column('finalized_at')
        batch_op.drop_column('workflow_version')

    with op.batch_alter_table('approval_requests', schema=None) as batch_op:
        batch_op.drop_column('task_id')
        batch_op.drop_column('requesting_agent')
        batch_op.drop_column('action')

    with op.batch_alter_table('plan_checkpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_plan_checkpoints_project_id'))
        batch_op.drop_index(batch_op.f('ix_plan_checkpoints_plan_id'))
        batch_op.drop_index(batch_op.f('ix_plan_checkpoints_created_at'))

    op.drop_table('plan_checkpoints')
