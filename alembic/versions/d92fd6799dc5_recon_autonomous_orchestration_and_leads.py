"""recon autonomous orchestration and leads

Revision ID: d92fd6799dc5
Revises: 0bd19eb2a488
Create Date: 2026-12-28 01:50:37.196025
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'd92fd6799dc5'
down_revision: str | None = '0bd19eb2a488'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'recon_leads',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('kind', sa.String(length=32), nullable=False),
        sa.Column('value', sa.String(length=512), nullable=False),
        sa.Column('source', sa.String(length=64), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'project_id',
            'kind',
            'value',
            name='uq_recon_leads_project_kind_value',
        ),
    )
    with op.batch_alter_table('recon_leads', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_recon_leads_project_id'),
            ['project_id'],
            unique=False,
        )

    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'orchestration_mode',
                sa.String(length=16),
                nullable=False,
                server_default='standard',
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.drop_column('orchestration_mode')

    with op.batch_alter_table('recon_leads', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_recon_leads_project_id'))

    op.drop_table('recon_leads')
