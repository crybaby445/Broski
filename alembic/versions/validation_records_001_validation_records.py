"""validation records

Revision ID: validation_records_001
Revises: research_items_001
Create Date: 2026-12-28 03:30:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'validation_records_001'
down_revision: str | None = 'research_items_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'validation_records',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('research_item_id', sa.String(length=36), nullable=False),
        sa.Column('asset_identifier', sa.String(length=255), nullable=True),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('protocol', sa.String(length=16), nullable=True),
        sa.Column('service', sa.String(length=100), nullable=True),
        sa.Column('product', sa.String(length=200), nullable=True),
        sa.Column('version', sa.String(length=100), nullable=True),
        sa.Column('validation_method', sa.String(length=64), nullable=False),
        sa.Column('verdict', sa.String(length=32), nullable=False),
        sa.Column('confidence', sa.String(length=16), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('finding_ids', sa.JSON(), nullable=False),
        sa.Column('job_ids', sa.JSON(), nullable=False),
        sa.Column('source', sa.String(length=64), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('checked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name='ck_validation_records_confidence',
        ),
        sa.CheckConstraint(
            "verdict IN ('confirmed', 'refuted', 'inconclusive', 'needs_review', 'error')",
            name='ck_validation_records_verdict',
        ),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['research_item_id'],
            ['research_items.id'],
            ondelete='CASCADE',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'project_id',
            'research_item_id',
            name='uq_validation_records_project_research_item',
        ),
    )
    with op.batch_alter_table('validation_records', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_validation_records_asset_identifier'),
            ['asset_identifier'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_validation_records_project_id'),
            ['project_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_validation_records_research_item_id'),
            ['research_item_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('validation_records', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_validation_records_research_item_id'))
        batch_op.drop_index(batch_op.f('ix_validation_records_project_id'))
        batch_op.drop_index(batch_op.f('ix_validation_records_asset_identifier'))

    op.drop_table('validation_records')
