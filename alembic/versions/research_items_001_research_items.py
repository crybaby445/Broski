"""research items

Revision ID: research_items_001
Revises: 02cb2c6a6aed
Create Date: 2026-12-28 03:05:17.141406
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'research_items_001'
down_revision: str | None = '02cb2c6a6aed'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'research_items',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=True),
        sa.Column('asset_identifier', sa.String(length=255), nullable=True),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('protocol', sa.String(length=16), nullable=True),
        sa.Column('service', sa.String(length=100), nullable=True),
        sa.Column('product', sa.String(length=200), nullable=True),
        sa.Column('version', sa.String(length=100), nullable=True),
        sa.Column('research_type', sa.String(length=32), nullable=False),
        sa.Column('title', sa.String(length=500), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('cve_refs', sa.JSON(), nullable=False),
        sa.Column('cwe_refs', sa.JSON(), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=True),
        sa.Column('cvss_score', sa.Float(), nullable=True),
        sa.Column('confidence', sa.String(length=16), nullable=False),
        sa.Column('known_exploitation', sa.String(length=32), nullable=True),
        sa.Column('validation_status', sa.String(length=32), nullable=False),
        sa.Column('source', sa.String(length=64), nullable=True),
        sa.Column('references', sa.JSON(), nullable=False),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('finding_ids', sa.JSON(), nullable=False),
        sa.Column('dedupe_fingerprint', sa.String(length=64), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name='ck_research_items_confidence',
        ),
        sa.CheckConstraint(
            "validation_status IN ('candidate', 'needs_review', 'supported', 'rejected')",
            name='ck_research_items_validation_status',
        ),
        sa.ForeignKeyConstraint(
            ['asset_id'], ['assets.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'project_id',
            'dedupe_fingerprint',
            name='uq_research_items_project_fingerprint',
        ),
    )
    with op.batch_alter_table('research_items', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_research_items_asset_id'), ['asset_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_research_items_asset_identifier'),
            ['asset_identifier'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_research_items_dedupe_fingerprint'),
            ['dedupe_fingerprint'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_research_items_project_id'), ['project_id'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('research_items', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_research_items_project_id'))
        batch_op.drop_index(batch_op.f('ix_research_items_dedupe_fingerprint'))
        batch_op.drop_index(batch_op.f('ix_research_items_asset_identifier'))
        batch_op.drop_index(batch_op.f('ix_research_items_asset_id'))

    op.drop_table('research_items')
