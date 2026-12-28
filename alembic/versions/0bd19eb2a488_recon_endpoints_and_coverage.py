"""recon endpoints and coverage

Revision ID: 0bd19eb2a488
Revises: 0ca769c02b2f
Create Date: 2026-12-28 01:17:47.136879
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0bd19eb2a488'
down_revision: str | None = '0ca769c02b2f'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'recon_coverage',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('method', sa.String(length=32), nullable=False),
        sa.Column('target', sa.String(length=512), nullable=False),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('protocol', sa.String(length=16), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('job_id', sa.String(length=36), nullable=True),
        sa.Column('loop_run_id', sa.String(length=36), nullable=True),
        sa.Column('result_count', sa.Integer(), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('recon_coverage', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_recon_coverage_job_id'), ['job_id'], unique=False
        )
        batch_op.create_index(
            batch_op.f('ix_recon_coverage_loop_run_id'),
            ['loop_run_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_recon_coverage_project_id'),
            ['project_id'],
            unique=False,
        )

    op.create_table(
        'recon_endpoints',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=True),
        sa.Column('url', sa.String(length=1024), nullable=False),
        sa.Column('path', sa.String(length=1024), nullable=True),
        sa.Column('status_code', sa.Integer(), nullable=True),
        sa.Column('title', sa.String(length=512), nullable=True),
        sa.Column('content_type', sa.String(length=255), nullable=True),
        sa.Column('technology', sa.JSON(), nullable=False),
        sa.Column('source', sa.String(length=64), nullable=True),
        sa.Column('evidence_ids', sa.JSON(), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['asset_id'], ['assets.id'], ondelete='SET NULL'
        ),
        sa.ForeignKeyConstraint(
            ['project_id'], ['projects.id'], ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'project_id', 'url', name='uq_recon_endpoints_project_url'
        ),
    )
    with op.batch_alter_table('recon_endpoints', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_recon_endpoints_asset_id'),
            ['asset_id'],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f('ix_recon_endpoints_project_id'),
            ['project_id'],
            unique=False,
        )


def downgrade() -> None:
    with op.batch_alter_table('recon_endpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_recon_endpoints_project_id'))
        batch_op.drop_index(batch_op.f('ix_recon_endpoints_asset_id'))

    op.drop_table('recon_endpoints')
    with op.batch_alter_table('recon_coverage', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_recon_coverage_project_id'))
        batch_op.drop_index(batch_op.f('ix_recon_coverage_loop_run_id'))
        batch_op.drop_index(batch_op.f('ix_recon_coverage_job_id'))

    op.drop_table('recon_coverage')
