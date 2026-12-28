"""plan evidence review gate

Revision ID: 533db31f892f
Revises: postgres_audit_001
Create Date: 2026-12-27 23:37:57.660940
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '533db31f892f'
down_revision: str | None = 'postgres_audit_001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                'require_evidence_validation',
                sa.Boolean(),
                nullable=False,
                server_default=sa.text('1'),
            )
        )
        batch_op.add_column(
            sa.Column(
                'review_acknowledged',
                sa.Boolean(),
                nullable=False,
                server_default=sa.text('0'),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('assessment_plans', schema=None) as batch_op:
        batch_op.drop_column('review_acknowledged')
        batch_op.drop_column('require_evidence_validation')
