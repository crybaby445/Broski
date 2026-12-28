"""postgres audit triggers

Revision ID: postgres_audit_001
Revises: c9b667b932a8
Create Date: 2026-12-27 23:06:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from broski.db.audit_triggers import (
    POSTGRES_AUDIT_TRIGGER_DROP_STATEMENTS,
    POSTGRES_AUDIT_TRIGGER_STATEMENTS,
)

revision: str = 'postgres_audit_001'
down_revision: str | None = 'c9b667b932a8'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        for statement in POSTGRES_AUDIT_TRIGGER_STATEMENTS:
            op.execute(statement)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        for statement in POSTGRES_AUDIT_TRIGGER_DROP_STATEMENTS:
            op.execute(statement)
