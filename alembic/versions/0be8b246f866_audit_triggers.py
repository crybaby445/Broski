"""audit triggers

Revision ID: 0be8b246f866
Revises: 652e9b648c4b
Create Date: 2026-12-27 19:25:07.565446
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0be8b246f866"
down_revision: str | None = "652e9b648c4b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TRIGGERS: tuple[str, ...] = (
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_update "
    "BEFORE UPDATE ON audit_events BEGIN "
    "SELECT RAISE(ABORT, 'audit_events is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_delete "
    "BEFORE DELETE ON audit_events BEGIN "
    "SELECT RAISE(ABORT, 'audit_events is append-only'); END",
)
_DROPS: tuple[str, ...] = (
    "DROP TRIGGER IF EXISTS audit_events_no_update",
    "DROP TRIGGER IF EXISTS audit_events_no_delete",
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        for statement in _TRIGGERS:
            op.execute(statement)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        for statement in _DROPS:
            op.execute(statement)
