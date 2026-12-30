"""project description and mandatory goal

Revision ID: project_goal_description_001
Revises: project_assessments_001
Create Date: 2026-12-29 03:00:00.000000
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "project_goal_description_001"
down_revision: str | None = "project_assessments_001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DEFAULT_GOAL = "Perform an authorized security assessment of the configured targets."


def _loads(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value) if value else []
    except (TypeError, ValueError):
        return []


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    for table in ("projects",):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column("description", sa.Text(), nullable=True))
            batch_op.add_column(sa.Column("goal", sa.Text(), nullable=True))
    projects = bind.execute(
        sa.text(
            "SELECT id, default_objective, goals FROM projects"
        )
    ).mappings().all()
    project_table = sa.table(
        "projects",
        sa.column("id", sa.String),
        sa.column("description", sa.Text),
        sa.column("goal", sa.Text),
    )
    for row in projects:
        old_objective = (row.get("default_objective") or "").strip()
        old_goals = _loads(row.get("goals"))
        goal = ""
        if isinstance(old_goals, list):
            goal = ". ".join(str(item).strip() for item in old_goals if str(item).strip())
        if not goal:
            goal = old_objective or DEFAULT_GOAL
        bind.execute(
            project_table.update()
            .where(project_table.c.id == row["id"])
            .values(description=old_objective or None, goal=goal)
        )
    if dialect == "sqlite":
        with op.batch_alter_table("projects", schema=None) as batch_op:
            batch_op.alter_column(
                "goal",
                existing_type=sa.Text(),
                nullable=False,
                server_default=DEFAULT_GOAL,
            )
    else:
        op.alter_column(
            "projects",
            "goal",
            existing_type=sa.Text(),
            nullable=False,
            server_default=DEFAULT_GOAL,
        )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    projects = bind.execute(sa.text("SELECT id, description, goal FROM projects")).mappings().all()
    project_table = sa.table(
        "projects",
        sa.column("id", sa.String),
        sa.column("default_objective", sa.Text),
        sa.column("goals", sa.JSON),
    )
    for row in projects:
        bind.execute(
            project_table.update()
            .where(project_table.c.id == row["id"])
            .values(
                default_objective=row.get("description"),
                goals=[row.get("goal")] if row.get("goal") else [],
            )
        )
    for column in ("goal", "description"):
        if dialect == "sqlite":
            with op.batch_alter_table("projects", schema=None) as batch_op:
                batch_op.drop_column(column)
        else:
            op.drop_column("projects", column)
