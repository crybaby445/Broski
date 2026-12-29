"""split project templates from assessment runs

Revision ID: project_assessments_001
Revises: agent_goal_controls_001
Create Date: 2026-12-29 02:30:00.000000
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "project_assessments_001"
down_revision: str | None = "agent_goal_controls_001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PROJECT_COLUMNS: tuple[tuple[str, Any, Any], ...] = (
    ("default_objective", sa.Text(), None),
    ("goals", sa.JSON(), sa.text("'[]'")),
    ("default_max_tasks", sa.Integer(), sa.text("8")),
    ("default_allow_recon_loop", sa.Boolean(), sa.true()),
    ("default_orchestration_mode", sa.String(16), sa.text("'autonomous'")),
)

RUNTIME_TABLES = (
    "audit_events",
    "agent_runs",
    "reports",
    "loop_runs",
    "loop_steps",
    "assessment_plans",
    "plan_checkpoints",
    "plan_tasks",
    "agent_campaigns",
    "agent_sessions",
    "agent_actions",
    "agent_budget_grants",
    "agent_budget_reservations",
    "agent_usage_events",
    "entity_links",
    "agent_messages",
    "agent_blackboard",
    "jobs",
    "approval_requests",
    "evidence",
    "assets",
    "services",
    "recon_endpoints",
    "recon_leads",
    "recon_coverage",
    "research_items",
    "validation_records",
    "exploitation_requests",
    "findings",
    "risk_assessments",
)

PROJECT_RUNTIME_TABLES = (
    "agent_runs",
    "reports",
    "loop_runs",
    "assessment_plans",
    "plan_checkpoints",
    "plan_tasks",
    "agent_campaigns",
    "agent_sessions",
    "entity_links",
    "agent_messages",
    "agent_blackboard",
    "jobs",
    "approval_requests",
    "evidence",
    "assets",
    "services",
    "recon_endpoints",
    "recon_leads",
    "recon_coverage",
    "research_items",
    "validation_records",
    "exploitation_requests",
    "findings",
    "risk_assessments",
)

CHILD_BACKFILLS = (
    ("loop_steps", "loop_runs", "loop_run_id"),
    ("agent_actions", "agent_campaigns", "campaign_id"),
    ("agent_budget_grants", "agent_campaigns", "campaign_id"),
    ("agent_budget_reservations", "agent_campaigns", "campaign_id"),
    ("agent_usage_events", "agent_campaigns", "campaign_id"),
)

UNIQUE_SWAPS = (
    (
        "assets",
        "uq_assets_project_identifier",
        "uq_assets_assessment_identifier",
        ["assessment_id", "identifier"],
    ),
    (
        "recon_endpoints",
        "uq_recon_endpoints_project_url",
        "uq_recon_endpoints_assessment_url",
        ["assessment_id", "url"],
    ),
    (
        "recon_leads",
        "uq_recon_leads_project_kind_value",
        "uq_recon_leads_assessment_kind_value",
        ["assessment_id", "kind", "value"],
    ),
    (
        "research_items",
        "uq_research_items_project_fingerprint",
        "uq_research_items_assessment_fingerprint",
        ["assessment_id", "dedupe_fingerprint"],
    ),
    (
        "validation_records",
        "uq_validation_records_project_research_item",
        "uq_validation_records_assessment_research_item",
        ["assessment_id", "research_item_id"],
    ),
    (
        "findings",
        "uq_findings_project_fingerprint",
        "uq_findings_assessment_fingerprint",
        ["assessment_id", "dedupe_fingerprint"],
    ),
)


def _loads(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _create_assessments_table() -> None:
    op.create_table(
        "assessments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("run_number", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(255)),
        sa.Column("name", sa.String(255)),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("objective", sa.Text()),
        sa.Column("goals_snapshot", sa.JSON(), nullable=False),
        sa.Column("authorization_snapshot", sa.JSON()),
        sa.Column("scope_snapshot", sa.JSON(), nullable=False),
        sa.Column("config_snapshot", sa.JSON(), nullable=False),
        sa.Column("config_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column(
            "exploitation_mode", sa.String(16), nullable=False, server_default="copilot"
        ),
        sa.Column(
            "orchestration_mode", sa.String(16), nullable=False, server_default="autonomous"
        ),
        sa.Column("max_tasks", sa.Integer(), nullable=False, server_default="8"),
        sa.Column(
            "allow_recon_loop", sa.Boolean(), nullable=False, server_default=sa.true()
        ),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "project_id", "run_number", name="uq_assessments_project_run_number"
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'queued', 'running', 'awaiting_approval', "
            "'completed', 'failed', 'cancelled', 'archived')",
            name="ck_assessments_status",
        ),
        sa.CheckConstraint(
            "exploitation_mode IN ('copilot', 'auto')",
            name="ck_assessments_exploitation_mode",
        ),
    )
    op.create_index("ix_assessments_project_id", "assessments", ["project_id"])
    op.create_index("ix_assessments_created_at", "assessments", ["created_at"])


def _backfill() -> dict[str, str]:
    bind = op.get_bind()
    now = datetime.now(UTC)
    projects = bind.execute(sa.text("SELECT * FROM projects")).mappings().all()
    project_map: dict[str, str] = {}
    assessment_table = sa.table(
        "assessments",
        sa.column("id", sa.String),
        sa.column("project_id", sa.String),
        sa.column("run_number", sa.Integer),
        sa.column("label", sa.String),
        sa.column("name", sa.String),
        sa.column("status", sa.String),
        sa.column("objective", sa.Text),
        sa.column("goals_snapshot", sa.JSON),
        sa.column("authorization_snapshot", sa.JSON),
        sa.column("scope_snapshot", sa.JSON),
        sa.column("config_snapshot", sa.JSON),
        sa.column("config_hash", sa.String),
        sa.column("exploitation_mode", sa.String),
        sa.column("orchestration_mode", sa.String),
        sa.column("max_tasks", sa.Integer),
        sa.column("allow_recon_loop", sa.Boolean),
        sa.column("created_by", sa.String),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("started_at", sa.DateTime(timezone=True)),
        sa.column("finished_at", sa.DateTime(timezone=True)),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    for project in projects:
        project_id = str(project["id"])
        assessment_id = str(uuid.uuid4())
        project_map[project_id] = assessment_id
        auth_row = bind.execute(
            sa.text("SELECT * FROM authorization_records WHERE project_id = :pid"),
            {"pid": project_id},
        ).mappings().first()
        auth_snapshot = None
        if auth_row is not None:
            auth_snapshot = {
                "id": auth_row["id"],
                "project_id": auth_row["project_id"],
                "authorizer": auth_row["authorizer"],
                "approval_reference": auth_row["approval_reference"],
                "authorized_targets": _loads(auth_row["authorized_targets"], []),
                "document_filename": auth_row.get("document_filename"),
                "document_path": auth_row.get("document_path"),
                "document_sha256": auth_row.get("document_sha256"),
            }
        scope_rows = bind.execute(
            sa.text("SELECT * FROM scope_rules WHERE project_id = :pid ORDER BY created_at"),
            {"pid": project_id},
        ).mappings().all()
        scope_snapshot = [
            {
                "id": row["id"],
                "project_id": row["project_id"],
                "action": row["action"],
                "target_type": row["target_type"],
                "target_value": row["target_value"],
                "ports": _loads(row["ports"], None),
                "protocols": _loads(row["protocols"], None),
                "methods": _loads(row["methods"], None),
                "max_rate_per_second": row.get("max_rate_per_second"),
                "max_concurrency": row.get("max_concurrency"),
            }
            for row in scope_rows
        ]
        restrictions = _loads(project.get("restrictions"), {})
        goals = _loads(project.get("goals"), [])
        default_objective = project.get("default_objective")
        config = {
            "project_id": project_id,
            "name": project.get("name"),
            "client": project.get("client"),
            "exploitation_mode": project.get("exploitation_mode") or "copilot",
            "restrictions": restrictions,
            "default_objective": default_objective,
            "goals": goals,
            "default_max_tasks": project.get("default_max_tasks") or 8,
            "default_allow_recon_loop": bool(project.get("default_allow_recon_loop")),
            "default_orchestration_mode": project.get("default_orchestration_mode")
            or "autonomous",
            "authorization": auth_snapshot,
            "scope_rules": scope_snapshot,
        }
        config_hash = hashlib.sha256(
            json.dumps(config, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
        bind.execute(
            assessment_table.insert().values(
                id=assessment_id,
                project_id=project_id,
                run_number=1,
                label="Initial assessment",
                name=None,
                status="draft",
                objective=default_objective,
                goals_snapshot=goals,
                authorization_snapshot=auth_snapshot,
                scope_snapshot=scope_snapshot,
                config_snapshot=config,
                config_hash=config_hash,
                exploitation_mode=project.get("exploitation_mode") or "copilot",
                orchestration_mode=project.get("default_orchestration_mode")
                or "autonomous",
                max_tasks=int(project.get("default_max_tasks") or 8),
                allow_recon_loop=bool(project.get("default_allow_recon_loop")),
                created_by="migration",
                created_at=now,
                started_at=None,
                finished_at=None,
                updated_at=now,
            )
        )
    return project_map


def _backfill_rows(project_map: dict[str, str]) -> None:
    bind = op.get_bind()
    for table_name in PROJECT_RUNTIME_TABLES:
        table = sa.table(
            table_name,
            sa.column("project_id", sa.String),
            sa.column("assessment_id", sa.String),
        )
        for project_id, assessment_id in project_map.items():
            bind.execute(
                table.update()
                .where(table.c.project_id == project_id)
                .values(assessment_id=assessment_id)
            )
    for child, parent, fk in CHILD_BACKFILLS:
        bind.execute(
            sa.text(
                f"UPDATE {child} SET assessment_id = "
                f"(SELECT assessment_id FROM {parent} WHERE {parent}.id = {child}.{fk}) "
                f"WHERE assessment_id IS NULL"
            )
        )
    audit = sa.table(
        "audit_events",
        sa.column("project_id", sa.String),
        sa.column("assessment_id", sa.String),
    )
    for project_id, assessment_id in project_map.items():
        bind.execute(
            audit.update()
            .where(audit.c.project_id == project_id)
            .values(assessment_id=assessment_id)
        )



def _drop_audit_triggers(dialect: str) -> None:
    bind = op.get_bind()
    if dialect == "sqlite":
        bind.execute(sa.text("DROP TRIGGER IF EXISTS audit_events_no_update"))
        bind.execute(sa.text("DROP TRIGGER IF EXISTS audit_events_no_delete"))
    else:
        bind.execute(sa.text("DROP TRIGGER IF EXISTS audit_events_no_write ON audit_events"))


def _create_audit_triggers(dialect: str) -> None:
    bind = op.get_bind()
    if dialect == "sqlite":
        bind.execute(
            sa.text(
                "CREATE TRIGGER IF NOT EXISTS audit_events_no_update "
                "BEFORE UPDATE ON audit_events BEGIN "
                "SELECT RAISE(ABORT, 'audit_events is append-only'); END"
            )
        )
        bind.execute(
            sa.text(
                "CREATE TRIGGER IF NOT EXISTS audit_events_no_delete "
                "BEFORE DELETE ON audit_events BEGIN "
                "SELECT RAISE(ABORT, 'audit_events is append-only'); END"
            )
        )
    else:
        bind.execute(
            sa.text(
                "CREATE TRIGGER audit_events_no_write BEFORE UPDATE OR DELETE ON "
                "audit_events FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()"
            )
        )


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    _drop_audit_triggers(dialect)
    for column_name, column_type, server_default in PROJECT_COLUMNS:
        kwargs: dict[str, Any] = {"nullable": column_name == "default_objective"}
        if server_default is not None:
            kwargs["server_default"] = server_default
        op.add_column("projects", sa.Column(column_name, column_type, **kwargs))
    if dialect != "sqlite":
        op.alter_column(
            "projects",
            "default_objective",
            existing_type=sa.Text(),
            nullable=True,
        )

    _create_assessments_table()
    project_map = _backfill()

    for table_name in RUNTIME_TABLES:
        with op.batch_alter_table(table_name, schema=None) as batch_op:
            batch_op.add_column(sa.Column("assessment_id", sa.String(36), nullable=True))
    _backfill_rows(project_map)

    for table_name in RUNTIME_TABLES:
        index_name = f"ix_{table_name}_assessment_id"
        if dialect == "sqlite":
            with op.batch_alter_table(table_name, schema=None) as batch_op:
                batch_op.alter_column(
                    "assessment_id",
                    existing_type=sa.String(36),
                    nullable=table_name == "audit_events",
                )
                batch_op.create_index(index_name, ["assessment_id"], unique=False)
                if table_name != "audit_events":
                    batch_op.create_foreign_key(
                        f"fk_{table_name}_assessment_id",
                        "assessments",
                        ["assessment_id"],
                        ["id"],
                        ondelete="CASCADE",
                    )
        else:
            op.alter_column(
                table_name,
                "assessment_id",
                existing_type=sa.String(36),
                nullable=table_name == "audit_events",
            )
            op.create_index(index_name, table_name, ["assessment_id"], unique=False)
            if table_name != "audit_events":
                op.create_foreign_key(
                    f"fk_{table_name}_assessment_id",
                    table_name,
                    "assessments",
                    ["assessment_id"],
                    ["id"],
                    ondelete="CASCADE",
                )

    for table_name, old_name, new_name, columns in UNIQUE_SWAPS:
        with op.batch_alter_table(table_name, schema=None) as batch_op:
            batch_op.drop_constraint(old_name, type_="unique")
            batch_op.create_unique_constraint(new_name, columns)
    _create_audit_triggers(dialect)


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    _drop_audit_triggers(dialect)
    for table_name, old_name, new_name, columns in reversed(UNIQUE_SWAPS):
        with op.batch_alter_table(table_name, schema=None) as batch_op:
            batch_op.drop_constraint(new_name, type_="unique")
            batch_op.create_unique_constraint(old_name, columns)
    for table_name in reversed(RUNTIME_TABLES):
        index_name = f"ix_{table_name}_assessment_id"
        if dialect == "sqlite":
            with op.batch_alter_table(table_name, schema=None) as batch_op:
                batch_op.drop_index(index_name)
                if table_name != "audit_events":
                    batch_op.drop_constraint(
                        f"fk_{table_name}_assessment_id", type_="foreignkey"
                    )
                batch_op.drop_column("assessment_id")
        else:
            if table_name != "audit_events":
                op.drop_constraint(
                    f"fk_{table_name}_assessment_id", table_name, type_="foreignkey"
                )
            op.drop_index(index_name, table_name=table_name)
            op.drop_column(table_name, "assessment_id")
    op.drop_index("ix_assessments_created_at", table_name="assessments")
    op.drop_index("ix_assessments_project_id", table_name="assessments")
    op.drop_table("assessments")
    for column_name, _column_type, _default in reversed(PROJECT_COLUMNS):
        op.drop_column("projects", column_name)
    _create_audit_triggers(dialect)
