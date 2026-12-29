"""Aggregated project status for dashboard live polling and summaries."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.db.assessment_context import current_assessment_id
from broski.db.models import (
    ApprovalRequest,
    AssessmentPlan,
    Asset,
    Evidence,
    Job,
    LoopRun,
    Report,
    Service,
)
from broski.domain import findings as findings_service

ACTIVE_JOB_STATUSES = frozenset({"pending_approval", "queued", "running"})
ACTIVE_PLAN_STATUSES = frozenset({"queued", "running"})
ACTIVE_LOOP_STATUSES = frozenset({"queued", "running", "awaiting_approval"})


def _status_counts(session: Session, model: Any, project_id: str) -> dict[str, int]:
    rows = session.execute(
        select(model.status, func.count())
        .where(model.project_id == project_id)
        .group_by(model.status)
    ).all()
    return {str(status): int(count) for status, count in rows}


def _scalar_count(session: Session, stmt: Any) -> int:
    return int(session.scalar(stmt) or 0)


def build_project_summary(session: Session, project_id: str) -> dict[str, Any]:
    findings = findings_service.list_findings(session, project_id=project_id)
    priority_counts: dict[str, int] = {}
    validation_counts: dict[str, int] = {}
    for finding in findings:
        priority = (
            finding.risk_assessment.computed_priority
            if finding.risk_assessment is not None
            else finding.severity
        )
        priority_counts[priority] = priority_counts.get(priority, 0) + 1
        validation_counts[finding.validation_status] = (
            validation_counts.get(finding.validation_status, 0) + 1
        )

    jobs_by_status = _status_counts(session, Job, project_id)
    plans_by_status = _status_counts(session, AssessmentPlan, project_id)
    loops_by_status = _status_counts(session, LoopRun, project_id)
    reports_by_status = _status_counts(session, Report, project_id)
    pending_approvals = _scalar_count(
        session,
        select(func.count())
        .select_from(ApprovalRequest)
        .where(
            ApprovalRequest.project_id == project_id,
            ApprovalRequest.status == "pending",
        ),
    )
    assets = _scalar_count(
        session,
        select(func.count()).select_from(Asset).where(Asset.project_id == project_id),
    )
    services = _scalar_count(
        session,
        select(func.count())
        .select_from(Service)
        .where(Service.project_id == project_id),
    )
    evidence = _scalar_count(
        session,
        select(func.count())
        .select_from(Evidence)
        .where(Evidence.project_id == project_id),
    )
    active = (
        pending_approvals > 0
        or any(status in ACTIVE_JOB_STATUSES for status in jobs_by_status)
        or any(status in ACTIVE_PLAN_STATUSES for status in plans_by_status)
        or any(status in ACTIVE_LOOP_STATUSES for status in loops_by_status)
    )
    summary: dict[str, Any] = {
        "project_id": project_id,
        "assessment_id": current_assessment_id(),
        "active": active,
        "assets": assets,
        "services": services,
        "findings": len(findings),
        "evidence": evidence,
        "pending_approvals": pending_approvals,
        "jobs_by_status": jobs_by_status,
        "plans_by_status": plans_by_status,
        "loops_by_status": loops_by_status,
        "reports_by_status": reports_by_status,
        "priority_counts": priority_counts,
        "validation_counts": validation_counts,
    }
    payload = json.dumps(summary, sort_keys=True, separators=(",", ":"))
    summary["state_hash"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return summary
