"""Sidebar count badges for accessible projects."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.db.models import (
    AgentCampaign,
    ApprovalRequest,
    Assessment,
    AssessmentPlan,
    AssessmentProject,
    Asset,
    Evidence,
    ExploitationRequest,
    Finding,
    Job,
    LoopRun,
    Report,
    ResearchItem,
    ValidationRecord,
)
from broski.domain import acl

ACTIVE_JOB_STATUSES = ("pending_approval", "queued", "running")
ACTIVE_PLAN_STATUSES = ("queued", "running", "awaiting_approval")
ACTIVE_LOOP_STATUSES = ("queued", "running", "awaiting_approval")
ACTIVE_CAMPAIGN_STATUSES = ("active",)


def _count(
    session: Session,
    model: Any,
    allowed: set[str] | None,
    *,
    statuses: tuple[str, ...] | None = None,
) -> int:
    if allowed is not None and not allowed:
        return 0
    stmt = select(func.count()).select_from(model)
    if allowed is not None:
        stmt = stmt.where(model.project_id.in_(allowed))
    if statuses is not None:
        stmt = stmt.where(model.status.in_(statuses))
    return int(session.scalar(stmt) or 0)


def sidebar_counts(session: Session, auth: Any) -> dict[str, int]:
    allowed = acl.accessible_project_ids(session, auth)
    if allowed is None:
        projects = int(
            session.scalar(select(func.count()).select_from(AssessmentProject)) or 0
        )
    else:
        projects = len(allowed)
    return {
        "projects": projects,
        "assessments": _count(session, Assessment, allowed),
        "findings": _count(session, Finding, allowed),
        "assets": _count(session, Asset, allowed),
        "evidence": _count(session, Evidence, allowed),
        "research": _count(session, ResearchItem, allowed),
        "validation": _count(session, ValidationRecord, allowed),
        "pending_exploitation": _count(
            session,
            ExploitationRequest,
            allowed,
            statuses=("pending_approval",),
        ),
        "pending_approvals": _count(
            session,
            ApprovalRequest,
            allowed,
            statuses=("pending",),
        ),
        "active_jobs": _count(session, Job, allowed, statuses=ACTIVE_JOB_STATUSES),
        "active_plans": _count(
            session, AssessmentPlan, allowed, statuses=ACTIVE_PLAN_STATUSES
        ),
        "active_loops": _count(
            session, LoopRun, allowed, statuses=ACTIVE_LOOP_STATUSES
        ),
        "active_campaigns": _count(
            session, AgentCampaign, allowed, statuses=ACTIVE_CAMPAIGN_STATUSES
        ),
        "draft_reports": _count(
            session, Report, allowed, statuses=("draft",)
        ),
    }
