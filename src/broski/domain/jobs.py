"""Job queue and approval workflow services."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import BroskiError, NotFoundError
from broski.db.models import ApprovalRequest, Job, utcnow
from broski.domain import loops as loops_service
from broski.domain import plans as plans_service
from broski.domain.audit import record_audit_event


def job_snapshot(job: Job) -> dict[str, Any]:
    return {
        "id": job.id,
        "project_id": job.project_id,
        "method": job.method,
        "target": job.target,
        "port": job.port,
        "protocol": job.protocol,
        "parameters": job.parameters,
        "status": job.status,
        "risk_tier": job.risk_tier,
        "requires_approval": job.requires_approval,
        "limits": job.limits,
        "requested_by": job.requested_by,
        "error": job.error,
        "result_summary": job.result_summary,
    }


def approval_snapshot(approval: ApprovalRequest) -> dict[str, Any]:
    return {
        "id": approval.id,
        "job_id": approval.job_id,
        "project_id": approval.project_id,
        "status": approval.status,
        "requested_by": approval.requested_by,
        "action": approval.action,
        "requesting_agent": approval.requesting_agent,
        "task_id": approval.task_id,
        "decided_by": approval.decided_by,
        "reason": approval.reason,
        "decided_at": approval.decided_at.isoformat() if approval.decided_at else None,
    }


def _load_job(session: Session, job_id: str) -> Job:
    stmt = (
        select(Job)
        .options(selectinload(Job.approvals), selectinload(Job.evidences))
        .where(Job.id == job_id)
        .execution_options(populate_existing=True)
    )
    job = session.scalars(stmt).first()
    if job is None:
        raise NotFoundError(f"Job '{job_id}' not found")
    return job


def get_job(session: Session, job_id: str) -> Job:
    return _load_job(session, job_id)


def list_jobs(session: Session, *, project_id: str | None = None) -> list[Job]:
    stmt = (
        select(Job)
        .options(selectinload(Job.approvals), selectinload(Job.evidences))
        .order_by(Job.created_at.desc())
    )
    if project_id is not None:
        stmt = stmt.where(Job.project_id == project_id)
    return list(session.scalars(stmt))


def count_project_jobs(session: Session, *, project_id: str) -> int:
    stmt = select(func.count()).select_from(Job).where(
        Job.project_id == project_id,
        Job.status.in_(("pending_approval", "queued", "running", "succeeded", "failed")),
    )
    return int(session.scalar(stmt) or 0)


def list_approvals(
    session: Session,
    *,
    project_id: str | None = None,
    status: str | None = None,
) -> list[ApprovalRequest]:
    stmt = (
        select(ApprovalRequest)
        .options(selectinload(ApprovalRequest.job))
        .order_by(ApprovalRequest.created_at.desc())
    )
    if project_id is not None:
        stmt = stmt.where(ApprovalRequest.project_id == project_id)
    if status is not None:
        stmt = stmt.where(ApprovalRequest.status == status)
    return list(session.scalars(stmt))


def claim_next_job(session: Session) -> Job | None:
    stmt = (
        select(Job)
        .where(Job.status == "queued")
        .order_by(Job.created_at, Job.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )
    job = session.scalars(stmt).first()
    if job is None:
        return None
    job.status = "running"
    job.started_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id="worker",
        action="job.started",
        entity_type="job",
        entity_id=job.id,
        project_id=job.project_id,
        after=job_snapshot(job),
    )
    session.commit()
    return _load_job(session, job.id)


def claim_job(session: Session, *, job_id: str, actor_id: str = "worker") -> Job:
    job = _load_job(session, job_id)
    if job.status != "queued":
        raise BroskiError(
            f"Job '{job_id}' is not queued (current status: {job.status})",
            code="job_not_queued",
            status_code=409,
        )
    job.status = "running"
    job.started_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="job.started",
        entity_type="job",
        entity_id=job.id,
        project_id=job.project_id,
        after=job_snapshot(job),
    )
    session.commit()
    return _load_job(session, job.id)


def decide_approval(
    session: Session,
    *,
    actor_id: str,
    approval_id: str,
    approve: bool,
    reason: str | None = None,
) -> ApprovalRequest:
    stmt = (
        select(ApprovalRequest)
        .options(selectinload(ApprovalRequest.job))
        .where(ApprovalRequest.id == approval_id)
        .execution_options(populate_existing=True)
    )
    approval = session.scalars(stmt).first()
    if approval is None:
        raise NotFoundError(f"Approval request '{approval_id}' not found")
    if approval.status != "pending":
        raise BroskiError(
            f"Approval request is already '{approval.status}'",
            code="approval_not_pending",
            status_code=409,
        )

    job = approval.job
    before = approval_snapshot(approval)
    approval.status = "approved" if approve else "denied"
    approval.decided_by = actor_id
    approval.decided_at = utcnow()
    approval.reason = reason

    if approve:
        job.status = "queued"
        action = "approval.approved"
    else:
        job.status = "denied"
        job.error = "Approval denied" + (f": {reason}" if reason else "")
        job.finished_at = utcnow()
        action = "approval.denied"

    session.flush()
    if approve:
        queued_loop = loops_service.queue_loop_for_approved_job(
            session, job_id=job.id, actor_id=actor_id
        )
        if queued_loop is not None:
            plans_service.queue_plan_for_loop_approval(
                session, loop_run_id=queued_loop.id, actor_id=actor_id
            )
    else:
        loops_service.block_loop_for_denied_job(
            session, job_id=job.id, actor_id=actor_id, reason=reason
        )
    record_audit_event(
        session,
        actor_id=actor_id,
        action=action,
        entity_type="approval",
        entity_id=approval.id,
        project_id=job.project_id,
        before=before,
        after=approval_snapshot(approval),
        details={"job_id": job.id, "approve": approve, "reason": reason},
    )
    if approve:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="job.queued",
            entity_type="job",
            entity_id=job.id,
            project_id=job.project_id,
            after=job_snapshot(job),
        )
    session.commit()
    return approval
