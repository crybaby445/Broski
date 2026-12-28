"""Persistent bounded-loop run/step services."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import BroskiError, NotFoundError
from broski.db.models import ApprovalRequest, Job, LoopRun, LoopStep, utcnow
from broski.domain.audit import record_audit_event

TERMINAL_LOOP_STATUSES = ("completed", "blocked", "cancelled", "failed")


def loop_step_snapshot(step: LoopStep) -> dict[str, Any]:
    return {
        "id": step.id,
        "loop_run_id": step.loop_run_id,
        "iteration": step.iteration,
        "method": step.method,
        "target": step.target,
        "port": step.port,
        "protocol": step.protocol,
        "outcome": step.outcome,
        "job_id": step.job_id,
        "policy_code": step.policy_code,
        "error": step.error,
        "llm_reason": step.llm_reason,
        "details": step.details,
    }


def loop_run_snapshot(loop_run: LoopRun) -> dict[str, Any]:
    return {
        "id": loop_run.id,
        "project_id": loop_run.project_id,
        "loop_type": loop_run.loop_type,
        "status": loop_run.status,
        "stop_reason": loop_run.stop_reason,
        "max_iterations": loop_run.max_iterations,
        "iterations": loop_run.iterations,
        "pending_job_id": loop_run.pending_job_id,
        "requested_by": loop_run.requested_by,
        "llm_used": loop_run.llm_used,
        "llm_calls": loop_run.llm_calls,
        "llm_total_tokens": loop_run.llm_total_tokens,
        "llm_errors": loop_run.llm_errors,
        "error": loop_run.error,
    }


def _load_loop_run(session: Session, loop_run_id: str) -> LoopRun:
    stmt = (
        select(LoopRun)
        .options(selectinload(LoopRun.steps))
        .where(LoopRun.id == loop_run_id)
        .execution_options(populate_existing=True)
    )
    loop_run = session.scalars(stmt).first()
    if loop_run is None:
        raise NotFoundError(f"Loop run '{loop_run_id}' not found")
    return loop_run


def get_loop_run(session: Session, loop_run_id: str) -> LoopRun:
    return _load_loop_run(session, loop_run_id)


def list_loop_runs(session: Session, *, project_id: str) -> list[LoopRun]:
    stmt = (
        select(LoopRun)
        .options(selectinload(LoopRun.steps))
        .where(LoopRun.project_id == project_id)
        .order_by(LoopRun.created_at.desc())
    )
    return list(session.scalars(stmt))


def create_loop_run(
    session: Session,
    *,
    project_id: str,
    requested_by: str,
    max_iterations: int,
    status: str = "queued",
) -> LoopRun:
    loop_run = LoopRun(
        project_id=project_id,
        loop_type="recon",
        status=status,
        max_iterations=max_iterations,
        iterations=0,
        requested_by=requested_by,
        llm_errors=[],
        result_summary={},
    )
    session.add(loop_run)
    session.flush()
    return loop_run


def add_loop_step(
    session: Session,
    *,
    loop_run: LoopRun,
    iteration: int,
    method: str,
    target: str,
    port: int | None,
    protocol: str | None,
    outcome: str,
    job_id: str | None = None,
    policy_code: str | None = None,
    error: str | None = None,
    llm_reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> LoopStep:
    step = LoopStep(
        loop_run_id=loop_run.id,
        iteration=iteration,
        method=method,
        target=target,
        port=port,
        protocol=protocol,
        outcome=outcome,
        job_id=job_id,
        policy_code=policy_code,
        error=error,
        llm_reason=llm_reason,
        details=details or {},
    )
    loop_run.steps.append(step)
    loop_run.iterations = max(loop_run.iterations, iteration)
    loop_run.updated_at = utcnow()
    session.flush()
    return step


def claim_next_loop_run(session: Session) -> LoopRun | None:
    stmt = (
        select(LoopRun)
        .where(LoopRun.status == "queued")
        .order_by(LoopRun.created_at, LoopRun.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )
    loop_run = session.scalars(stmt).first()
    if loop_run is None:
        return None
    loop_run.status = "running"
    if loop_run.started_at is None:
        loop_run.started_at = utcnow()
    loop_run.updated_at = utcnow()
    session.flush()
    session.commit()
    return _load_loop_run(session, loop_run.id)


def queue_loop_for_approved_job(
    session: Session, *, job_id: str, actor_id: str
) -> LoopRun | None:
    stmt = (
        select(LoopRun)
        .options(selectinload(LoopRun.steps))
        .where(
            LoopRun.pending_job_id == job_id,
            LoopRun.status == "awaiting_approval",
        )
        .execution_options(populate_existing=True)
    )
    loop_run = session.scalars(stmt).first()
    if loop_run is None:
        return None
    loop_run.status = "queued"
    loop_run.stop_reason = None
    loop_run.finished_at = None
    loop_run.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.queued",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details={"job_id": job_id, "reason": "approval_approved"},
    )
    return loop_run


def block_loop_for_denied_job(
    session: Session, *, job_id: str, actor_id: str, reason: str | None
) -> LoopRun | None:
    stmt = (
        select(LoopRun)
        .options(selectinload(LoopRun.steps))
        .where(
            LoopRun.pending_job_id == job_id,
            LoopRun.status == "awaiting_approval",
        )
        .execution_options(populate_existing=True)
    )
    loop_run = session.scalars(stmt).first()
    if loop_run is None:
        return None
    error_text = "Approval denied" + (f": {reason}" if reason else "")
    for step in loop_run.steps:
        if step.job_id == job_id and step.outcome == "awaiting_approval":
            step.outcome = "denied"
            step.error = error_text
    loop_run.pending_job_id = None
    loop_run.status = "blocked"
    loop_run.stop_reason = "approval_denied"
    loop_run.error = error_text
    loop_run.finished_at = utcnow()
    loop_run.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.blocked",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details={"job_id": job_id, "reason": "approval_denied", "error": error_text},
    )
    return loop_run


def cancel_loop_run(session: Session, *, loop_run_id: str, actor_id: str) -> LoopRun:
    loop_run = _load_loop_run(session, loop_run_id)
    if loop_run.status in TERMINAL_LOOP_STATUSES:
        raise BroskiError(
            f"Loop run is already '{loop_run.status}' and cannot be cancelled",
            code="loop_not_cancellable",
            status_code=409,
        )
    if loop_run.pending_job_id:
        job = session.get(Job, loop_run.pending_job_id)
        if job is not None and job.status in ("pending_approval", "queued"):
            job.status = "cancelled"
            job.error = "Loop cancelled"
            job.finished_at = utcnow()
            session.flush()
            approvals = session.scalars(
                select(ApprovalRequest).where(
                    ApprovalRequest.job_id == job.id,
                    ApprovalRequest.status == "pending",
                )
            )
            for approval in approvals:
                approval.status = "denied"
                approval.decided_by = actor_id
                approval.decided_at = utcnow()
                approval.reason = "Loop cancelled"
                record_audit_event(
                    session,
                    actor_id=actor_id,
                    action="approval.denied",
                    entity_type="approval",
                    entity_id=approval.id,
                    project_id=job.project_id,
                    details={"job_id": job.id, "reason": "Loop cancelled"},
                )
            record_audit_event(
                session,
                actor_id=actor_id,
                action="job.cancelled",
                entity_type="job",
                entity_id=job.id,
                project_id=job.project_id,
                details={"reason": "Loop cancelled"},
            )
        for step in loop_run.steps:
            if step.job_id == loop_run.pending_job_id and step.outcome == "awaiting_approval":
                step.outcome = "cancelled"
                step.error = "Loop cancelled"
        loop_run.pending_job_id = None

    for step in loop_run.steps:
        if step.outcome == "awaiting_approval":
            step.outcome = "cancelled"
            step.error = "Loop cancelled"
    loop_run.status = "cancelled"
    loop_run.stop_reason = "cancelled"
    loop_run.finished_at = utcnow()
    loop_run.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.cancelled",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details=loop_run_snapshot(loop_run),
    )
    session.commit()
    return _load_loop_run(session, loop_run.id)


def mark_loop_failed(
    session: Session, *, loop_run_id: str, actor_id: str, error: str
) -> LoopRun:
    loop_run = _load_loop_run(session, loop_run_id)
    loop_run.status = "failed"
    loop_run.stop_reason = "loop_error"
    loop_run.error = error[:2000]
    loop_run.finished_at = utcnow()
    loop_run.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.failed",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details={"error": loop_run.error},
    )
    session.commit()
    return _load_loop_run(session, loop_run.id)
