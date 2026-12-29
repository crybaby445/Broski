"""Persistent assessment-plan and plan-task services."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import BroskiError, NotFoundError
from broski.db.models import (
    AssessmentPlan,
    LoopRun,
    PlanCheckpoint,
    PlanTask,
    utcnow,
)
from broski.domain import loops as loops_service
from broski.domain.audit import record_audit_event

TERMINAL_PLAN_STATUSES = ("completed", "blocked", "cancelled", "failed")


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def plan_task_snapshot(task: PlanTask) -> dict[str, Any]:
    return {
        "id": task.id,
        "plan_id": task.plan_id,
        "order_index": task.order_index,
        "task_type": task.task_type,
        "parameters": task.parameters,
        "depends_on": task.depends_on,
        "status": task.status,
        "error": task.error,
        "loop_run_id": task.loop_run_id,
        "report_id": task.report_id,
        "agent_session_id": task.agent_session_id,
    }


def plan_snapshot(plan: AssessmentPlan) -> dict[str, Any]:
    return {
        "id": plan.id,
        "project_id": plan.project_id,
        "objective": plan.objective,
        "status": plan.status,
        "stop_reason": plan.stop_reason,
        "orchestration_mode": plan.orchestration_mode,
        "workflow_version": plan.workflow_version,
        "finalized_at": plan.finalized_at.isoformat() if plan.finalized_at else None,
        "archived_at": plan.archived_at.isoformat() if plan.archived_at else None,
        "archived_by": plan.archived_by,
        "max_tasks": plan.max_tasks,
        "allow_recon_loop": plan.allow_recon_loop,
        "scheduled_for": (
            plan.scheduled_for.isoformat() if plan.scheduled_for else None
        ),
        "cycle_count": plan.cycle_count,
        "replan_count": plan.replan_count,
        "max_cycles": plan.max_cycles,
        "max_replans": plan.max_replans,
        "max_task_retries": plan.max_task_retries,
        "require_evidence_validation": plan.require_evidence_validation,
        "review_acknowledged": plan.review_acknowledged,
        "deadline_at": plan.deadline_at.isoformat() if plan.deadline_at else None,
        "preflight": plan.preflight,
        "last_decision": plan.last_decision,
        "decision_history": plan.decision_history,
        "cancel_requested": plan.cancel_requested,
        "claimed_by": plan.claimed_by,
        "lease_expires_at": (
            plan.lease_expires_at.isoformat() if plan.lease_expires_at else None
        ),
        "heartbeat_at": plan.heartbeat_at.isoformat() if plan.heartbeat_at else None,
        "requested_by": plan.requested_by,
        "error": plan.error,
    }


def _load_plan(session: Session, plan_id: str) -> AssessmentPlan:
    stmt = (
        select(AssessmentPlan)
        .options(selectinload(AssessmentPlan.tasks))
        .where(AssessmentPlan.id == plan_id)
        .execution_options(populate_existing=True)
    )
    plan = session.scalars(stmt).first()
    if plan is None:
        raise NotFoundError(f"Assessment plan '{plan_id}' not found")
    return plan


def get_plan(session: Session, plan_id: str) -> AssessmentPlan:
    return _load_plan(session, plan_id)


def list_plans(session: Session, *, project_id: str) -> list[AssessmentPlan]:
    stmt = (
        select(AssessmentPlan)
        .options(selectinload(AssessmentPlan.tasks))
        .where(AssessmentPlan.project_id == project_id)
        .order_by(AssessmentPlan.created_at.desc())
    )
    return list(session.scalars(stmt))


def create_plan(
    session: Session,
    *,
    project_id: str,
    requested_by: str,
    objective: str | None,
    max_tasks: int,
    allow_recon_loop: bool,
    status: str = "running",
    scheduled_for: datetime | None = None,
    max_cycles: int = 4,
    max_replans: int = 2,
    max_task_retries: int = 1,
    require_evidence_validation: bool = True,
    orchestration_mode: str = "standard",
    deadline_at: datetime | None = None,
    preflight: dict[str, Any] | None = None,
) -> AssessmentPlan:
    plan = AssessmentPlan(
        project_id=project_id,
        objective=objective,
        status=status,
        orchestration_mode=orchestration_mode,
        workflow_version="1",
        requested_by=requested_by,
        max_tasks=max_tasks,
        allow_recon_loop=allow_recon_loop,
        scheduled_for=_as_utc(scheduled_for) if scheduled_for is not None else None,
        cycle_count=0,
        replan_count=0,
        max_cycles=max_cycles,
        max_replans=max_replans,
        max_task_retries=max_task_retries,
        require_evidence_validation=require_evidence_validation,
        review_acknowledged=False,
        deadline_at=_as_utc(deadline_at) if deadline_at is not None else None,
        preflight=dict(preflight or {}),
        last_decision={},
        decision_history=[],
        cancel_requested=False,
        started_at=utcnow() if status == "running" else None,
        llm_errors=[],
        result_summary={},
    )
    session.add(plan)
    session.flush()
    from broski.domain import assessments as assessments_service

    assessments_service.sync_assessment_from_plan(session, plan)
    return plan


def record_checkpoint(
    session: Session,
    *,
    plan: AssessmentPlan,
    node: str,
    state: dict[str, Any] | None = None,
    cycle: int | None = None,
) -> PlanCheckpoint:
    checkpoint = PlanCheckpoint(
        plan_id=plan.id,
        project_id=plan.project_id,
        cycle=cycle if cycle is not None else plan.cycle_count,
        node=node,
        state=dict(state or {}),
    )
    session.add(checkpoint)
    session.flush()
    return checkpoint


def list_plan_checkpoints(session: Session, plan_id: str) -> list[PlanCheckpoint]:
    return list(
        session.scalars(
            select(PlanCheckpoint)
            .where(PlanCheckpoint.plan_id == plan_id)
            .order_by(PlanCheckpoint.created_at, PlanCheckpoint.id)
        )
    )


def archive_plan(
    session: Session, *, plan_id: str, actor_id: str
) -> AssessmentPlan:
    plan = _load_plan(session, plan_id)
    if plan.archived_at is not None:
        return plan
    if plan.status not in TERMINAL_PLAN_STATUSES:
        raise BroskiError(
            f"Only terminal plans can be archived (current status: {plan.status})",
            code="plan_not_archivable",
            status_code=409,
        )
    now = utcnow()
    plan.archived_at = now
    plan.archived_by = actor_id
    plan.updated_at = now
    report_ids = [task.report_id for task in plan.tasks if task.report_id]
    details = {
        "plan_id": plan.id,
        "archived_by": actor_id,
        "status": plan.status,
        "stop_reason": plan.stop_reason,
        "workflow_version": plan.workflow_version,
        "final_report_id": report_ids[-1] if report_ids else None,
        "report_count": len(report_ids),
    }
    session.flush()
    record_checkpoint(
        session,
        plan=plan,
        node="archived",
        state=details,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.archived",
        entity_type="plan",
        entity_id=plan.id,
        project_id=plan.project_id,
        details=details,
    )
    session.commit()
    return _load_plan(session, plan.id)


def add_plan_task(
    session: Session,
    *,
    plan: AssessmentPlan,
    order_index: int,
    task_type: str,
    parameters: dict[str, Any],
    depends_on: list[str],
    input_summary: dict[str, Any] | None = None,
) -> PlanTask:
    task = PlanTask(
        plan_id=plan.id,
        project_id=plan.project_id,
        order_index=order_index,
        task_type=task_type,
        parameters=parameters,
        depends_on=depends_on,
        status="pending",
        attempt_count=1,
        input_summary=input_summary or {},
        output_summary={},
    )
    plan.tasks.append(task)
    session.flush()
    return task


def claim_next_plan(
    session: Session,
    *,
    worker_id: str = "worker",
    lease_seconds: float = 60.0,
) -> AssessmentPlan | None:
    now = utcnow()
    lease_expires = now + timedelta(seconds=lease_seconds)
    due_filter = or_(
        AssessmentPlan.scheduled_for.is_(None),
        AssessmentPlan.scheduled_for <= now,
    )
    queued_id = (
        select(AssessmentPlan.id)
        .where(AssessmentPlan.status == "queued", due_filter)
        .order_by(AssessmentPlan.created_at, AssessmentPlan.id)
        .limit(1)
        .scalar_subquery()
    )
    stmt = (
        update(AssessmentPlan)
        .where(
            AssessmentPlan.id == queued_id,
            AssessmentPlan.status == "queued",
            due_filter,
        )
        .values(
            status="running",
            claimed_by=worker_id,
            lease_expires_at=lease_expires,
            heartbeat_at=now,
            started_at=func.coalesce(AssessmentPlan.started_at, now),
            updated_at=now,
        )
        .returning(AssessmentPlan.id)
    )
    plan_id = session.execute(stmt).scalar_one_or_none()
    session.commit()
    if plan_id is None:
        return None
    plan = _load_plan(session, str(plan_id))
    from broski.domain import assessments as assessments_service

    assessments_service.sync_assessment_from_plan(session, plan)
    session.commit()
    return plan


def heartbeat_plan(
    session: Session,
    *,
    plan_id: str,
    worker_id: str,
    lease_seconds: float = 60.0,
) -> bool:
    plan = session.get(AssessmentPlan, plan_id)
    if plan is None or plan.status != "running" or plan.claimed_by != worker_id:
        return False
    now = utcnow()
    plan.heartbeat_at = now
    plan.lease_expires_at = now + timedelta(seconds=lease_seconds)
    plan.updated_at = now
    session.flush()
    session.commit()
    return True


def recover_expired_plans(
    session: Session, *, now: datetime | None = None
) -> list[str]:
    current = _as_utc(now or utcnow())
    plans = list(
        session.scalars(
            select(AssessmentPlan)
            .options(selectinload(AssessmentPlan.tasks))
            .where(
                AssessmentPlan.status == "running",
                AssessmentPlan.lease_expires_at.is_not(None),
            )
        )
    )
    recovered: list[str] = []
    for plan in plans:
        lease = plan.lease_expires_at
        if lease is None or _as_utc(lease) >= current:
            continue
        recovered.append(plan.id)
        if plan.cancel_requested:
            plan.status = "cancelled"
            plan.stop_reason = "cancelled"
            plan.finished_at = utcnow()
            for task in plan.tasks:
                if task.status in ("pending", "running", "awaiting_approval"):
                    task.status = "cancelled"
                    task.error = "Plan cancelled after lease expiry"
                    task.finished_at = utcnow()
                    task.updated_at = utcnow()
            record_audit_event(
                session,
                actor_id="worker",
                action="plan.cancelled",
                entity_type="plan",
                entity_id=plan.id,
                project_id=plan.project_id,
                details={"reason": "lease_expired_cancel_requested", **plan_snapshot(plan)},
            )
        else:
            plan.status = "queued"
            plan.stop_reason = None
            plan.claimed_by = None
            plan.lease_expires_at = None
            plan.heartbeat_at = None
            plan.updated_at = utcnow()
            for task in plan.tasks:
                if task.status == "running":
                    task.status = "pending"
                    task.error = None
                    task.started_at = None
                    task.updated_at = utcnow()
            record_audit_event(
                session,
                actor_id="worker",
                action="plan.requeued",
                entity_type="plan",
                entity_id=plan.id,
                project_id=plan.project_id,
                details={"reason": "lease_expired", **plan_snapshot(plan)},
            )
    if recovered:
        session.flush()
        session.commit()
    return recovered


def mark_plan_failed(
    session: Session, *, plan_id: str, actor_id: str, error: str
) -> AssessmentPlan:
    plan = _load_plan(session, plan_id)
    plan.status = "failed"
    plan.stop_reason = "plan_error"
    plan.error = error[:2000]
    plan.finished_at = utcnow()
    plan.updated_at = utcnow()
    plan.claimed_by = None
    plan.lease_expires_at = None
    plan.heartbeat_at = None
    for task in plan.tasks:
        if task.status in ("pending", "running", "awaiting_approval"):
            task.status = "failed" if task.status == "running" else "skipped"
            task.error = "Plan failed before task completion"
            task.finished_at = utcnow()
            task.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.failed",
        entity_type="plan",
        entity_id=plan.id,
        project_id=plan.project_id,
        details={"error": plan.error, "failed_by": actor_id},
    )
    from broski.domain import assessments as assessments_service

    assessments_service.sync_assessment_from_plan(session, plan)
    session.commit()
    return _load_plan(session, plan.id)


def queue_plan_for_loop_approval(
    session: Session, *, loop_run_id: str, actor_id: str
) -> AssessmentPlan | None:
    tasks = list(
        session.scalars(
            select(PlanTask).where(
                PlanTask.loop_run_id == loop_run_id,
                PlanTask.status == "awaiting_approval",
            )
        )
    )
    queued_plan: AssessmentPlan | None = None
    for task in tasks:
        plan = session.get(AssessmentPlan, task.plan_id)
        if plan is None or plan.status != "awaiting_approval":
            continue
        plan.status = "queued"
        plan.stop_reason = None
        plan.finished_at = None
        plan.updated_at = utcnow()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.queued",
            entity_type="plan",
            entity_id=plan.id,
            project_id=plan.project_id,
            details={
                "reason": "loop_approval_approved",
                "loop_run_id": loop_run_id,
                "task_id": task.id,
            },
        )
        queued_plan = plan
    if queued_plan is not None:
        session.flush()
    return queued_plan


def cancel_plan(session: Session, *, plan_id: str, actor_id: str) -> AssessmentPlan:
    plan = _load_plan(session, plan_id)
    if plan.status in TERMINAL_PLAN_STATUSES:
        raise BroskiError(
            f"Assessment plan is already '{plan.status}' and cannot be cancelled",
            code="plan_not_cancellable",
            status_code=409,
        )
    if plan.status == "running":
        plan.cancel_requested = True
        plan.updated_at = utcnow()
        session.flush()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.cancel_requested",
            entity_type="plan",
            entity_id=plan.id,
            project_id=plan.project_id,
            details={"cancelled_by": actor_id, "plan_id": plan.id},
        )
        session.commit()
        return _load_plan(session, plan.id)

    for task in plan.tasks:
        if (
            task.task_type == "recon_loop"
            and task.loop_run_id
            and task.status in ("awaiting_approval", "running")
        ):
            loop_run = session.get(LoopRun, task.loop_run_id)
            if loop_run is not None and loop_run.status not in (
                "completed",
                "blocked",
                "cancelled",
                "failed",
            ):
                loops_service.cancel_loop_run(
                    session, loop_run_id=loop_run.id, actor_id=actor_id
                )
    for task in plan.tasks:
        if task.status in ("pending", "running", "awaiting_approval"):
            task.status = "cancelled"
            task.error = "Plan cancelled"
            task.updated_at = utcnow()
            if task.finished_at is None:
                task.finished_at = utcnow()
    plan.status = "cancelled"
    plan.stop_reason = "cancelled"
    plan.cancel_requested = True
    plan.claimed_by = None
    plan.lease_expires_at = None
    plan.heartbeat_at = None
    plan.finished_at = utcnow()
    plan.updated_at = utcnow()
    session.flush()
    from broski.domain import assessments as assessments_service

    assessments_service.sync_assessment_from_plan(session, plan)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.cancelled",
        entity_type="plan",
        entity_id=plan.id,
        project_id=plan.project_id,
        details={"cancelled_by": actor_id, **plan_snapshot(plan)},
    )
    session.commit()
    return _load_plan(session, plan.id)
