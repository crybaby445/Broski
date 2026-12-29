"""Agent campaigns, sessions, claims/leases, and action records."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    CAMPAIGN_STATE_MUTABLE_KEYS,
    AgentBudgetLimits,
    CampaignState,
    OutcomeReason,
    OutcomeStatus,
)
from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import (
    AgentActionRecord,
    AgentCampaign,
    AgentMessageRecord,
    AgentSession,
    utcnow,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import projects as project_service
from broski.domain.assessments import effective_project
from broski.domain.audit import record_audit_event

TERMINAL_OUTCOMES: tuple[str, ...] = (
    "completed",
    "terminated",
    "blocked",
    "cancelled",
    "failed",
)
SUSPENDED_STATUSES: tuple[str, ...] = (
    "waiting_approval",
    "waiting_child",
    "waiting_message",
    "waiting_human",
)
DEFAULT_AGENT_LIMITS = AgentBudgetLimits(
    max_turns=10,
    max_tool_calls=5,
    max_tokens=20000,
    max_runtime_seconds=1800,
    max_child_agents=0,
    max_delegation_depth=0,
    max_concurrent_tasks=1,
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _enum_value(value: str | OutcomeReason | OutcomeStatus) -> str:
    return value.value if hasattr(value, "value") else str(value)


def campaign_snapshot(campaign: AgentCampaign) -> dict[str, Any]:
    return {
        "id": campaign.id,
        "project_id": campaign.project_id,
        "objective": campaign.objective,
        "success_criteria": list(campaign.success_criteria or []),
        "constraints": dict(campaign.constraints or {}),
        "stop_criteria": list(campaign.stop_criteria or []),
        "status": campaign.status,
        "outcome": campaign.outcome,
        "termination_reason": campaign.termination_reason,
        "state": dict(campaign.state or {}),
        "state_version": campaign.state_version,
        "no_progress_threshold": campaign.no_progress_threshold,
        "no_progress_action": campaign.no_progress_action,
        "review_acknowledged": campaign.review_acknowledged,
        "deadline_at": (
            campaign.deadline_at.isoformat() if campaign.deadline_at else None
        ),
        "created_by": campaign.created_by,
        "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
        "started_at": campaign.started_at.isoformat() if campaign.started_at else None,
        "finished_at": (
            campaign.finished_at.isoformat() if campaign.finished_at else None
        ),
    }


def session_snapshot(agent_session: AgentSession) -> dict[str, Any]:
    return {
        "id": agent_session.id,
        "campaign_id": agent_session.campaign_id,
        "project_id": agent_session.project_id,
        "parent_session_id": agent_session.parent_session_id,
        "agent_definition_id": agent_session.agent_definition_id,
        "goal": agent_session.goal,
        "status": agent_session.status,
        "outcome": agent_session.outcome,
        "termination_reason": agent_session.termination_reason,
        "suspension_reason": agent_session.suspension_reason,
        "turn_count": agent_session.turn_count,
        "action_count": agent_session.action_count,
        "progress_streak": agent_session.progress_streak,
        "last_decision": dict(agent_session.last_decision or {}),
        "result_summary": dict(agent_session.result_summary or {}),
        "error": agent_session.error,
        "provider": agent_session.provider,
        "model": agent_session.model,
        "skill_id": agent_session.skill_id,
        "skill_version": agent_session.skill_version,
        "llm_used": agent_session.llm_used,
        "llm_calls": agent_session.llm_calls,
        "llm_total_tokens": agent_session.llm_total_tokens,
        "lease_owner": agent_session.lease_owner,
        "lease_expires_at": (
            agent_session.lease_expires_at.isoformat()
            if agent_session.lease_expires_at
            else None
        ),
        "heartbeat_at": (
            agent_session.heartbeat_at.isoformat()
            if agent_session.heartbeat_at
            else None
        ),
        "cancel_requested": agent_session.cancel_requested,
        "pause_requested": agent_session.pause_requested,
        "started_at": (
            agent_session.started_at.isoformat() if agent_session.started_at else None
        ),
        "finished_at": (
            agent_session.finished_at.isoformat() if agent_session.finished_at else None
        ),
        "created_at": (
            agent_session.created_at.isoformat() if agent_session.created_at else None
        ),
    }


def action_snapshot(action: AgentActionRecord) -> dict[str, Any]:
    return {
        "id": action.id,
        "campaign_id": action.campaign_id,
        "session_id": action.session_id,
        "turn": action.turn,
        "action_type": action.action_type,
        "status": action.status,
        "request": dict(action.request or {}),
        "action_fingerprint": action.action_fingerprint,
        "result": action.result,
        "progress_delta": action.progress_delta,
        "tool_job_id": action.tool_job_id,
        "approval_request_id": action.approval_request_id,
        "error": action.error,
        "created_at": action.created_at.isoformat() if action.created_at else None,
        "completed_at": (
            action.completed_at.isoformat() if action.completed_at else None
        ),
    }


def get_campaign(db: Session, campaign_id: str) -> AgentCampaign:
    campaign = db.get(AgentCampaign, campaign_id)
    if campaign is None:
        raise NotFoundError(
            f"Agent campaign '{campaign_id}' not found",
            code="agent_campaign_not_found",
        )
    return campaign


def list_campaigns(db: Session, *, project_id: str) -> list[AgentCampaign]:
    return list(
        db.scalars(
            select(AgentCampaign)
            .where(AgentCampaign.project_id == project_id)
            .order_by(AgentCampaign.created_at.desc(), AgentCampaign.id.desc())
        )
    )


def get_session(db: Session, session_id: str) -> AgentSession:
    agent_session = db.get(AgentSession, session_id)
    if agent_session is None:
        raise NotFoundError(
            f"Agent session '{session_id}' not found",
            code="agent_session_not_found",
        )
    return agent_session


def list_sessions(db: Session, *, campaign_id: str) -> list[AgentSession]:
    return list(
        db.scalars(
            select(AgentSession)
            .where(AgentSession.campaign_id == campaign_id)
            .order_by(AgentSession.created_at, AgentSession.id)
        )
    )


def list_actions(db: Session, *, session_id: str) -> list[AgentActionRecord]:
    return list(
        db.scalars(
            select(AgentActionRecord)
            .where(AgentActionRecord.session_id == session_id)
            .order_by(AgentActionRecord.turn, AgentActionRecord.created_at, AgentActionRecord.id)
        )
    )


def create_campaign(
    db: Session,
    *,
    project_id: str,
    actor_id: str,
    objective: str,
    success_criteria: list[str] | None = None,
    constraints: dict[str, Any] | None = None,
    stop_criteria: list[str] | None = None,
    no_progress_threshold: int = 3,
    no_progress_action: str = "terminate",
    deadline_at: datetime | None = None,
    budget_limits: AgentBudgetLimits | dict[str, Any] | None = None,
    commit: bool = True,
) -> AgentCampaign:
    cleaned_objective = objective.strip() if isinstance(objective, str) else ""
    if not cleaned_objective or len(cleaned_objective) > 4000:
        raise ValidationError(
            "Campaign objective must be between 1 and 4000 characters",
            code="invalid_agent_campaign",
        )
    if (
        isinstance(no_progress_threshold, bool)
        or not isinstance(no_progress_threshold, int)
        or not 1 <= no_progress_threshold <= 50
    ):
        raise ValidationError(
            "no_progress_threshold must be an integer between 1 and 50",
            code="invalid_agent_campaign",
        )
    if no_progress_action not in ("pause", "terminate"):
        raise ValidationError(
            "no_progress_action must be 'pause' or 'terminate'",
            code="invalid_agent_campaign",
        )
    if budget_limits is None:
        limits = DEFAULT_AGENT_LIMITS
    elif isinstance(budget_limits, AgentBudgetLimits):
        limits = budget_limits
    elif isinstance(budget_limits, dict):
        limits = AgentBudgetLimits.model_validate(budget_limits)
    else:
        raise ValidationError(
            "budget_limits must be an AgentBudgetLimits mapping",
            code="invalid_agent_budget",
        )
    project = project_service.get_project(db, project_id)
    now = utcnow()
    constraints_payload = dict(constraints or {})
    project = effective_project(project)  # type: ignore[assignment]
    baseline_authorization = project.authorization
    constraints_payload.setdefault(
        "runtime_baseline",
        {
            "authorization_present": baseline_authorization is not None,
            "authorization_targets": (
                list(baseline_authorization.authorized_targets)
                if baseline_authorization is not None
                else []
            ),
            "allow_scope_rule_ids": sorted(
                rule.id for rule in project.scope_rules if rule.action == "allow"
            ),
        },
    )
    campaign = AgentCampaign(
        project_id=project.id,
        objective=cleaned_objective,
        success_criteria=list(success_criteria or []),
        constraints=constraints_payload,
        stop_criteria=list(stop_criteria or []),
        status="active",
        outcome=None,
        termination_reason=None,
        state={},
        state_version=0,
        no_progress_threshold=no_progress_threshold,
        no_progress_action=no_progress_action,
        review_acknowledged=False,
        deadline_at=_as_utc(deadline_at) if deadline_at is not None else None,
        created_by=actor_id,
        started_at=now,
    )
    db.add(campaign)
    db.flush()
    campaign.state = CampaignState(
        campaign_id=campaign.id,
        objective=cleaned_objective,
        success_criteria=campaign.success_criteria,
        constraints=campaign.constraints,
        stop_criteria=campaign.stop_criteria,
    ).model_dump(mode="json")
    budgets_service.create_grant(
        db,
        campaign_id=campaign.id,
        limits=limits,
        commit=False,
    )
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.campaign_created",
        entity_type="agent_campaign",
        entity_id=campaign.id,
        project_id=project.id,
        details=campaign_snapshot(campaign),
    )
    if commit:
        db.commit()
    return campaign


def create_agent_session(
    db: Session,
    *,
    campaign_id: str,
    actor_id: str,
    agent_definition_id: str,
    goal: str,
    parent_session_id: str | None = None,
    budget_limits: AgentBudgetLimits | dict[str, Any] | None = None,
    commit: bool = True,
) -> AgentSession:
    from broski.agents.registry import AGENT_REGISTRY

    if AGENT_REGISTRY.get_definition(agent_definition_id) is None:
        raise ValidationError(
            f"Unknown agent definition '{agent_definition_id}'",
            code="invalid_agent_definition",
        )
    cleaned_goal = goal.strip() if isinstance(goal, str) else ""
    if not cleaned_goal or len(cleaned_goal) > 4000:
        raise ValidationError(
            "Agent goal must be between 1 and 4000 characters",
            code="invalid_agent_session",
        )
    campaign = get_campaign(db, campaign_id)
    if campaign.status in TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Campaign is not active (status: {campaign.status})",
            code="agent_campaign_not_active",
            status_code=409,
        )
    parent_session: AgentSession | None = None
    if parent_session_id is not None:
        parent_session = get_session(db, parent_session_id)
        if parent_session.campaign_id != campaign.id:
            raise ValidationError(
                "Parent session must belong to the same campaign",
                code="invalid_agent_session",
            )
    if budget_limits is None:
        requested_limits: AgentBudgetLimits | None = None
    elif isinstance(budget_limits, AgentBudgetLimits):
        requested_limits = budget_limits
    elif isinstance(budget_limits, dict):
        requested_limits = AgentBudgetLimits.model_validate(budget_limits)
    else:
        raise ValidationError(
            "budget_limits must be an AgentBudgetLimits mapping",
            code="invalid_agent_budget",
        )
    if parent_session is not None:
        parent_grant = budgets_service.get_session_grant(db, parent_session.id)
    else:
        parent_grant = budgets_service.get_campaign_grant(db, campaign.id)
    resolved_limits = budgets_service.child_limits_within_parent(
        requested=requested_limits,
        parent=budgets_service.grant_limits(parent_grant),
    )
    agent_session = AgentSession(
        campaign_id=campaign.id,
        project_id=campaign.project_id,
        parent_session_id=parent_session_id,
        agent_definition_id=agent_definition_id,
        goal=cleaned_goal,
        status="created",
        turn_count=0,
        action_count=0,
        progress_streak=0,
        last_decision={},
        result_summary={},
        llm_used=False,
        llm_calls=0,
        llm_total_tokens=0,
        cancel_requested=False,
        pause_requested=False,
    )
    db.add(agent_session)
    db.flush()
    budgets_service.create_grant(
        db,
        campaign_id=campaign.id,
        session_id=agent_session.id,
        parent_grant_id=parent_grant.id,
        limits=resolved_limits,
        commit=False,
    )
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.session_created",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=campaign.project_id,
        details=session_snapshot(agent_session),
    )
    if commit:
        db.commit()
    return agent_session


def claim_next_agent_session(
    db: Session,
    *,
    worker_id: str,
    lease_seconds: float = 60.0,
    commit: bool = True,
) -> AgentSession | None:
    now = utcnow()
    stmt = (
        select(AgentSession)
        .where(
            AgentSession.status == "created",
            AgentSession.cancel_requested.is_(False),
        )
        .order_by(AgentSession.created_at, AgentSession.id)
        .limit(1)
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    agent_session = db.scalars(stmt).first()
    if agent_session is None:
        return None
    agent_session.status = "thinking"
    agent_session.lease_owner = worker_id
    agent_session.lease_expires_at = now + timedelta(seconds=lease_seconds)
    agent_session.heartbeat_at = now
    agent_session.started_at = agent_session.started_at or now
    agent_session.updated_at = now
    record_audit_event(
        db,
        actor_id=worker_id,
        action="agent.session_claimed",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={
            "worker_id": worker_id,
            "lease_expires_at": agent_session.lease_expires_at.isoformat(),
        },
    )
    db.flush()
    if commit:
        db.commit()
    return agent_session


def claim_agent_session(
    db: Session,
    *,
    session_id: str,
    worker_id: str,
    lease_seconds: float = 60.0,
    commit: bool = True,
) -> AgentSession:
    stmt = select(AgentSession).where(AgentSession.id == session_id)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    agent_session = db.scalars(stmt).first()
    if agent_session is None:
        raise NotFoundError(
            f"Agent session '{session_id}' not found",
            code="agent_session_not_found",
        )
    if agent_session.status != "created":
        raise BroskiError(
            f"Agent session is not claimable (status: {agent_session.status})",
            code="agent_session_not_claimable",
            status_code=409,
        )
    now = utcnow()
    agent_session.status = "thinking"
    agent_session.lease_owner = worker_id
    agent_session.lease_expires_at = now + timedelta(seconds=lease_seconds)
    agent_session.heartbeat_at = now
    agent_session.started_at = agent_session.started_at or now
    agent_session.updated_at = now
    record_audit_event(
        db,
        actor_id=worker_id,
        action="agent.session_claimed",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={
            "worker_id": worker_id,
            "lease_expires_at": agent_session.lease_expires_at.isoformat(),
        },
    )
    db.flush()
    if commit:
        db.commit()
    return agent_session


def heartbeat_agent_session(
    db: Session,
    *,
    session_id: str,
    worker_id: str,
    lease_seconds: float = 60.0,
) -> bool:
    agent_session = db.get(AgentSession, session_id)
    if (
        agent_session is None
        or agent_session.status not in ("thinking", "acting")
        or agent_session.lease_owner != worker_id
    ):
        return False
    now = utcnow()
    agent_session.lease_expires_at = now + timedelta(seconds=lease_seconds)
    agent_session.heartbeat_at = now
    agent_session.updated_at = now
    db.flush()
    db.commit()
    return True


def recover_expired_agent_sessions(
    db: Session, *, now: datetime | None = None, actor_id: str = "system"
) -> list[str]:
    current = _as_utc(now or utcnow())
    stmt = select(AgentSession).where(
        AgentSession.status.in_(("thinking", "acting")),
        AgentSession.lease_expires_at.is_not(None),
        AgentSession.lease_expires_at < current,
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    sessions = list(db.scalars(stmt))
    recovered: list[str] = []
    for agent_session in sessions:
        if agent_session.cancel_requested:
            agent_session.status = "cancelled"
            agent_session.outcome = "cancelled"
            agent_session.termination_reason = OutcomeReason.OPERATOR_CANCELLED.value
            agent_session.finished_at = current
        else:
            agent_session.status = "created"
            agent_session.error = "Lease expired; session requeued"
        agent_session.lease_owner = None
        agent_session.lease_expires_at = None
        agent_session.heartbeat_at = None
        agent_session.updated_at = current
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.session_lease_recovered",
            entity_type="agent_session",
            entity_id=agent_session.id,
            project_id=agent_session.project_id,
            details={
                "requeued": agent_session.status == "created",
                "status": agent_session.status,
            },
        )
        recovered.append(agent_session.id)
    db.commit()
    return recovered


def cancel_agent_session(
    db: Session, *, session_id: str, actor_id: str
) -> AgentSession:
    agent_session = get_session(db, session_id)
    if agent_session.status in TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Agent session is already terminal (status: {agent_session.status})",
            code="agent_session_not_cancellable",
            status_code=409,
        )
    now = utcnow()
    agent_session.cancel_requested = True
    if agent_session.status not in ("thinking", "acting"):
        agent_session.status = "cancelled"
        agent_session.outcome = "cancelled"
        agent_session.termination_reason = OutcomeReason.OPERATOR_CANCELLED.value
        agent_session.finished_at = now
        agent_session.lease_owner = None
        agent_session.lease_expires_at = None
        agent_session.heartbeat_at = None
        _sync_campaign_on_terminal(db, agent_session=agent_session, actor_id=actor_id)
        action = "agent.session_cancelled"
    else:
        action = "agent.session_cancel_requested"
    agent_session.updated_at = now
    record_audit_event(
        db,
        actor_id=actor_id,
        action=action,
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={"status": agent_session.status},
    )
    db.commit()
    return agent_session


def apply_campaign_state_update(
    db: Session,
    *,
    campaign: AgentCampaign,
    updates: dict[str, Any],
    expected_version: int | None = None,
) -> AgentCampaign:
    unknown = set(updates) - CAMPAIGN_STATE_MUTABLE_KEYS
    if unknown:
        raise ValidationError(
            f"Campaign state keys are not supervisor-mutable: {sorted(unknown)}",
            code="invalid_campaign_state_update",
        )
    if expected_version is not None and expected_version != campaign.state_version:
        raise BroskiError(
            "Campaign state version conflict",
            code="campaign_state_version_conflict",
            status_code=409,
            details={
                "expected_version": expected_version,
                "current_version": campaign.state_version,
            },
        )
    current_state = CampaignState.model_validate(campaign.state or {
        "campaign_id": campaign.id,
        "objective": campaign.objective,
    })
    state_dict = current_state.model_dump(mode="json")
    state_dict.update(updates)
    validated = CampaignState.model_validate(state_dict)
    campaign.state = validated.model_dump(mode="json")
    campaign.state_version += 1
    campaign.updated_at = utcnow()
    db.flush()
    return campaign


def _sync_campaign_on_terminal(
    db: Session, *, agent_session: AgentSession, actor_id: str
) -> None:
    campaign = db.get(AgentCampaign, agent_session.campaign_id)
    if campaign is None or campaign.status in TERMINAL_OUTCOMES:
        return
    other_active = db.scalars(
        select(AgentSession.id).where(
            AgentSession.campaign_id == campaign.id,
            AgentSession.id != agent_session.id,
            AgentSession.status.notin_(TERMINAL_OUTCOMES),
        )
    ).first()
    if other_active is not None:
        return
    now = utcnow()
    outcome = agent_session.outcome or "terminated"
    campaign.status = outcome
    campaign.outcome = outcome
    campaign.termination_reason = agent_session.termination_reason
    campaign.finished_at = now
    campaign.updated_at = now
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.campaign_finished",
        entity_type="agent_campaign",
        entity_id=campaign.id,
        project_id=campaign.project_id,
        details={
            "outcome": outcome,
            "termination_reason": campaign.termination_reason,
        },
    )


def finalize_agent_session(
    db: Session,
    *,
    agent_session: AgentSession,
    outcome: str | OutcomeStatus,
    reason: str | OutcomeReason,
    actor_id: str,
    result_summary: dict[str, Any] | None = None,
    error: str | None = None,
    commit: bool = False,
) -> AgentSession:
    outcome_value = _enum_value(outcome)
    reason_value = _enum_value(reason)
    agent_session.status = outcome_value
    agent_session.outcome = outcome_value
    agent_session.termination_reason = reason_value
    agent_session.suspension_reason = None
    agent_session.finished_at = utcnow()
    agent_session.lease_owner = None
    agent_session.lease_expires_at = None
    agent_session.heartbeat_at = None
    if result_summary is not None:
        agent_session.result_summary = dict(result_summary)
    agent_session.error = error
    agent_session.updated_at = utcnow()
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.session_finished",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={
            "outcome": outcome_value,
            "termination_reason": reason_value,
            **session_snapshot(agent_session),
        },
    )
    _sync_campaign_on_terminal(db, agent_session=agent_session, actor_id=actor_id)
    if agent_session.parent_session_id is not None:
        _send_child_result_message(
            db,
            agent_session=agent_session,
            outcome=outcome_value,
            reason=reason_value,
            actor_id=actor_id,
        )
    db.flush()
    if commit:
        db.commit()
    return agent_session


def _send_child_result_message(
    db: Session,
    *,
    agent_session: AgentSession,
    outcome: str,
    reason: str,
    actor_id: str,
) -> None:
    from broski.domain import agent_messages as messages_service

    existing_to_parent = db.scalars(
        select(AgentMessageRecord.id)
        .where(
            AgentMessageRecord.from_session_id == agent_session.id,
            AgentMessageRecord.to_session_id == agent_session.parent_session_id,
            AgentMessageRecord.kind.in_(("handoff", "result")),
        )
        .limit(1)
    ).first()
    if existing_to_parent is not None:
        return
    delegate_message = db.scalars(
        select(AgentMessageRecord)
        .where(
            AgentMessageRecord.to_session_id == agent_session.id,
            AgentMessageRecord.kind == "delegate",
        )
        .order_by(AgentMessageRecord.created_at.desc(), AgentMessageRecord.id.desc())
        .limit(1)
    ).first()
    correlation_id = (
        delegate_message.correlation_id if delegate_message is not None else None
    )
    messages_service.send_message(
        db,
        campaign_id=agent_session.campaign_id,
        from_session_id=agent_session.id,
        actor_id=actor_id,
        to_session_id=agent_session.parent_session_id,
        kind="result",
        payload={
            "child_session_id": agent_session.id,
            "outcome": outcome,
            "termination_reason": reason,
            "result_summary": dict(agent_session.result_summary or {}),
        },
        correlation_id=correlation_id,
        idempotency_key=f"agent_result:{agent_session.id}",
        wake=True,
        commit=False,
    )


def suspend_agent_session(
    db: Session,
    *,
    agent_session: AgentSession,
    status: str,
    suspension_reason: str,
    actor_id: str,
    result_summary: dict[str, Any] | None = None,
    commit: bool = False,
) -> AgentSession:
    if status not in SUSPENDED_STATUSES:
        raise ValidationError(
            f"Invalid suspended status '{status}'", code="invalid_agent_session_status"
        )
    agent_session.status = status
    agent_session.suspension_reason = suspension_reason
    agent_session.lease_owner = None
    agent_session.lease_expires_at = None
    agent_session.heartbeat_at = None
    agent_session.updated_at = utcnow()
    if result_summary is not None:
        agent_session.result_summary = dict(result_summary)
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.session_suspended",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={
            "status": status,
            "suspension_reason": suspension_reason,
        },
    )
    db.flush()
    if commit:
        db.commit()
    return agent_session

def pause_agent_session(
    db: Session, *, session_id: str, actor_id: str
) -> AgentSession:
    agent_session = get_session(db, session_id)
    if agent_session.status in TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Agent session is already terminal (status: {agent_session.status})",
            code="agent_session_not_pausable",
            status_code=409,
        )
    now = utcnow()
    agent_session.pause_requested = True
    agent_session.updated_at = now
    if agent_session.status == "created":
        agent_session.status = "waiting_human"
        agent_session.suspension_reason = "paused"
        agent_session.last_decision = {
            "decision": "operator_pause",
            "reason": "operator_pause",
            "decided_at": now.isoformat(),
        }
        action = "agent.session_paused"
    else:
        last_decision = dict(agent_session.last_decision or {})
        last_decision["pause_requested"] = True
        last_decision["pause_requested_at"] = now.isoformat()
        agent_session.last_decision = last_decision
        action = "agent.session_pause_requested"
    record_audit_event(
        db,
        actor_id=actor_id,
        action=action,
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={"status": agent_session.status, "paused_by": actor_id},
    )
    db.commit()
    return agent_session


def pause_agent_campaign(
    db: Session, *, campaign_id: str, actor_id: str
) -> AgentCampaign:
    campaign = get_campaign(db, campaign_id)
    if campaign.status in TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Agent campaign is already terminal (status: {campaign.status})",
            code="agent_campaign_not_pausable",
            status_code=409,
        )
    for agent_session in list_sessions(db, campaign_id=campaign.id):
        if agent_session.status not in TERMINAL_OUTCOMES:
            pause_agent_session(db, session_id=agent_session.id, actor_id=actor_id)
    return get_campaign(db, campaign_id)


def cancel_agent_campaign(
    db: Session, *, campaign_id: str, actor_id: str
) -> AgentCampaign:
    campaign = get_campaign(db, campaign_id)
    if campaign.status in TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Agent campaign is already terminal (status: {campaign.status})",
            code="agent_campaign_not_cancellable",
            status_code=409,
        )
    for agent_session in list_sessions(db, campaign_id=campaign.id):
        if agent_session.status not in TERMINAL_OUTCOMES:
            try:
                cancel_agent_session(
                    db, session_id=agent_session.id, actor_id=actor_id
                )
            except BroskiError:
                continue
    now = utcnow()
    campaign.status = "cancelled"
    campaign.outcome = "cancelled"
    campaign.termination_reason = OutcomeReason.OPERATOR_CANCELLED.value
    campaign.finished_at = now
    campaign.updated_at = now
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.campaign_cancelled",
        entity_type="agent_campaign",
        entity_id=campaign.id,
        project_id=campaign.project_id,
        details={"cancelled_by": actor_id},
    )
    db.commit()
    return get_campaign(db, campaign_id)


def acknowledge_campaign_review(
    db: Session,
    *,
    campaign_id: str,
    actor_id: str,
    note: str | None = None,
) -> AgentCampaign:
    campaign = get_campaign(db, campaign_id)
    campaign.review_acknowledged = True
    campaign.updated_at = utcnow()
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.campaign_review_acknowledged",
        entity_type="agent_campaign",
        entity_id=campaign.id,
        project_id=campaign.project_id,
        details={
            "acknowledged_by": actor_id,
            "note": note,
            "success_criteria": list(campaign.success_criteria or []),
        },
    )
    db.commit()
    return campaign

