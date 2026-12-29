"""Bounded agent runtime: validated action loop, budgets, termination, no-progress."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    ActionType,
    AgentAction,
    AgentBudgetLimits,
    AgentDefinitionSpec,
    AskHumanAction,
    AwaitResultAction,
    DelegateAction,
    FinishAction,
    OutcomeReason,
    OutcomeStatus,
    RequestToolAction,
    SendMessageAction,
    UpdateBlackboardAction,
    UpdateCampaignStateAction,
    parse_agent_action,
)
from broski.agents.handlers import (
    HANDLER_STATUSES,
    ActionHandler,
    ActionHandlerContext,
    ActionHandlerResult,
)
from broski.agents.providers.base import LLMMessage, LLMProvider
from broski.agents.providers.budget import LLMBudgetExceededError
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.skills import Skill, build_system_prompt, get_skill
from broski.agents.tool_handlers import build_tool_observation, execute_request_tool_action
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    AgentActionRecord,
    AgentBlackboardEntry,
    AgentCampaign,
    AgentMessageRecord,
    AgentSession,
    ApprovalRequest,
    Asset,
    Evidence,
    ExploitationRequest,
    Finding,
    ReconCoverage,
    ReconEndpoint,
    ReconLead,
    Report,
    ResearchItem,
    Service,
    ValidationRecord,
    new_id,
    utcnow,
)
from broski.domain import agent_blackboard as blackboard_service
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaign_service
from broski.domain import agent_messages as message_service
from broski.domain import capabilities as capability_service
from broski.domain import entity_links as entity_links_service
from broski.domain import jobs as job_service
from broski.domain import projects as project_service
from broski.domain.assessments import effective_project
from broski.domain.audit import record_audit_event
from broski.tools import gateway

AGENT_RUNTIME_SYSTEM_PROMPT = (
    "You are a bounded agent runtime for an authorized security assessment. "
    "Choose exactly one next action and return it as a single strict JSON object "
    "matching the agent action contract. Use only the allowed actions and allowed "
    "capabilities listed in the context. Never invent targets, methods, capabilities, "
    "approvals, or evidence. Tool execution is only requested through request_tool and "
    "always goes through the deterministic gateway; never self-approve actions or "
    "publish reports. If the objective cannot be advanced safely, use finish with an "
    "explicit outcome and reason."
)


PreconditionCheck = Callable[[Session, AgentCampaign, AgentSession, datetime], OutcomeReason | None]
NowFn = Callable[[], datetime]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _now(now_fn: NowFn | None) -> datetime:
    return now_fn() if now_fn is not None else utcnow()


def _enum_value(value: str | OutcomeReason | OutcomeStatus) -> str:
    return value.value if hasattr(value, "value") else str(value)


def _action_fingerprint(action: AgentAction) -> str:
    payload = action.model_dump(mode="json", exclude={"reasoning"})
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _response_tokens(usage: dict[str, Any]) -> int:
    total = usage.get("total_tokens")
    if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
        return total
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    parts = [
        value
        for value in (prompt, completion)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0
    ]
    return sum(parts)


def _budget_reason(dimension: str) -> OutcomeReason:
    if dimension == "turns":
        return OutcomeReason.TURN_LIMIT_EXCEEDED
    if dimension == "tool_calls":
        return OutcomeReason.TOOL_CALL_LIMIT_EXCEEDED
    if dimension == "runtime_seconds":
        return OutcomeReason.DEADLINE_EXCEEDED
    if dimension == "child_agents":
        return OutcomeReason.CHILD_LIMIT_EXCEEDED
    return OutcomeReason.BUDGET_EXHAUSTED


def _project_entity_counts(db: Session, project_id: str) -> dict[str, int]:
    models = (
        ("assets", Asset),
        ("services", Service),
        ("evidence", Evidence),
        ("findings", Finding),
        ("recon_endpoints", ReconEndpoint),
        ("recon_coverage", ReconCoverage),
        ("recon_leads", ReconLead),
        ("research_items", ResearchItem),
        ("validation_records", ValidationRecord),
        ("exploitation_requests", ExploitationRequest),
        ("reports", Report),
    )
    counts: dict[str, int] = {}
    for label, model in models:
        value = db.scalar(
            select(func.count()).select_from(model).where(model.project_id == project_id)
        )
        counts[label] = int(value or 0)
    return counts


def progress_signature(db: Session, *, campaign: AgentCampaign) -> str:
    state = dict(campaign.state or {})
    hypotheses = sorted(
        {
            (
                str(item.get("fingerprint") or ""),
                str(item.get("status") or ""),
                tuple(sorted(str(value) for value in item.get("evidence_ids", []))),
            )
            for item in state.get("hypotheses", [])
            if isinstance(item, dict)
        },
        key=str,
    )
    gaps = sorted(
        {
            (
                str(item.get("code") or ""),
                str(item.get("description") or ""),
                str(item.get("suggested_capability_id") or ""),
                int(item.get("count") or 0),
            )
            for item in state.get("gaps", [])
            if isinstance(item, dict)
        },
        key=str,
    )
    completed = sorted(str(item) for item in state.get("completed_capabilities", []))
    evidence_ids = sorted(str(item) for item in state.get("evidence_ids", []))
    in_flight = sorted(
        {
            (
                str(item.get("capability_id") or ""),
                str(item.get("status") or ""),
                str(item.get("session_id") or ""),
            )
            for item in state.get("in_flight", [])
            if isinstance(item, dict)
        },
        key=str,
    )
    blackboard_entries = sorted(
        {
            (entry.namespace, entry.key, entry.version)
            for entry in db.scalars(
                select(AgentBlackboardEntry).where(
                    AgentBlackboardEntry.campaign_id == campaign.id
                )
            )
        },
        key=str,
    )
    processed_messages = int(
        db.scalar(
            select(func.count())
            .select_from(AgentMessageRecord)
            .where(
                AgentMessageRecord.campaign_id == campaign.id,
                AgentMessageRecord.status == "processed",
            )
        )
        or 0
    )
    child_sessions = sorted(
        {
            (child.id, child.status, child.outcome or "", child.agent_definition_id)
            for child in db.scalars(
                select(AgentSession).where(
                    AgentSession.campaign_id == campaign.id,
                    AgentSession.parent_session_id.is_not(None),
                )
            )
        },
        key=str,
    )
    payload = {
        "hypotheses": hypotheses,
        "gaps": gaps,
        "completed_capabilities": completed,
        "evidence_ids": evidence_ids,
        "in_flight": in_flight,
        "project_counts": _project_entity_counts(db, campaign.project_id),
        "blackboard": blackboard_entries,
        "processed_messages": processed_messages,
        "child_sessions": child_sessions,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _append_campaign_decision(
    db: Session,
    *,
    campaign: AgentCampaign,
    decision: str,
    reason: str,
    session_id: str,
) -> None:
    state = dict(campaign.state or {})
    decisions = list(state.get("decisions", []))
    decisions.append(
        {
            "decision": decision,
            "reason": reason,
            "session_id": session_id,
            "created_at": utcnow().isoformat(),
        }
    )
    state["decisions"] = decisions[-50:]
    campaign.state = state
    campaign.updated_at = utcnow()
    db.flush()


def _record_action(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    turn: int,
    action_type: str,
    request: dict[str, Any],
    fingerprint: str | None = None,
    status: str = "proposed",
    result: dict[str, Any] | None = None,
    error: str | None = None,
    progress_delta: dict[str, Any] | None = None,
) -> AgentActionRecord:
    record = AgentActionRecord(
        campaign_id=campaign.id,
        session_id=agent_session.id,
        turn=turn,
        action_type=action_type,
        status=status,
        request=request,
        action_fingerprint=fingerprint,
        result=result,
        error=error,
        progress_delta=progress_delta,
        completed_at=utcnow() if status != "proposed" else None,
    )
    db.add(record)
    agent_session.action_count += 1
    db.flush()
    _add_provenance_link(
        db,
        project_id=campaign.project_id,
        from_type="action",
        from_id=record.id,
        relation="produced_by",
        to_type="session",
        to_id=agent_session.id,
        source_session_id=agent_session.id,
        details={"action_type": action_type},
    )
    return record


def _add_provenance_link(
    db: Session,
    *,
    project_id: str,
    from_type: str,
    from_id: str,
    relation: str,
    to_type: str,
    to_id: str,
    source_session_id: str | None,
    details: dict[str, Any] | None = None,
) -> None:
    entity_links_service.create_entity_link(
        db,
        project_id=project_id,
        from_type=from_type,
        from_id=from_id,
        relation=relation,
        to_type=to_type,
        to_id=to_id,
        source_session_id=source_session_id,
        details=dict(details or {}),
        commit=False,
    )


def _finish_action_record(
    record: AgentActionRecord,
    *,
    status: str,
    result: dict[str, Any] | None = None,
    error: str | None = None,
    progress_delta: dict[str, Any] | None = None,
    tool_job_id: str | None = None,
    approval_request_id: str | None = None,
) -> None:
    record.status = status
    record.result = result
    record.error = error
    record.progress_delta = progress_delta
    if tool_job_id is not None:
        record.tool_job_id = tool_job_id
    if approval_request_id is not None:
        record.approval_request_id = approval_request_id
    record.completed_at = utcnow()


def _recent_actions(db: Session, *, session_id: str, limit: int = 10) -> list[dict[str, Any]]:
    records = list(
        db.scalars(
            select(AgentActionRecord)
            .where(AgentActionRecord.session_id == session_id)
            .order_by(AgentActionRecord.turn.desc(), AgentActionRecord.created_at.desc())
            .limit(limit)
        )
    )
    records.reverse()
    return [campaign_service.action_snapshot(record) for record in records]


def _build_system_prompt(definition: AgentDefinitionSpec, skill: Skill | None) -> str:
    base = (
        f"{AGENT_RUNTIME_SYSTEM_PROMPT}\n"
        f"Agent definition: {definition.id} — {definition.description}\n"
        "Allowed actions: "
        + ", ".join(action.value for action in definition.allowed_actions)
        + "\nAllowed capabilities: "
        + (", ".join(definition.allowed_capabilities) or "(none)")
    )
    return build_system_prompt(base, skill)


def _build_user_payload(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    definition: AgentDefinitionSpec,
    human_response: str | None,
    inbox: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "campaign": {
            "id": campaign.id,
            "objective": campaign.objective,
            "success_criteria": campaign.success_criteria,
            "constraints": campaign.constraints,
            "stop_criteria": campaign.stop_criteria,
            "state": campaign.state,
            "state_version": campaign.state_version,
        },
        "session": {
            "id": agent_session.id,
            "goal": agent_session.goal,
            "agent_definition_id": agent_session.agent_definition_id,
            "turn_count": agent_session.turn_count,
            "progress_streak": agent_session.progress_streak,
            "human_response": human_response,
        },
        "allowed_actions": [action.value for action in definition.allowed_actions],
        "allowed_capabilities": list(definition.allowed_capabilities),
        "recent_actions": _recent_actions(db, session_id=agent_session.id),
        "inbox": list(inbox or []),
    }


def _deadline_reason(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    now: datetime,
) -> OutcomeReason | None:
    if campaign.deadline_at is not None and _as_utc(campaign.deadline_at) <= now:
        return OutcomeReason.DEADLINE_EXCEEDED
    if agent_session.started_at is None:
        return None
    grant = budgets_service.get_session_grant(db, agent_session.id)
    limit = budgets_service.effective_limit(
        db, grant=grant, dimension="runtime_seconds"
    )
    if limit is None:
        return None
    elapsed = (_as_utc(now) - _as_utc(agent_session.started_at)).total_seconds()
    if elapsed >= float(limit):
        return OutcomeReason.DEADLINE_EXCEEDED
    return None


def _finalize(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    outcome: OutcomeStatus | str,
    reason: OutcomeReason | str,
    actor_id: str,
    result_summary: dict[str, Any] | None = None,
    error: str | None = None,
) -> AgentSession:
    outcome_value = _enum_value(outcome)
    reason_value = _enum_value(reason)
    agent_session.last_decision = {
        "outcome": outcome_value,
        "reason": reason_value,
        "decided_at": utcnow().isoformat(),
    }
    _append_campaign_decision(
        db,
        campaign=campaign,
        decision=outcome_value,
        reason=reason_value,
        session_id=agent_session.id,
    )
    db.commit()
    return campaign_service.finalize_agent_session(
        db,
        agent_session=agent_session,
        outcome=outcome_value,
        reason=reason_value,
        actor_id=actor_id,
        result_summary=result_summary,
        error=error,
        commit=True,
    )


def _suspend(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    status: str,
    suspension_reason: str,
    decision: str,
    reason: str,
    actor_id: str,
    result_summary: dict[str, Any] | None = None,
    decision_extra: dict[str, Any] | None = None,
) -> AgentSession:
    last_decision: dict[str, Any] = {
        "decision": decision,
        "reason": reason,
        "decided_at": utcnow().isoformat(),
    }
    if decision_extra:
        last_decision.update(decision_extra)
    agent_session.last_decision = last_decision
    _append_campaign_decision(
        db,
        campaign=campaign,
        decision=decision,
        reason=reason,
        session_id=agent_session.id,
    )
    db.commit()
    return campaign_service.suspend_agent_session(
        db,
        agent_session=agent_session,
        status=status,
        suspension_reason=suspension_reason,
        actor_id=actor_id,
        result_summary=result_summary,
        commit=True,
    )


def _handle_no_progress(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    actor_id: str,
) -> AgentSession | None:
    if agent_session.progress_streak < campaign.no_progress_threshold:
        return None
    result_summary = {
        "summary": "No meaningful progress after repeated attempts.",
        "progress_streak": agent_session.progress_streak,
        "threshold": campaign.no_progress_threshold,
    }
    if campaign.no_progress_action == "pause":
        return _suspend(
            db,
            campaign=campaign,
            agent_session=agent_session,
            status="waiting_human",
            suspension_reason="needs_human",
            decision="pause",
            reason=OutcomeReason.NO_PROGRESS.value,
            actor_id=actor_id,
            result_summary=result_summary,
        )
    return _finalize(
        db,
        campaign=campaign,
        agent_session=agent_session,
        outcome=OutcomeStatus.TERMINATED,
        reason=OutcomeReason.NO_PROGRESS,
        actor_id=actor_id,
        result_summary=result_summary,
    )


def _record_progress(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    before_signature: str,
    after_signature: str,
    action_record: AgentActionRecord,
) -> bool:
    progress = before_signature != after_signature
    agent_session.progress_streak = 0 if progress else agent_session.progress_streak + 1
    delta = {
        "progress": progress,
        "before": before_signature,
        "after": after_signature,
        "streak": agent_session.progress_streak,
    }
    action_record.progress_delta = delta
    db.flush()
    return progress


def _is_duplicate_action(
    db: Session, *, session_id: str, fingerprint: str
) -> bool:
    existing = db.scalars(
        select(AgentActionRecord.id)
        .where(
            AgentActionRecord.session_id == session_id,
            AgentActionRecord.action_fingerprint == fingerprint,
            AgentActionRecord.status.notin_(("invalid", "llm_error")),
        )
        .limit(1)
    ).first()
    return existing is not None


def resolve_definition(agent_definition_id: str) -> AgentDefinitionSpec:
    definition = AGENT_REGISTRY.get_definition(agent_definition_id)
    if definition is None:
        raise ValidationError(
            f"Unknown agent definition '{agent_definition_id}'",
            code="invalid_agent_definition",
        )
    return definition


def build_agent_limits(
    settings: Settings, parameters: dict[str, Any]
) -> AgentBudgetLimits:
    defaults = budgets_service.default_agent_limits(settings)
    overrides: dict[str, Any] = {}
    for field_name in (
        "max_turns",
        "max_tool_calls",
        "max_tokens",
        "max_cost_micros",
        "max_runtime_seconds",
    ):
        if field_name in parameters and parameters[field_name] is not None:
            overrides[field_name] = parameters[field_name]
    return defaults.model_copy(update=overrides)


def _default_precondition_check(
    db: Session,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    now: datetime,
) -> OutcomeReason | None:
    del agent_session, now
    constraints = dict(campaign.constraints or {})
    if not constraints.get("enforce_revocation_gate"):
        return None
    baseline = constraints.get("runtime_baseline")
    if not isinstance(baseline, dict):
        return None
    project = effective_project(
        project_service.get_project(db, campaign.project_id)
    )
    if baseline.get("authorization_present"):
        authorization = project.authorization
        if authorization is None:
            return OutcomeReason.AUTHORIZATION_REVOKED
        baseline_targets = {
            str(target)
            for target in baseline.get("authorization_targets", [])
            if isinstance(target, str)
        }
        current_targets = {
            str(target) for target in (authorization.authorized_targets or [])
        }
        if not baseline_targets <= current_targets:
            return OutcomeReason.AUTHORIZATION_REVOKED
    baseline_scope_ids = {
        str(rule_id)
        for rule_id in baseline.get("allow_scope_rule_ids", [])
        if isinstance(rule_id, str)
    }
    if baseline_scope_ids:
        current_allow_ids = {
            rule.id for rule in project.scope_rules if rule.action == "allow"
        }
        if not baseline_scope_ids <= current_allow_ids:
            return OutcomeReason.SCOPE_REVOKED
    return None


def _settle_review_finish(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    actor_id: str,
) -> AgentSession | None:
    action = db.scalars(
        select(AgentActionRecord)
        .where(
            AgentActionRecord.session_id == agent_session.id,
            AgentActionRecord.action_type == "finish",
            AgentActionRecord.status == "suspended",
        )
        .order_by(AgentActionRecord.turn.desc(), AgentActionRecord.created_at.desc())
        .limit(1)
    ).first()
    if action is None:
        return None
    try:
        parsed = parse_agent_action(action.request)
    except Exception:
        parsed = None
    if not isinstance(parsed, FinishAction):
        _finish_action_record(
            action,
            status="failed",
            error="Suspended finish action could not be parsed",
        )
        db.flush()
        db.commit()
        return None
    _finish_action_record(
        action,
        status="succeeded",
        result={
            "outcome": parsed.outcome,
            "reason": parsed.reason.value,
            "summary": parsed.summary,
            "result": parsed.result,
            "review_acknowledged": True,
        },
    )
    action.progress_delta = {
        "progress": False,
        "review_acknowledged": True,
        "streak": agent_session.progress_streak,
    }
    db.flush()
    db.commit()
    _audit_action_record(
        db, project_id=campaign.project_id, record=action, actor_id=actor_id
    )
    db.commit()
    return _finalize(
        db,
        campaign=campaign,
        agent_session=agent_session,
        outcome=parsed.outcome,
        reason=parsed.reason,
        actor_id=actor_id,
        result_summary={
            "summary": parsed.summary,
            "result": parsed.result,
            "review_acknowledged": True,
        },
    )


def run_agent_session(
    db: Session,
    *,
    settings: Settings,
    session_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
    worker_id: str = "runtime",
    lease_seconds: float = 60.0,
    action_handlers: dict[ActionType, ActionHandler] | None = None,
    now_fn: NowFn | None = None,
    human_response: str | None = None,
    precondition_check: PreconditionCheck | None = None,
) -> AgentSession:
    agent_session = campaign_service.claim_agent_session(
        db,
        session_id=session_id,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        commit=True,
    )
    campaign = campaign_service.get_campaign(db, agent_session.campaign_id)
    definition = resolve_definition(agent_session.agent_definition_id)
    skill: Skill | None = None
    if definition.skill_id:
        try:
            skill = get_skill(settings, definition.skill_id)
            agent_session.skill_id = skill.manifest.id
            agent_session.skill_version = skill.manifest.version
            db.flush()
        except BroskiError:
            skill = None
    system_prompt = _build_system_prompt(definition, skill)
    session_grant = budgets_service.get_session_grant(db, agent_session.id)
    handlers = action_handlers or {}
    _settle_suspended_await_action(
        db, campaign=campaign, agent_session=agent_session, actor_id=actor_id
    )

    while True:
        db.refresh(agent_session)
        db.refresh(campaign)
        if agent_session.cancel_requested:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.CANCELLED,
                reason=OutcomeReason.OPERATOR_CANCELLED,
                actor_id=actor_id,
                result_summary={"summary": "Cancelled by operator."},
            )
        if agent_session.pause_requested:
            return _suspend(
                db,
                campaign=campaign,
                agent_session=agent_session,
                status="waiting_human",
                suspension_reason="paused",
                decision="operator_pause",
                reason="operator_pause",
                actor_id=actor_id,
                result_summary={"summary": "Paused by operator."},
            )
        current_time = _now(now_fn)
        active_precondition_check = precondition_check or _default_precondition_check
        pre_reason = active_precondition_check(
            db, campaign, agent_session, current_time
        )
        if pre_reason is not None:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=pre_reason,
                actor_id=actor_id,
                result_summary={"summary": "Terminated by precondition check."},
            )
        deadline_reason = _deadline_reason(
            db,
            campaign=campaign,
            agent_session=agent_session,
            now=current_time,
        )
        if deadline_reason is not None:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=deadline_reason,
                actor_id=actor_id,
                result_summary={"summary": "Agent runtime deadline exceeded."},
            )
        if agent_session.progress_streak >= campaign.no_progress_threshold:
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled

        if not campaign_service.heartbeat_agent_session(
            db,
            session_id=agent_session.id,
            worker_id=worker_id,
            lease_seconds=lease_seconds,
        ):
            raise BroskiError(
                "Agent session lease is no longer owned by this worker",
                code="agent_lease_lost",
                status_code=409,
            )

        turn = agent_session.turn_count + 1
        try:
            turn_reservation = budgets_service.reserve_budget(
                db,
                grant_id=session_grant.id,
                dimension="turns",
                amount=1,
                reason=f"turn:{turn}",
                commit=True,
            )
        except budgets_service.BudgetExceededError as exc:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=_budget_reason(exc.dimension),
                actor_id=actor_id,
                result_summary={
                    "summary": str(exc),
                    "dimension": exc.dimension,
                },
                error=str(exc),
            )
        budgets_service.consume_reservation(
            db,
            reservation_id=turn_reservation.id,
            actual_amount=1,
            reason=f"turn:{turn}",
            commit=True,
        )
        agent_session.turn_count = turn
        db.flush()
        db.commit()

        if provider is None:
            fallback = FinishAction(
                outcome="blocked",
                reason=OutcomeReason.INSUFFICIENT_EVIDENCE,
                summary=(
                    "Deterministic fallback: no LLM provider configured; "
                    "agent stopped without executing actions."
                ),
            )
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type=fallback.action_type,
                request=fallback.model_dump(mode="json"),
                fingerprint=_action_fingerprint(fallback),
            )
            _finish_action_record(
                record,
                status="succeeded",
                result={"outcome": fallback.outcome, "reason": fallback.reason.value},
            )
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            db.commit()
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.BLOCKED,
                reason=OutcomeReason.INSUFFICIENT_EVIDENCE,
                actor_id=actor_id,
                result_summary={"summary": fallback.summary},
            )

        remaining_tokens = budgets_service.available_budget(
            db, grant=session_grant, dimension="tokens"
        )
        if remaining_tokens is not None and remaining_tokens <= 0:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=OutcomeReason.BUDGET_EXHAUSTED,
                actor_id=actor_id,
                result_summary={"summary": "Token budget exhausted."},
            )
        requested_max_tokens = settings.llm.max_tokens
        if remaining_tokens is not None:
            requested_max_tokens = max(1, min(requested_max_tokens, remaining_tokens))
        try:
            token_reservation = budgets_service.reserve_budget(
                db,
                grant_id=session_grant.id,
                dimension="tokens",
                amount=requested_max_tokens,
                reason=f"llm_call:{turn}",
                commit=True,
            )
        except budgets_service.BudgetExceededError as exc:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=_budget_reason(exc.dimension),
                actor_id=actor_id,
                result_summary={"summary": str(exc), "dimension": exc.dimension},
                error=str(exc),
            )

        inbox_messages = message_service.claim_pending_messages(
            db,
            session_id=agent_session.id,
            agent_definition_id=agent_session.agent_definition_id,
            limit=20,
            actor_id=actor_id,
            commit=True,
        )
        inbox_ids = [message.id for message in inbox_messages]
        inbox_payload = [
            message_service.message_snapshot(message) for message in inbox_messages
        ]
        user_payload = _build_user_payload(
            db,
            campaign=campaign,
            agent_session=agent_session,
            definition=definition,
            human_response=human_response,
            inbox=inbox_payload,
        )
        try:
            response = provider.chat(
                [
                    LLMMessage(
                        role="user",
                        content=json.dumps(user_payload, sort_keys=True, default=str),
                    )
                ],
                system=system_prompt,
                max_tokens=requested_max_tokens,
            )
        except LLMBudgetExceededError as exc:
            _complete_inbox(
                db,
                message_ids=inbox_ids,
                actor_id=actor_id,
                status="failed",
                error=str(exc),
            )
            budgets_service.release_reservation(
                db, reservation_id=token_reservation.id, commit=True
            )
            _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type="llm_error",
                request={"turn": turn},
                status="failed",
                error=str(exc),
            )
            db.commit()
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=OutcomeReason.BUDGET_EXHAUSTED,
                actor_id=actor_id,
                result_summary={"summary": str(exc)},
                error=str(exc),
            )
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            _complete_inbox(
                db,
                message_ids=inbox_ids,
                actor_id=actor_id,
                status="failed",
                error=error_text,
            )
            budgets_service.release_reservation(
                db, reservation_id=token_reservation.id, commit=True
            )
            _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type="llm_error",
                request={"turn": turn},
                status="failed",
                error=error_text,
            )
            db.commit()
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.FAILED,
                reason=OutcomeReason.EXECUTION_ERROR,
                actor_id=actor_id,
                result_summary={"summary": "LLM provider call failed."},
                error=error_text,
            )

        actual_tokens = _response_tokens(dict(response.usage or {}))
        budgets_service.consume_reservation(
            db,
            reservation_id=token_reservation.id,
            actual_amount=actual_tokens,
            reason=f"llm_call:{turn}",
            commit=True,
        )
        agent_session.llm_used = True
        agent_session.llm_calls += 1
        agent_session.llm_total_tokens += actual_tokens
        agent_session.provider = response.provider
        agent_session.model = response.model
        db.flush()
        db.commit()

        try:
            action = parse_agent_action(response.text)
        except Exception as exc:
            _complete_inbox(db, message_ids=inbox_ids, actor_id=actor_id)
            error_text = f"Invalid agent action: {exc}"
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type="invalid",
                request={"raw_text": response.text[:4000]},
                status="invalid",
                error=error_text,
                progress_delta={"progress": False, "streak": 0},
            )
            agent_session.progress_streak += 1
            record.progress_delta = {
                "progress": False,
                "after": None,
                "before": None,
                "streak": agent_session.progress_streak,
            }
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        action_type = ActionType(action.action_type)
        if not isinstance(action, AwaitResultAction):
            _complete_inbox(db, message_ids=inbox_ids, actor_id=actor_id)
        fingerprint = _action_fingerprint(action)
        request_payload = action.model_dump(mode="json")

        if action_type not in definition.allowed_actions:
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type=action_type.value,
                request=request_payload,
                fingerprint=fingerprint,
                status="denied",
                error=f"Action '{action_type.value}' is not allowed for this agent",
            )
        elif (
            isinstance(action, RequestToolAction)
            and action.capability_id not in definition.allowed_capabilities
        ):
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type=action_type.value,
                request=request_payload,
                fingerprint=fingerprint,
                status="denied",
                error=(
                    f"Capability '{action.capability_id}' is not allowed for this agent"
                ),
            )
        elif (
            action_type not in (ActionType.FINISH, ActionType.ASK_HUMAN)
            and _is_duplicate_action(
                db, session_id=agent_session.id, fingerprint=fingerprint
            )
        ):
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type=action_type.value,
                request=request_payload,
                fingerprint=fingerprint,
                status="duplicate",
                error="Duplicate action fingerprint blocked",
            )
        else:
            record = _record_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                turn=turn,
                action_type=action_type.value,
                request=request_payload,
                fingerprint=fingerprint,
            )

        if record.status in ("denied", "duplicate"):
            agent_session.progress_streak += 1
            record.progress_delta = {
                "progress": False,
                "before": None,
                "after": None,
                "streak": agent_session.progress_streak,
            }
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        if isinstance(action, FinishAction):
            finish_result = {
                "outcome": action.outcome,
                "reason": action.reason.value,
                "summary": action.summary,
                "result": action.result,
            }
            requires_review = (
                action.outcome == "completed"
                and action.reason == OutcomeReason.OBJECTIVE_SATISFIED
                and bool(campaign.success_criteria)
                and not campaign.review_acknowledged
            )
            if requires_review:
                _finish_action_record(
                    record,
                    status="suspended",
                    result=finish_result,
                )
                record.progress_delta = {
                    "progress": False,
                    "suspended": True,
                    "review_required": True,
                    "before": None,
                    "after": None,
                    "streak": agent_session.progress_streak,
                }
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                return _suspend(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    status="waiting_human",
                    suspension_reason="needs_human",
                    decision="await_review",
                    reason="success_criteria_review_required",
                    actor_id=actor_id,
                    result_summary={
                        "summary": action.summary,
                        "result": action.result,
                        "success_criteria": list(campaign.success_criteria),
                    },
                    decision_extra={"review_action_id": record.id},
                )
            _finish_action_record(
                record,
                status="succeeded",
                result=finish_result,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=action.outcome,
                reason=action.reason,
                actor_id=actor_id,
                result_summary={
                    "summary": action.summary,
                    "result": action.result,
                },
            )

        if isinstance(action, AskHumanAction):
            _finish_action_record(
                record,
                status="suspended",
                result={
                    "question": action.question,
                    "options": action.options,
                    "blocking": action.blocking,
                },
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            return _suspend(
                db,
                campaign=campaign,
                agent_session=agent_session,
                status="waiting_human",
                suspension_reason="needs_human",
                decision="await_human",
                reason="human_input_required",
                actor_id=actor_id,
                result_summary={"question": action.question},
            )

        before_signature = progress_signature(db, campaign=campaign)

        if isinstance(action, UpdateCampaignStateAction):
            try:
                campaign_service.apply_campaign_state_update(
                    db,
                    campaign=campaign,
                    updates=action.updates,
                    expected_version=action.expected_version,
                )
                _finish_action_record(
                    record,
                    status="succeeded",
                    result={"state_version": campaign.state_version},
                )
            except ValidationError as exc:
                _finish_action_record(
                    record,
                    status="failed",
                    error=f"{exc.code}: {exc.message}",
                )
            after_signature = progress_signature(db, campaign=campaign)
            _record_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                before_signature=before_signature,
                after_signature=after_signature,
                action_record=record,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        if isinstance(action, UpdateBlackboardAction):
            try:
                entry = blackboard_service.publish_blackboard(
                    db,
                    campaign_id=campaign.id,
                    namespace=action.namespace,
                    key=action.key,
                    value=action.value,
                    actor_id=actor_id,
                    expected_version=action.expected_version,
                    session_id=agent_session.id,
                    commit=False,
                )
                _finish_action_record(
                    record,
                    status="succeeded",
                    result={
                        "namespace": entry.namespace,
                        "key": entry.key,
                        "version": entry.version,
                    },
                )
            except BroskiError as exc:
                _finish_action_record(
                    record, status="failed", error=f"{exc.code}: {exc.message}"
                )
            after_signature = progress_signature(db, campaign=campaign)
            _record_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                before_signature=before_signature,
                after_signature=after_signature,
                action_record=record,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        if isinstance(action, SendMessageAction):
            target_error: str | None = None
            if (
                action.to_agent_id is not None
                and AGENT_REGISTRY.get_definition(action.to_agent_id) is None
            ):
                target_error = (
                    f"invalid_agent_definition: Unknown target agent "
                    f"'{action.to_agent_id}'"
                )
            if target_error is not None:
                _finish_action_record(record, status="failed", error=target_error)
            else:
                try:
                    sent_message = message_service.send_message(
                        db,
                        campaign_id=campaign.id,
                        from_session_id=agent_session.id,
                        actor_id=actor_id,
                        to_session_id=action.to_session_id,
                        to_agent_id=action.to_agent_id,
                        topic=action.topic,
                        kind=action.kind.value,
                        payload=action.payload,
                        correlation_id=action.correlation_id,
                        idempotency_key=f"action:{record.id}",
                        wake=True,
                        commit=False,
                    )
                    _add_provenance_link(
                        db,
                        project_id=campaign.project_id,
                        from_type="session",
                        from_id=agent_session.id,
                        relation="references",
                        to_type="message",
                        to_id=sent_message.id,
                        source_session_id=agent_session.id,
                        details={"kind": sent_message.kind},
                    )
                    _finish_action_record(
                        record,
                        status="succeeded",
                        result={
                            "message_id": sent_message.id,
                            "message": message_service.message_snapshot(sent_message),
                        },
                    )
                except BroskiError as exc:
                    _finish_action_record(
                        record, status="failed", error=f"{exc.code}: {exc.message}"
                    )
            after_signature = progress_signature(db, campaign=campaign)
            _record_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                before_signature=before_signature,
                after_signature=after_signature,
                action_record=record,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        if isinstance(action, DelegateAction):
            allowed_delegate_agents = (campaign.constraints or {}).get(
                "allowed_delegate_agents"
            )
            if (
                isinstance(allowed_delegate_agents, list)
                and action.target_agent_id not in allowed_delegate_agents
            ):
                _finish_action_record(
                    record,
                    status="denied",
                    error=(
                        "delegate_target_not_allowed: "
                        f"'{action.target_agent_id}' is not allowed for this campaign"
                    ),
                )
                after_signature = progress_signature(db, campaign=campaign)
                _record_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    before_signature=before_signature,
                    after_signature=after_signature,
                    action_record=record,
                )
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                handled = _handle_no_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    actor_id=actor_id,
                )
                if handled is not None:
                    return handled
                continue
            target_definition = AGENT_REGISTRY.get_definition(action.target_agent_id)
            if target_definition is None:
                _finish_action_record(
                    record,
                    status="failed",
                    error=(
                        f"invalid_agent_definition: Unknown target agent "
                        f"'{action.target_agent_id}'"
                    ),
                )
                after_signature = progress_signature(db, campaign=campaign)
                _record_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    before_signature=before_signature,
                    after_signature=after_signature,
                    action_record=record,
                )
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                handled = _handle_no_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    actor_id=actor_id,
                )
                if handled is not None:
                    return handled
                continue

            depth = _session_depth(db, agent_session)
            max_depth = budgets_service.effective_limit_field(
                db, grant=session_grant, field="max_delegation_depth"
            )
            if max_depth is not None and depth >= max_depth:
                error_text = (
                    f"Delegation depth limit reached (depth={depth}, "
                    f"max_delegation_depth={max_depth})"
                )
                _finish_action_record(record, status="failed", error=error_text)
                db.flush()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                return _finalize(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    outcome=OutcomeStatus.TERMINATED,
                    reason=OutcomeReason.DELEGATION_DEPTH_EXCEEDED,
                    actor_id=actor_id,
                    result_summary={"summary": error_text, "depth": depth},
                    error=error_text,
                )

            max_concurrent = budgets_service.effective_limit_field(
                db, grant=session_grant, field="max_concurrent_tasks"
            )
            if max_concurrent is not None:
                active_children = int(
                    db.scalar(
                        select(func.count())
                        .select_from(AgentSession)
                        .where(
                            AgentSession.parent_session_id == agent_session.id,
                            AgentSession.status.notin_(
                                campaign_service.TERMINAL_OUTCOMES
                            ),
                        )
                    )
                    or 0
                )
                if active_children >= max_concurrent:
                    _finish_action_record(
                        record,
                        status="denied",
                        error=(
                            "concurrent_task_limit_exceeded: active children "
                            f"{active_children} >= max {max_concurrent}"
                        ),
                    )
                    after_signature = progress_signature(db, campaign=campaign)
                    _record_progress(
                        db,
                        campaign=campaign,
                        agent_session=agent_session,
                        before_signature=before_signature,
                        after_signature=after_signature,
                        action_record=record,
                    )
                    db.flush()
                    db.commit()
                    record_audit_event(
                        db,
                        actor_id=actor_id,
                        action="agent.action",
                        entity_type="agent_action",
                        entity_id=record.id,
                        project_id=campaign.project_id,
                        details=campaign_service.action_snapshot(record),
                    )
                    handled = _handle_no_progress(
                        db,
                        campaign=campaign,
                        agent_session=agent_session,
                        actor_id=actor_id,
                    )
                    if handled is not None:
                        return handled
                    continue

            try:
                child_reservation = budgets_service.reserve_budget(
                    db,
                    grant_id=session_grant.id,
                    dimension="child_agents",
                    amount=1,
                    reason=f"delegate:{action.target_agent_id}",
                    commit=True,
                )
            except budgets_service.BudgetExceededError as exc:
                _finish_action_record(
                    record,
                    status="denied",
                    error=str(exc),
                    progress_delta={
                        "progress": False,
                        "streak": agent_session.progress_streak,
                    },
                )
                db.flush()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                return _finalize(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    outcome=OutcomeStatus.TERMINATED,
                    reason=OutcomeReason.CHILD_LIMIT_EXCEEDED,
                    actor_id=actor_id,
                    result_summary={"summary": str(exc), "dimension": exc.dimension},
                    error=str(exc),
                )

            try:
                child = campaign_service.create_agent_session(
                    db,
                    campaign_id=campaign.id,
                    actor_id=actor_id,
                    agent_definition_id=action.target_agent_id,
                    goal=action.goal,
                    parent_session_id=agent_session.id,
                    budget_limits=action.budget_grant,
                    commit=False,
                )
            except BroskiError as exc:
                budgets_service.release_reservation(
                    db, reservation_id=child_reservation.id, commit=False
                )
                _finish_action_record(
                    record, status="failed", error=f"{exc.code}: {exc.message}"
                )
                after_signature = progress_signature(db, campaign=campaign)
                _record_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    before_signature=before_signature,
                    after_signature=after_signature,
                    action_record=record,
                )
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                handled = _handle_no_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    actor_id=actor_id,
                )
                if handled is not None:
                    return handled
                continue

            budgets_service.consume_reservation(
                db,
                reservation_id=child_reservation.id,
                actual_amount=1,
                reason="delegate_child",
                commit=False,
            )
            correlation_id = action.correlation_id or new_id()
            delegate_message = message_service.send_message(
                db,
                campaign_id=campaign.id,
                from_session_id=agent_session.id,
                actor_id=actor_id,
                to_session_id=child.id,
                kind="delegate",
                payload={
                    "goal": action.goal,
                    "context": action.context,
                    "success_criteria": action.success_criteria,
                    "correlation_id": correlation_id,
                },
                correlation_id=correlation_id,
                idempotency_key=f"delegate:{child.id}",
                wake=False,
                commit=False,
            )
            _add_provenance_link(
                db,
                project_id=campaign.project_id,
                from_type="session",
                from_id=agent_session.id,
                relation="delegated_to",
                to_type="session",
                to_id=child.id,
                source_session_id=agent_session.id,
                details={
                    "correlation_id": correlation_id,
                    "child_agent_definition_id": child.agent_definition_id,
                },
            )
            _add_provenance_link(
                db,
                project_id=campaign.project_id,
                from_type="session",
                from_id=agent_session.id,
                relation="references",
                to_type="message",
                to_id=delegate_message.id,
                source_session_id=agent_session.id,
                details={"kind": "delegate"},
            )
            _finish_action_record(
                record,
                status="succeeded",
                result={
                    "child_session_id": child.id,
                    "child_agent_definition_id": child.agent_definition_id,
                    "correlation_id": correlation_id,
                    "message_id": delegate_message.id,
                    "status": child.status,
                },
            )
            after_signature = progress_signature(db, campaign=campaign)
            _record_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                before_signature=before_signature,
                after_signature=after_signature,
                action_record=record,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        if isinstance(action, AwaitResultAction):
            awaited_message = message_service.claim_wait_message(
                db,
                session_id=agent_session.id,
                agent_definition_id=agent_session.agent_definition_id,
                actor_id=actor_id,
                target_session_id=action.target_session_id,
                correlation_id=action.correlation_id,
                commit=False,
            )
            _complete_inbox(db, message_ids=inbox_ids, actor_id=actor_id)
            if awaited_message is not None:
                _add_provenance_link(
                    db,
                    project_id=campaign.project_id,
                    from_type="session",
                    from_id=agent_session.id,
                    relation="references",
                    to_type="message",
                    to_id=awaited_message.id,
                    source_session_id=agent_session.id,
                    details={"kind": awaited_message.kind},
                )
                _finish_action_record(
                    record,
                    status="succeeded",
                    result=_message_result(awaited_message),
                )
                after_signature = progress_signature(db, campaign=campaign)
                _record_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    before_signature=before_signature,
                    after_signature=after_signature,
                    action_record=record,
                )
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                handled = _handle_no_progress(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    actor_id=actor_id,
                )
                if handled is not None:
                    return handled
                continue
            wait_result = {
                "waiting": "result",
                "target_session_id": action.target_session_id,
                "correlation_id": action.correlation_id,
            }
            _finish_action_record(record, status="suspended", result=wait_result)
            record.progress_delta = {
                "progress": False,
                "suspended": True,
                "before": None,
                "after": None,
                "streak": agent_session.progress_streak,
            }
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            wait_status = (
                "waiting_child"
                if action.target_session_id is not None
                else "waiting_message"
            )
            return _suspend(
                db,
                campaign=campaign,
                agent_session=agent_session,
                status=wait_status,
                suspension_reason=wait_status,
                decision="await_result",
                reason="waiting_result",
                actor_id=actor_id,
                result_summary={"action_id": record.id, **wait_result},
                decision_extra={
                    "wait_target_session_id": action.target_session_id,
                    "wait_correlation_id": action.correlation_id,
                    "wait_action_id": record.id,
                },
            )

        handler = handlers.get(action_type)
        if handler is None and isinstance(action, RequestToolAction):
            handler = execute_request_tool_action
        if handler is None:
            _finish_action_record(
                record,
                status="unavailable",
                error=f"Action '{action_type.value}' has no handler enabled",
            )
            after_signature = progress_signature(db, campaign=campaign)
            _record_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                before_signature=before_signature,
                after_signature=after_signature,
                action_record=record,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            handled = _handle_no_progress(
                db,
                campaign=campaign,
                agent_session=agent_session,
                actor_id=actor_id,
            )
            if handled is not None:
                return handled
            continue

        tool_reservation_id: str | None = None
        if isinstance(action, RequestToolAction):
            try:
                tool_reservation = budgets_service.reserve_budget(
                    db,
                    grant_id=session_grant.id,
                    dimension="tool_calls",
                    amount=1,
                    reason=f"tool:{action.method}:{action.target}",
                    commit=True,
                )
                tool_reservation_id = tool_reservation.id
            except budgets_service.BudgetExceededError as exc:
                _finish_action_record(
                    record,
                    status="denied",
                    error=str(exc),
                    progress_delta={"progress": False, "streak": agent_session.progress_streak},
                )
                db.flush()
                db.commit()
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    action="agent.action",
                    entity_type="agent_action",
                    entity_id=record.id,
                    project_id=campaign.project_id,
                    details=campaign_service.action_snapshot(record),
                )
                return _finalize(
                    db,
                    campaign=campaign,
                    agent_session=agent_session,
                    outcome=OutcomeStatus.TERMINATED,
                    reason=_budget_reason(exc.dimension),
                    actor_id=actor_id,
                    result_summary={"summary": str(exc), "dimension": exc.dimension},
                    error=str(exc),
                )

        try:
            handler_result = handler(
                ActionHandlerContext(
                    db=db,
                    settings=settings,
                    campaign=campaign,
                    agent_session=agent_session,
                    action=action,
                    actor_id=actor_id,
                )
            )
        except Exception as exc:
            if tool_reservation_id is not None:
                budgets_service.release_reservation(
                    db, reservation_id=tool_reservation_id, commit=True
                )
            error_text = f"{type(exc).__name__}: {exc}"
            _finish_action_record(
                record,
                status="failed",
                error=error_text,
                progress_delta={"progress": False, "streak": agent_session.progress_streak},
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.FAILED,
                reason=OutcomeReason.EXECUTION_ERROR,
                actor_id=actor_id,
                result_summary={"summary": "Action handler failed."},
                error=error_text,
            )

        if tool_reservation_id is not None:
            budgets_service.consume_reservation(
                db,
                reservation_id=tool_reservation_id,
                actual_amount=1,
                reason=action_type.value,
                commit=True,
            )
        handler_status = handler_result.status
        if handler_status not in HANDLER_STATUSES:
            handler_status = "failed"
            handler_result = ActionHandlerResult(
                status="failed",
                result=dict(handler_result.result or {}),
                error=f"Invalid handler status '{handler_result.status}'",
            )
        if handler_status == "awaiting_approval":
            _finish_action_record(
                record,
                status="suspended",
                result=dict(handler_result.result or {}),
                error=handler_result.error,
                progress_delta={
                    "progress": False,
                    "suspended": True,
                    "before": None,
                    "after": None,
                    "streak": agent_session.progress_streak,
                },
                tool_job_id=handler_result.tool_job_id,
                approval_request_id=handler_result.approval_request_id,
            )
            db.flush()
            db.commit()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="agent.action",
                entity_type="agent_action",
                entity_id=record.id,
                project_id=campaign.project_id,
                details=campaign_service.action_snapshot(record),
            )
            return _suspend(
                db,
                campaign=campaign,
                agent_session=agent_session,
                status="waiting_approval",
                suspension_reason="approval_required",
                decision="await_approval",
                reason="approval_required",
                actor_id=actor_id,
                result_summary={
                    "job_id": handler_result.tool_job_id,
                    "approval_id": handler_result.approval_request_id,
                    "action_id": record.id,
                    "result": dict(handler_result.result or {}),
                },
            )
        after_signature = progress_signature(db, campaign=campaign)
        _finish_action_record(
            record,
            status=handler_status,
            result=dict(handler_result.result or {}),
            error=handler_result.error,
            tool_job_id=handler_result.tool_job_id,
            approval_request_id=handler_result.approval_request_id,
        )
        _record_progress(
            db,
            campaign=campaign,
            agent_session=agent_session,
            before_signature=before_signature,
            after_signature=after_signature,
            action_record=record,
        )
        db.flush()
        db.commit()
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.action",
            entity_type="agent_action",
            entity_id=record.id,
            project_id=campaign.project_id,
            details=campaign_service.action_snapshot(record),
        )
        handled = _handle_no_progress(
            db,
            campaign=campaign,
            agent_session=agent_session,
            actor_id=actor_id,
        )
        if handled is not None:
            return handled


def _audit_action_record(
    db: Session, *, project_id: str, record: AgentActionRecord, actor_id: str
) -> None:
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.action",
        entity_type="agent_action",
        entity_id=record.id,
        project_id=project_id,
        details=campaign_service.action_snapshot(record),
    )


def _latest_suspended_tool_action(
    db: Session, *, session_id: str
) -> AgentActionRecord | None:
    return db.scalars(
        select(AgentActionRecord)
        .where(
            AgentActionRecord.session_id == session_id,
            AgentActionRecord.action_type == "request_tool",
            AgentActionRecord.status == "suspended",
        )
        .order_by(AgentActionRecord.turn.desc(), AgentActionRecord.created_at.desc())
        .limit(1)
    ).first()


def _finalize_settled_action(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    action: AgentActionRecord,
    actor_id: str,
    status: str,
    result: dict[str, Any],
    error: str | None,
    before_signature: str,
) -> None:
    _finish_action_record(
        action,
        status=status,
        result=result,
        error=error,
    )
    after_signature = progress_signature(db, campaign=campaign)
    _record_progress(
        db,
        campaign=campaign,
        agent_session=agent_session,
        before_signature=before_signature,
        after_signature=after_signature,
        action_record=action,
    )
    db.flush()
    db.commit()
    _audit_action_record(
        db, project_id=campaign.project_id, record=action, actor_id=actor_id
    )
    db.commit()


def _session_depth(db: Session, agent_session: AgentSession) -> int:
    depth = 0
    seen = {agent_session.id}
    current = agent_session
    while current.parent_session_id is not None:
        if current.parent_session_id in seen:
            break
        parent = db.get(AgentSession, current.parent_session_id)
        if parent is None:
            break
        seen.add(parent.id)
        depth += 1
        current = parent
    return depth


def _message_result(message: AgentMessageRecord) -> dict[str, Any]:
    return {
        "message_id": message.id,
        "kind": message.kind,
        "from_session_id": message.from_session_id,
        "to_session_id": message.to_session_id,
        "to_agent_id": message.to_agent_id,
        "topic": message.topic,
        "correlation_id": message.correlation_id,
        "payload": dict(message.payload or {}),
        "status": message.status,
    }


def _latest_suspended_await_action(
    db: Session, *, session_id: str
) -> AgentActionRecord | None:
    return db.scalars(
        select(AgentActionRecord)
        .where(
            AgentActionRecord.session_id == session_id,
            AgentActionRecord.action_type == "await_result",
            AgentActionRecord.status == "suspended",
        )
        .order_by(AgentActionRecord.turn.desc(), AgentActionRecord.created_at.desc())
        .limit(1)
    ).first()


def _parse_await_action(action: AgentActionRecord) -> AwaitResultAction | None:
    try:
        parsed = parse_agent_action(action.request)
    except Exception:
        return None
    return parsed if isinstance(parsed, AwaitResultAction) else None


def _complete_inbox(
    db: Session,
    *,
    message_ids: list[str],
    actor_id: str,
    status: str = "processed",
    error: str | None = None,
) -> None:
    if message_ids:
        message_service.complete_messages(
            db,
            message_ids=message_ids,
            actor_id=actor_id,
            status=status,
            error=error,
            commit=False,
        )


def _settle_suspended_await_action(
    db: Session,
    *,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    actor_id: str,
) -> None:
    action = _latest_suspended_await_action(db, session_id=agent_session.id)
    if action is None:
        return
    before_signature = progress_signature(db, campaign=campaign)
    parsed = _parse_await_action(action)
    if parsed is None:
        _finish_action_record(
            action,
            status="failed",
            result={"error": "invalid_await_action"},
            error="Suspended await action could not be parsed",
        )
        after_signature = progress_signature(db, campaign=campaign)
        _record_progress(
            db,
            campaign=campaign,
            agent_session=agent_session,
            before_signature=before_signature,
            after_signature=after_signature,
            action_record=action,
        )
        db.flush()
        db.commit()
        _audit_action_record(
            db, project_id=campaign.project_id, record=action, actor_id=actor_id
        )
        db.commit()
        return
    message = message_service.claim_wait_message(
        db,
        session_id=agent_session.id,
        agent_definition_id=agent_session.agent_definition_id,
        actor_id=actor_id,
        target_session_id=parsed.target_session_id,
        correlation_id=parsed.correlation_id,
        commit=False,
    )
    if message is not None:
        _add_provenance_link(
            db,
            project_id=campaign.project_id,
            from_type="session",
            from_id=agent_session.id,
            relation="references",
            to_type="message",
            to_id=message.id,
            source_session_id=agent_session.id,
            details={"kind": message.kind},
        )
        _finish_action_record(
            action,
            status="succeeded",
            result=_message_result(message),
        )
    else:
        _finish_action_record(
            action,
            status="failed",
            result={
                "waiting": "result",
                "target_session_id": parsed.target_session_id,
                "correlation_id": parsed.correlation_id,
                "error": "no_matching_message",
            },
            error="No matching result message available",
        )
    after_signature = progress_signature(db, campaign=campaign)
    _record_progress(
        db,
        campaign=campaign,
        agent_session=agent_session,
        before_signature=before_signature,
        after_signature=after_signature,
        action_record=action,
    )
    db.flush()
    db.commit()
    _audit_action_record(
        db, project_id=campaign.project_id, record=action, actor_id=actor_id
    )
    db.commit()


def _settle_pending_tool_action(
    db: Session,
    *,
    settings: Settings,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    actor_id: str,
) -> OutcomeReason | None:
    action = _latest_suspended_tool_action(db, session_id=agent_session.id)
    if action is None:
        return None
    if action.tool_job_id is None:
        before_signature = progress_signature(db, campaign=campaign)
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="failed",
            result={"error": "missing_tool_job_id"},
            error="Suspended tool action has no linked tool job",
            before_signature=before_signature,
        )
        return None
    job = job_service.get_job(db, action.tool_job_id)
    approval: ApprovalRequest | None = None
    if action.approval_request_id is not None:
        approval = db.get(ApprovalRequest, action.approval_request_id)
    if approval is None:
        approval = db.scalars(
            select(ApprovalRequest)
            .where(ApprovalRequest.job_id == job.id)
            .order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
            .limit(1)
        ).first()
    if approval is None:
        before_signature = progress_signature(db, campaign=campaign)
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="failed",
            result={"job_id": job.id, "error": "missing_approval_request"},
            error="Suspended tool action has no linked approval request",
            before_signature=before_signature,
        )
        return None
    if approval.status == "pending":
        raise BroskiError(
            "Approval is still pending for the suspended tool action",
            code="approval_pending",
            status_code=409,
            details={
                "approval_id": approval.id,
                "job_id": job.id,
                "session_id": agent_session.id,
                "action_id": action.id,
            },
        )
    before_signature = progress_signature(db, campaign=campaign)
    if approval.status == "denied":
        error_text = "Approval denied" + (
            f": {approval.reason}" if approval.reason else ""
        )
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="denied",
            result={
                "job_id": job.id,
                "approval_id": approval.id,
                "approval_status": approval.status,
                "job_status": job.status,
            },
            error=error_text,
            before_signature=before_signature,
        )
        return None

    try:
        definition = resolve_definition(agent_session.agent_definition_id)
        parsed_action = parse_agent_action(action.request)
    except Exception as exc:
        error_text = f"Could not revalidate suspended tool action: {exc}"
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="failed",
            result={"job_id": job.id, "error": "invalid_suspended_action"},
            error=error_text,
            before_signature=before_signature,
        )
        return None
    if not isinstance(parsed_action, RequestToolAction):
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="failed",
            result={"job_id": job.id, "error": "not_a_tool_action"},
            error="Suspended tool action could not be parsed as request_tool",
            before_signature=before_signature,
        )
        return None
    resolution = capability_service.resolve_tool_capability(
        parsed_action.capability_id, parsed_action.method
    )
    if (
        parsed_action.capability_id not in definition.allowed_capabilities
        or not resolution.ok
    ):
        error_code = resolution.error_code or "capability_not_allowed"
        error_text = (
            f"Capability validation failed at resume: {error_code}: "
            f"{resolution.error_message or parsed_action.capability_id}"
        )
        if job.status in ("queued", "pending_approval"):
            job.status = "denied"
            job.error = error_text
            job.finished_at = utcnow()
            db.flush()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="job.policy_recheck_denied",
                entity_type="job",
                entity_id=job.id,
                project_id=campaign.project_id,
                details={
                    "code": error_code,
                    "reason": error_text,
                    "session_id": agent_session.id,
                    "action_id": action.id,
                },
            )
        _finalize_settled_action(
            db,
            campaign=campaign,
            agent_session=agent_session,
            action=action,
            actor_id=actor_id,
            status="denied",
            result={
                "job_id": job.id,
                "job_status": job.status,
                "approval_id": approval.id,
                "code": error_code,
            },
            error=error_text,
            before_signature=before_signature,
        )
        return None

    if job.status in ("queued", "pending_approval"):
        deadline_reason = _deadline_reason(
            db,
            campaign=campaign,
            agent_session=agent_session,
            now=utcnow(),
        )
        if deadline_reason is not None:
            error_text = (
                "Agent deadline/budget exceeded before approved tool execution: "
                f"{deadline_reason.value}"
            )
            job.status = "denied"
            job.error = error_text
            job.finished_at = utcnow()
            db.flush()
            record_audit_event(
                db,
                actor_id=actor_id,
                action="job.policy_recheck_denied",
                entity_type="job",
                entity_id=job.id,
                project_id=campaign.project_id,
                details={
                    "code": deadline_reason.value,
                    "reason": error_text,
                    "session_id": agent_session.id,
                    "action_id": action.id,
                },
            )
            _finalize_settled_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                action=action,
                actor_id=actor_id,
                status="failed",
                result={
                    "job_id": job.id,
                    "job_status": job.status,
                    "approval_id": approval.id,
                    "code": deadline_reason.value,
                },
                error=error_text,
                before_signature=before_signature,
            )
            return deadline_reason
    if job.status == "pending_approval":
        job.status = "queued"
        db.flush()
    if job.status == "queued":
        try:
            claimed = job_service.claim_job(db, job_id=job.id, actor_id=actor_id)
        except BroskiError as exc:
            job = job_service.get_job(db, job.id)
            if job.status == "running":
                raise BroskiError(
                    "Agent tool job is still running",
                    code="agent_tool_job_in_progress",
                    status_code=409,
                    details={"job_id": job.id, "session_id": agent_session.id},
                ) from exc
            _finalize_settled_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                action=action,
                actor_id=actor_id,
                status="failed",
                result={"job_id": job.id, "job_status": job.status},
                error=f"{exc.code}: {exc.message}",
                before_signature=before_signature,
            )
            return None
        try:
            job = gateway.execute_job(
                db,
                settings=settings,
                job_id=claimed.id,
                actor_id=actor_id,
            )
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            job = job_service.get_job(db, job.id)
            _finalize_settled_action(
                db,
                campaign=campaign,
                agent_session=agent_session,
                action=action,
                actor_id=actor_id,
                status="failed",
                result={"job_id": job.id, "job_status": job.status},
                error=error_text,
                before_signature=before_signature,
            )
            return None
    elif job.status == "running":
        raise BroskiError(
            "Agent tool job is still running",
            code="agent_tool_job_in_progress",
            status_code=409,
            details={"job_id": job.id, "session_id": agent_session.id},
        )

    if job.status == "succeeded":
        observation = build_tool_observation(
            db, job=job, project_id=campaign.project_id
        )
        _finish_action_record(
            action,
            status="succeeded",
            result=observation,
            error=None,
            tool_job_id=job.id,
            approval_request_id=approval.id,
        )
        after_signature = progress_signature(db, campaign=campaign)
        _record_progress(
            db,
            campaign=campaign,
            agent_session=agent_session,
            before_signature=before_signature,
            after_signature=after_signature,
            action_record=action,
        )
        db.flush()
        db.commit()
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.tool_completed",
            entity_type="agent_session",
            entity_id=agent_session.id,
            project_id=campaign.project_id,
            details={
                "job_id": job.id,
                "method": job.method,
                "action_id": action.id,
                "evidence_ids": [item.get("id") for item in observation["evidence"]],
            },
        )
        _audit_action_record(
            db, project_id=campaign.project_id, record=action, actor_id=actor_id
        )
        db.commit()
        return None

    status = "denied" if job.status == "denied" else "failed"
    error_text = job.error or f"Tool job ended with status '{job.status}'"
    _finalize_settled_action(
        db,
        campaign=campaign,
        agent_session=agent_session,
        action=action,
        actor_id=actor_id,
        status=status,
        result={
            "job_id": job.id,
            "job_status": job.status,
            "method": job.method,
            "target": job.target,
            "port": job.port,
            "protocol": job.protocol,
            "approval_id": approval.id,
        },
        error=error_text,
        before_signature=before_signature,
    )
    return None


def resume_agent_session(
    db: Session,
    *,
    settings: Settings,
    session_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
    worker_id: str = "runtime",
    lease_seconds: float = 60.0,
    action_handlers: dict[ActionType, ActionHandler] | None = None,
    now_fn: NowFn | None = None,
    human_response: str | None = None,
    precondition_check: PreconditionCheck | None = None,
) -> AgentSession:
    agent_session = campaign_service.get_session(db, session_id)
    suspended_await_action = _latest_suspended_await_action(
        db, session_id=agent_session.id
    )
    if agent_session.status not in campaign_service.SUSPENDED_STATUSES and not (
        agent_session.status == "created" and suspended_await_action is not None
    ):
        raise BroskiError(
            "Only suspended agent sessions can be resumed "
            f"(current status: {agent_session.status})",
            code="agent_session_not_resumable",
            status_code=409,
        )
    campaign = campaign_service.get_campaign(db, agent_session.campaign_id)
    if agent_session.cancel_requested:
        return _finalize(
            db,
            campaign=campaign,
            agent_session=agent_session,
            outcome=OutcomeStatus.CANCELLED,
            reason=OutcomeReason.OPERATOR_CANCELLED,
            actor_id=actor_id,
            result_summary={"summary": "Cancelled by operator."},
        )
    original_status = agent_session.status
    last_decision = dict(agent_session.last_decision or {})
    if (
        original_status == "waiting_human"
        and last_decision.get("decision") == "await_review"
    ):
        if not campaign.review_acknowledged:
            raise BroskiError(
                "Success criteria review must be acknowledged before continuation",
                code="review_acknowledgement_required",
                status_code=409,
                details={
                    "campaign_id": campaign.id,
                    "success_criteria": list(campaign.success_criteria or []),
                },
            )
        settled_review = _settle_review_finish(
            db,
            campaign=campaign,
            agent_session=agent_session,
            actor_id=actor_id,
        )
        if settled_review is not None:
            return settled_review
    if original_status == "waiting_approval":
        termination_reason = _settle_pending_tool_action(
            db,
            settings=settings,
            campaign=campaign,
            agent_session=agent_session,
            actor_id=actor_id,
        )
        if termination_reason is not None:
            return _finalize(
                db,
                campaign=campaign,
                agent_session=agent_session,
                outcome=OutcomeStatus.TERMINATED,
                reason=termination_reason,
                actor_id=actor_id,
                result_summary={
                    "summary": "Agent budget/deadline exceeded at approval resume."
                },
            )
    if suspended_await_action is not None and original_status in (
        "waiting_child",
        "waiting_message",
        "created",
    ):
        parsed_await = _parse_await_action(suspended_await_action)
        if parsed_await is not None and not message_service.has_matching_wait_message(
            db,
            session_id=agent_session.id,
            agent_definition_id=agent_session.agent_definition_id,
            target_session_id=parsed_await.target_session_id,
            correlation_id=parsed_await.correlation_id,
        ):
            raise BroskiError(
                "Result message is not available yet",
                code="await_pending",
                status_code=409,
                details={
                    "session_id": agent_session.id,
                    "action_id": suspended_await_action.id,
                    "target_session_id": parsed_await.target_session_id,
                    "correlation_id": parsed_await.correlation_id,
                },
            )
    agent_session.pause_requested = False
    if original_status != "created":
        agent_session.status = "created"
        agent_session.suspension_reason = None
        if original_status == "waiting_human" and last_decision.get(
            "decision"
        ) in ("await_human", "pause"):
            agent_session.progress_streak = 0
        agent_session.error = None
        agent_session.lease_owner = None
        agent_session.lease_expires_at = None
        agent_session.heartbeat_at = None
        agent_session.updated_at = utcnow()
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.session_resumed",
        entity_type="agent_session",
        entity_id=agent_session.id,
        project_id=agent_session.project_id,
        details={
            "session_id": agent_session.id,
            "previous_status": original_status,
            "woken_by_message_id": (
                dict(agent_session.last_decision or {}).get("woken_by_message_id")
            ),
        },
    )
    db.commit()
    return run_agent_session(
        db,
        settings=settings,
        session_id=session_id,
        actor_id=actor_id,
        provider=provider,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        action_handlers=action_handlers,
        now_fn=now_fn,
        human_response=human_response,
        precondition_check=precondition_check,
    )


def run_agent_loop(
    db: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    goal: str,
    agent_definition_id: str = "bounded_agent",
    budget_limits: AgentBudgetLimits | None = None,
    no_progress_threshold: int = 3,
    no_progress_action: str = "terminate",
    success_criteria: list[str] | None = None,
    constraints: dict[str, Any] | None = None,
    provider: LLMProvider | None = None,
    action_handlers: dict[ActionType, ActionHandler] | None = None,
    worker_id: str = "runtime",
    lease_seconds: float = 60.0,
    now_fn: NowFn | None = None,
    human_response: str | None = None,
    precondition_check: PreconditionCheck | None = None,
) -> AgentSession:
    limits = budget_limits or budgets_service.default_agent_limits(settings)
    campaign = campaign_service.create_campaign(
        db,
        project_id=project_id,
        actor_id=actor_id,
        objective=goal,
        success_criteria=success_criteria,
        constraints=constraints,
        no_progress_threshold=no_progress_threshold,
        no_progress_action=no_progress_action,
        budget_limits=limits,
    )
    agent_session = campaign_service.create_agent_session(
        db,
        campaign_id=campaign.id,
        actor_id=actor_id,
        agent_definition_id=agent_definition_id,
        goal=goal,
    )
    return run_agent_session(
        db,
        settings=settings,
        session_id=agent_session.id,
        actor_id=actor_id,
        provider=provider,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        action_handlers=action_handlers,
        now_fn=now_fn,
        human_response=human_response,
        precondition_check=precondition_check,
    )
