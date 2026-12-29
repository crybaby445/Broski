"""Capability-backed deterministic agent runner for Phase 5 specialist domains."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.capability_executor import CapabilityExecutionResult, execute_capability
from broski.agents.contracts import OutcomeReason, OutcomeStatus
from broski.agents.providers.base import LLMProvider
from broski.agents.registry import AGENT_REGISTRY
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import (
    AgentActionRecord,
    AgentMessageRecord,
    AgentSession,
    utcnow,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaign_service
from broski.domain import agent_messages as message_service
from broski.domain import entity_links as entity_links_service
from broski.domain import projects as project_service
from broski.domain.audit import record_audit_event

CAPABILITY_AGENT_DEFAULT_CAPABILITY: dict[str, str] = {
    "recon_agent": "recon_analysis",
    "research_agent": "research_intelligence",
    "validation_agent": "validation_evidence",
    "analysis_agent": "analysis_findings",
    "evidence_agent": "evidence_review",
    "exploitation_agent": "exploitation_sweep",
    "reporting_agent": "reporting_draft",
}
CAPABILITY_AGENT_DEFINITION_IDS: frozenset[str] = frozenset(
    CAPABILITY_AGENT_DEFAULT_CAPABILITY
)


def _fingerprint(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _finalize(
    db: Session,
    *,
    agent_session: AgentSession,
    outcome: OutcomeStatus,
    reason: OutcomeReason,
    actor_id: str,
    result_summary: dict[str, Any] | None = None,
    error: str | None = None,
) -> AgentSession:
    agent_session.last_decision = {
        "outcome": outcome.value,
        "reason": reason.value,
        "decided_at": utcnow().isoformat(),
    }
    return campaign_service.finalize_agent_session(
        db,
        agent_session=agent_session,
        outcome=outcome,
        reason=reason,
        actor_id=actor_id,
        result_summary=result_summary,
        error=error,
        commit=True,
    )


def run_capability_agent_session(
    db: Session,
    *,
    settings: Settings,
    session_id: str,
    actor_id: str,
    capability_id: str | None = None,
    parameters: dict[str, Any] | None = None,
    provider: LLMProvider | None = None,
    worker_id: str = "capability-runtime",
    lease_seconds: float = 60.0,
) -> AgentSession:
    agent_session = campaign_service.claim_agent_session(
        db,
        session_id=session_id,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        commit=True,
    )
    campaign = campaign_service.get_campaign(db, agent_session.campaign_id)
    definition = AGENT_REGISTRY.get_definition(agent_session.agent_definition_id)
    default_capability = CAPABILITY_AGENT_DEFAULT_CAPABILITY.get(
        agent_session.agent_definition_id
    )
    if (
        definition is None
        or default_capability is None
        or definition.allow_delegation
        or definition.id not in CAPABILITY_AGENT_DEFINITION_IDS
    ):
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={"error": "unsupported_capability_agent"},
            error=(
                f"Agent definition '{agent_session.agent_definition_id}' is not a "
                "capability-backed agent"
            ),
        )
    selected_capability = capability_id or default_capability
    if selected_capability not in definition.allowed_capabilities:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={
                "error": "capability_not_allowed",
                "capability_id": selected_capability,
            },
            error=(
                f"Capability '{selected_capability}' is not allowed for agent "
                f"'{definition.id}'"
            ),
        )
    if agent_session.cancel_requested:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.CANCELLED,
            reason=OutcomeReason.OPERATOR_CANCELLED,
            actor_id=actor_id,
            result_summary={"summary": "Cancelled by operator."},
        )
    grant = budgets_service.get_session_grant(db, agent_session.id)
    remaining_tokens = budgets_service.available_budget(
        db, grant=grant, dimension="tokens"
    )
    if remaining_tokens is not None and remaining_tokens <= 0:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.TERMINATED,
            reason=OutcomeReason.BUDGET_EXHAUSTED,
            actor_id=actor_id,
            result_summary={"summary": "Capability agent token budget exhausted."},
        )
    try:
        turn_reservation = budgets_service.reserve_budget(
            db,
            grant_id=grant.id,
            dimension="turns",
            amount=1,
            reason=f"capability:{selected_capability}",
            commit=True,
        )
    except budgets_service.BudgetExceededError as exc:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.TERMINATED,
            reason=OutcomeReason.TURN_LIMIT_EXCEEDED,
            actor_id=actor_id,
            result_summary={"summary": str(exc), "dimension": exc.dimension},
            error=str(exc),
        )
    budgets_service.consume_reservation(
        db,
        reservation_id=turn_reservation.id,
        actual_amount=1,
        reason=f"capability:{selected_capability}",
        commit=True,
    )
    agent_session.turn_count += 1

    project = project_service.get_project(db, agent_session.project_id)
    try:
        execution: CapabilityExecutionResult = execute_capability(
            db,
            settings=settings,
            project_id=project.id,
            capability_id=selected_capability,
            actor_id=actor_id,
            parameters=parameters,
            provider=provider,
        )
    except BroskiError as exc:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={
                "error": exc.code,
                "capability_id": selected_capability,
            },
            error=f"{exc.code}: {exc.message}",
        )
    except Exception as exc:
        return _finalize(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={"summary": "Capability execution failed."},
            error=f"{type(exc).__name__}: {exc}",
        )

    payload_dict = execution.handoff.model_dump(mode="json")
    agent_session.llm_calls += execution.llm_calls
    agent_session.llm_total_tokens += execution.llm_total_tokens
    agent_session.llm_used = agent_session.llm_used or execution.llm_calls > 0
    if execution.llm_total_tokens > 0:
        budgets_service.record_usage(
            db,
            grant_id=grant.id,
            dimension="tokens",
            amount=execution.llm_total_tokens,
            reason=f"capability:{selected_capability}",
            commit=False,
        )
    action = AgentActionRecord(
        campaign_id=campaign.id,
        session_id=agent_session.id,
        turn=agent_session.turn_count,
        action_type="capability_execution",
        status="succeeded",
        request={
            "capability_id": selected_capability,
            "parameters": dict(parameters or {}),
        },
        action_fingerprint=_fingerprint(payload_dict),
        result={
            "capability_id": selected_capability,
            "domain": execution.domain,
            "status": execution.status,
            "handoff_kind": execution.handoff.kind,
            "handoff": payload_dict,
        },
        progress_delta={"progress": True, "capability_id": selected_capability},
        completed_at=utcnow(),
    )
    db.add(action)
    agent_session.action_count += 1
    agent_session.result_summary = {
        "summary": getattr(execution.handoff, "summary", ""),
        "capability_id": selected_capability,
        "handoff_kind": execution.handoff.kind,
        "handoff": payload_dict,
    }
    db.flush()
    entity_links_service.create_entity_link(
        db,
        project_id=campaign.project_id,
        from_type="action",
        from_id=action.id,
        relation="produced_by",
        to_type="session",
        to_id=agent_session.id,
        source_session_id=agent_session.id,
        details={"action_type": "capability_execution"},
        commit=False,
    )
    entity_links_service.create_entity_link(
        db,
        project_id=campaign.project_id,
        from_type="session",
        from_id=agent_session.id,
        relation="member_of",
        to_type="capability",
        to_id=selected_capability,
        source_session_id=agent_session.id,
        details={"capability_id": selected_capability},
        commit=False,
    )
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.action",
        entity_type="agent_action",
        entity_id=action.id,
        project_id=campaign.project_id,
        details=campaign_service.action_snapshot(action),
    )
    if agent_session.parent_session_id is not None:
        delegate_message = db.scalars(
            select(AgentMessageRecord)
            .where(
                AgentMessageRecord.to_session_id == agent_session.id,
                AgentMessageRecord.kind == "delegate",
            )
            .order_by(
                AgentMessageRecord.created_at.desc(), AgentMessageRecord.id.desc()
            )
            .limit(1)
        ).first()
        correlation_id = (
            delegate_message.correlation_id if delegate_message is not None else None
        )
        if delegate_message is not None and delegate_message.status in (
            "pending",
            "delivered",
        ):
            message_service.complete_message(
                db,
                message_id=delegate_message.id,
                actor_id=actor_id,
                status="processed",
                commit=False,
            )
        handoff_message = message_service.send_handoff(
            db,
            campaign_id=campaign.id,
            from_session_id=agent_session.id,
            to_session_id=agent_session.parent_session_id,
            payload=payload_dict,
            correlation_id=correlation_id,
            idempotency_key=f"capability_handoff:{agent_session.id}",
            actor_id=actor_id,
            wake=True,
            commit=False,
        )
        entity_links_service.create_entity_link(
            db,
            project_id=campaign.project_id,
            from_type="session",
            from_id=agent_session.id,
            relation="references",
            to_type="message",
            to_id=handoff_message.id,
            source_session_id=agent_session.id,
            details={"kind": "handoff", "handoff_kind": execution.handoff.kind},
            commit=False,
        )
    return _finalize(
        db,
        agent_session=agent_session,
        outcome=OutcomeStatus.COMPLETED,
        reason=OutcomeReason.OBJECTIVE_SATISFIED,
        actor_id=actor_id,
        result_summary={
            "summary": getattr(execution.handoff, "summary", ""),
            "capability_id": selected_capability,
            "handoff_kind": execution.handoff.kind,
            "handoff": payload_dict,
        },
    )
