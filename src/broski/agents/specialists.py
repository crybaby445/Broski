"""Deterministic passive specialist runners (recon and research) for M1."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    OutcomeReason,
    OutcomeStatus,
    ReconSummaryPayload,
    ResearchItemsPayload,
)
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.research_specialists import run_research_analysis_suite
from broski.core.config import Settings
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
from broski.domain import evidence as evidence_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import research as research_service
from broski.domain.audit import record_audit_event

SPECIALIST_DEFINITION_IDS: frozenset[str] = frozenset(
    {"recon_specialist", "research_specialist"}
)


def _fingerprint(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _build_recon_payload(
    db: Session, *, project: Any, suite_status: str
) -> ReconSummaryPayload:
    snapshot = recon_service.recon_snapshot(db, project)
    gaps = recon_service.derive_recon_gaps(db, project)
    evidence_ids = [
        item.id for item in evidence_service.list_evidence(db, project_id=project.id)[:100]
    ]
    return ReconSummaryPayload(
        asset_count=snapshot["asset_count"],
        service_count=snapshot["service_count"],
        endpoint_count=snapshot["endpoint_count"],
        coverage_count=snapshot["coverage_count"],
        lead_count=snapshot["lead_count"],
        asset_ids=[str(item["id"]) for item in snapshot["assets"][:100]],
        service_ids=[str(item["id"]) for item in snapshot["services"][:100]],
        evidence_ids=[str(item) for item in evidence_ids],
        gap_codes=[str(gap.get("code")) for gap in gaps],
        summary=(
            f"Recon suite {suite_status}: assets={snapshot['asset_count']}, "
            f"services={snapshot['service_count']}, "
            f"endpoints={snapshot['endpoint_count']}, gaps={len(gaps)}"
        ),
    )


def _build_research_payload(
    db: Session, *, project: Any, suite_status: str
) -> ResearchItemsPayload:
    snapshot = research_service.research_snapshot(db, project)
    items = research_service.list_research_items(db, project_id=project.id)
    gaps = research_service.derive_research_gaps(db, project)
    cves = sorted({cve for item in items for cve in (item.cve_refs or [])})
    return ResearchItemsPayload(
        item_count=snapshot["item_count"],
        item_ids=[item.id for item in items[:100]],
        cve_refs=cves,
        gap_codes=[str(gap.get("code")) for gap in gaps],
        summary=(
            f"Research suite {suite_status}: items={snapshot['item_count']}, "
            f"cves={len(cves)}, gaps={len(gaps)}"
        ),
    )


def _finalize_specialist(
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


def run_specialist_session(
    db: Session,
    *,
    settings: Settings,
    session_id: str,
    actor_id: str,
    provider: Any | None = None,
    worker_id: str = "specialist-runtime",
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
    if (
        definition is None
        or definition.id not in SPECIALIST_DEFINITION_IDS
        or definition.allow_delegation
    ):
        return _finalize_specialist(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={"error": "unsupported_specialist_definition"},
            error=(
                f"Agent definition '{agent_session.agent_definition_id}' is not a "
                "passive M1 specialist"
            ),
        )
    if agent_session.cancel_requested:
        return _finalize_specialist(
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
        return _finalize_specialist(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.TERMINATED,
            reason=OutcomeReason.BUDGET_EXHAUSTED,
            actor_id=actor_id,
            result_summary={"summary": "Specialist token budget exhausted."},
        )
    try:
        turn_reservation = budgets_service.reserve_budget(
            db,
            grant_id=grant.id,
            dimension="turns",
            amount=1,
            reason="specialist_analysis",
            commit=True,
        )
    except budgets_service.BudgetExceededError as exc:
        return _finalize_specialist(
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
        reason="specialist_analysis",
        commit=True,
    )
    agent_session.turn_count += 1

    project = project_service.get_project(db, agent_session.project_id)
    try:
        if definition.id == "recon_specialist":
            recon_suite = run_recon_analysis_suite(
                db,
                settings=settings,
                project_id=project.id,
                actor_id=actor_id,
                provider=provider,
            )
            suite_status = recon_suite.status
            suite_llm_used = recon_suite.llm_used
            suite_llm_calls = recon_suite.llm_calls
            suite_llm_tokens = recon_suite.llm_total_tokens
            payload: ReconSummaryPayload | ResearchItemsPayload = _build_recon_payload(
                db, project=project, suite_status=suite_status
            )
        else:
            research_suite = run_research_analysis_suite(
                db,
                settings=settings,
                project_id=project.id,
                actor_id=actor_id,
                provider=provider,
            )
            suite_status = research_suite.status
            suite_llm_used = research_suite.llm_used
            suite_llm_calls = research_suite.llm_calls
            suite_llm_tokens = research_suite.llm_total_tokens
            payload = _build_research_payload(
                db, project=project, suite_status=suite_status
            )
    except Exception as exc:
        error_text = f"{type(exc).__name__}: {exc}"
        return _finalize_specialist(
            db,
            agent_session=agent_session,
            outcome=OutcomeStatus.FAILED,
            reason=OutcomeReason.EXECUTION_ERROR,
            actor_id=actor_id,
            result_summary={"summary": "Specialist suite failed."},
            error=error_text,
        )

    agent_session.llm_used = suite_llm_used
    agent_session.llm_calls = suite_llm_calls
    agent_session.llm_total_tokens = suite_llm_tokens
    if suite_llm_tokens > 0:
        budgets_service.record_usage(
            db,
            grant_id=grant.id,
            dimension="tokens",
            amount=suite_llm_tokens,
            reason="specialist_suite",
            commit=False,
        )
    action_payload = payload.model_dump(mode="json")
    action = AgentActionRecord(
        campaign_id=campaign.id,
        session_id=agent_session.id,
        turn=agent_session.turn_count,
        action_type="specialist_analysis",
        status="succeeded",
        request={
            "agent_definition_id": definition.id,
            "goal": agent_session.goal,
        },
        action_fingerprint=_fingerprint(action_payload),
        result={
            "suite_status": suite_status,
            "handoff_kind": payload.kind,
            "llm_calls": suite_llm_calls,
            "llm_total_tokens": suite_llm_tokens,
        },
        progress_delta={"progress": True, "specialist": True},
        completed_at=utcnow(),
    )
    db.add(action)
    agent_session.action_count += 1
    agent_session.result_summary = {
        "summary": payload.summary,
        "handoff_kind": payload.kind,
        "handoff": action_payload,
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
        details={"action_type": "specialist_analysis"},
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
            payload=action_payload,
            correlation_id=correlation_id,
            idempotency_key=f"specialist_handoff:{agent_session.id}",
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
            details={"kind": "handoff", "handoff_kind": payload.kind},
            commit=False,
        )
    return _finalize_specialist(
        db,
        agent_session=agent_session,
        outcome=OutcomeStatus.COMPLETED,
        reason=OutcomeReason.OBJECTIVE_SATISFIED,
        actor_id=actor_id,
        result_summary={
            "summary": payload.summary,
            "handoff_kind": payload.kind,
            "handoff": action_payload,
        },
    )
