"""Milestone 1 minimal supervisor vertical slice (coordination autonomy only)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from broski.agents.contracts import AgentBudgetLimits
from broski.agents.providers.base import LLMProvider
from broski.agents.runtime import resume_agent_session, run_agent_session
from broski.agents.specialists import SPECIALIST_DEFINITION_IDS, run_specialist_session
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import AgentSession
from broski.domain import agent_campaigns as campaign_service

M1_DEFAULT_LIMITS = AgentBudgetLimits(
    max_turns=10,
    max_tool_calls=0,
    max_tokens=20000,
    max_cost_micros=None,
    max_runtime_seconds=600,
    max_child_agents=3,
    max_delegation_depth=1,
    max_concurrent_tasks=2,
)


def m1_campaign_constraints() -> dict[str, Any]:
    return {
        "m1": True,
        "orchestration_mode": "minimal_supervisor",
        "allowed_delegate_agents": sorted(SPECIALIST_DEFINITION_IDS),
        "enforce_revocation_gate": True,
    }


def run_minimal_supervisor(
    db: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    objective: str,
    provider: LLMProvider | None = None,
    child_provider: LLMProvider | None = None,
    budget_limits: AgentBudgetLimits | None = None,
    success_criteria: list[str] | None = None,
    no_progress_threshold: int = 2,
    no_progress_action: str = "terminate",
    max_loop_steps: int = 12,
) -> AgentSession:
    """Run M1 supervisor with deterministic passive specialist execution.

    The supervisor has coordination actions only. Delegated children are limited to
    passive recon/research specialists; deterministic read-only specialists are executed
    automatically when the supervisor suspends awaiting their result.
    """
    limits = budget_limits or M1_DEFAULT_LIMITS
    campaign = campaign_service.create_campaign(
        db,
        project_id=project_id,
        actor_id=actor_id,
        objective=objective,
        success_criteria=success_criteria,
        constraints=m1_campaign_constraints(),
        no_progress_threshold=no_progress_threshold,
        no_progress_action=no_progress_action,
        budget_limits=limits,
    )
    supervisor = campaign_service.create_agent_session(
        db,
        campaign_id=campaign.id,
        actor_id=actor_id,
        agent_definition_id="supervisor",
        goal=objective,
    )
    agent_session = run_agent_session(
        db,
        settings=settings,
        session_id=supervisor.id,
        actor_id=actor_id,
        provider=provider,
        worker_id="minimal-supervisor",
    )
    steps = 0
    while steps < max_loop_steps:
        steps += 1
        if agent_session.status not in (
            "created",
            "waiting_child",
            "waiting_message",
        ):
            break
        if agent_session.status in ("waiting_child", "waiting_message"):
            children = [
                child
                for child in campaign_service.list_sessions(
                    db, campaign_id=campaign.id
                )
                if child.parent_session_id == agent_session.id
                and child.status == "created"
                and child.agent_definition_id in SPECIALIST_DEFINITION_IDS
            ]
            if not children:
                break
            for child in children:
                run_specialist_session(
                    db,
                    settings=settings,
                    session_id=child.id,
                    actor_id=actor_id,
                    provider=child_provider,
                )
            db.refresh(agent_session)
            if agent_session.status != "created":
                break
        elif agent_session.status == "created" and steps > 1:
            pass
        if agent_session.status == "created":
            try:
                agent_session = resume_agent_session(
                    db,
                    settings=settings,
                    session_id=agent_session.id,
                    actor_id=actor_id,
                    provider=provider,
                    worker_id="minimal-supervisor",
                )
            except BroskiError:
                agent_session = campaign_service.get_session(db, agent_session.id)
                break
    return agent_session
