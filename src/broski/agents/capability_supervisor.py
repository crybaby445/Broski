"""Capability-backed supervisor orchestration and goal-driven campaigns."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from broski.agents.capability_agents import (
    CAPABILITY_AGENT_DEFINITION_IDS,
    run_capability_agent_session,
)
from broski.agents.contracts import AgentBudgetLimits
from broski.agents.providers.base import LLMProvider
from broski.agents.runtime import resume_agent_session, run_agent_session
from broski.agents.specialists import SPECIALIST_DEFINITION_IDS, run_specialist_session
from broski.core.config import Settings
from broski.core.errors import BroskiError, NotFoundError
from broski.db.models import AgentCampaign, AgentSession
from broski.domain import agent_campaigns as campaign_service

CAPABILITY_SUPERVISOR_DEFAULT_LIMITS = AgentBudgetLimits(
    max_turns=30,
    max_tool_calls=3,
    max_tokens=60000,
    max_cost_micros=None,
    max_runtime_seconds=900,
    max_child_agents=10,
    max_delegation_depth=1,
    max_concurrent_tasks=2,
)


def capability_supervisor_constraints(
    allowed_agents: list[str] | None = None,
) -> dict[str, Any]:
    agents = (
        sorted(allowed_agents)
        if allowed_agents is not None
        else sorted(CAPABILITY_AGENT_DEFINITION_IDS | SPECIALIST_DEFINITION_IDS)
    )
    return {
        "m1": False,
        "orchestration_mode": "capability_supervisor",
        "allowed_delegate_agents": agents,
        "required_execution_class": "passive_first",
        "enforce_revocation_gate": True,
    }


def create_goal_campaign(
    db: Session,
    *,
    project_id: str,
    actor_id: str,
    objective: str,
    success_criteria: list[str] | None = None,
    constraints: dict[str, Any] | None = None,
    budget_limits: AgentBudgetLimits | None = None,
    no_progress_threshold: int = 2,
    no_progress_action: str = "terminate",
    allowed_agents: list[str] | None = None,
) -> tuple[AgentCampaign, AgentSession]:
    merged_constraints = capability_supervisor_constraints(allowed_agents)
    if constraints:
        merged_constraints.update(constraints)
    merged_constraints.setdefault("enforce_revocation_gate", True)
    limits = budget_limits or CAPABILITY_SUPERVISOR_DEFAULT_LIMITS
    campaign = campaign_service.create_campaign(
        db,
        project_id=project_id,
        actor_id=actor_id,
        objective=objective,
        success_criteria=success_criteria,
        constraints=merged_constraints,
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
    return campaign, supervisor


def drive_capability_supervisor_session(
    db: Session,
    *,
    settings: Settings,
    campaign: AgentCampaign,
    agent_session: AgentSession,
    actor_id: str,
    provider: LLMProvider | None,
    child_provider: LLMProvider | None = None,
    max_loop_steps: int = 24,
    resume_suspended: bool = False,
) -> AgentSession:
    if agent_session.status == "created":
        agent_session = run_agent_session(
            db,
            settings=settings,
            session_id=agent_session.id,
            actor_id=actor_id,
            provider=provider,
            worker_id="capability-supervisor",
        )
    elif (
        resume_suspended
        and agent_session.status in campaign_service.SUSPENDED_STATUSES
    ):
        agent_session = resume_agent_session(
            db,
            settings=settings,
            session_id=agent_session.id,
            actor_id=actor_id,
            provider=provider,
            worker_id="capability-supervisor",
        )
    steps = 0
    while steps < max_loop_steps:
        steps += 1
        if agent_session.status in ("waiting_child", "waiting_message"):
            children = [
                child
                for child in campaign_service.list_sessions(
                    db, campaign_id=campaign.id
                )
                if child.parent_session_id == agent_session.id
                and child.status == "created"
            ]
            runnable = [
                child
                for child in children
                if child.agent_definition_id in CAPABILITY_AGENT_DEFINITION_IDS
                or child.agent_definition_id in SPECIALIST_DEFINITION_IDS
            ]
            if not runnable:
                break
            for child in runnable:
                if child.agent_definition_id in CAPABILITY_AGENT_DEFINITION_IDS:
                    run_capability_agent_session(
                        db,
                        settings=settings,
                        session_id=child.id,
                        actor_id=actor_id,
                        provider=child_provider,
                    )
                else:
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
        if agent_session.status == "created":
            try:
                agent_session = resume_agent_session(
                    db,
                    settings=settings,
                    session_id=agent_session.id,
                    actor_id=actor_id,
                    provider=provider,
                    worker_id="capability-supervisor",
                )
            except BroskiError:
                agent_session = campaign_service.get_session(db, agent_session.id)
                break
        else:
            break
    return agent_session


def run_capability_supervisor(
    db: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    objective: str,
    provider: LLMProvider,
    child_provider: LLMProvider | None = None,
    budget_limits: AgentBudgetLimits | None = None,
    allowed_agents: list[str] | None = None,
    success_criteria: list[str] | None = None,
    constraints: dict[str, Any] | None = None,
    no_progress_threshold: int = 2,
    no_progress_action: str = "terminate",
    max_loop_steps: int = 24,
) -> AgentSession:
    campaign, supervisor = create_goal_campaign(
        db,
        project_id=project_id,
        actor_id=actor_id,
        objective=objective,
        success_criteria=success_criteria,
        constraints=constraints,
        budget_limits=budget_limits,
        no_progress_threshold=no_progress_threshold,
        no_progress_action=no_progress_action,
        allowed_agents=allowed_agents,
    )
    return drive_capability_supervisor_session(
        db,
        settings=settings,
        campaign=campaign,
        agent_session=supervisor,
        actor_id=actor_id,
        provider=provider,
        child_provider=child_provider,
        max_loop_steps=max_loop_steps,
    )


def resume_goal_campaign(
    db: Session,
    *,
    settings: Settings,
    campaign_id: str,
    actor_id: str,
    provider: LLMProvider | None,
    child_provider: LLMProvider | None = None,
    max_loop_steps: int = 24,
) -> AgentSession:
    campaign = campaign_service.get_campaign(db, campaign_id)
    if campaign.status in campaign_service.TERMINAL_OUTCOMES:
        raise BroskiError(
            f"Agent campaign is already terminal (status: {campaign.status})",
            code="agent_campaign_not_resumable",
            status_code=409,
        )
    sessions = campaign_service.list_sessions(db, campaign_id=campaign.id)
    supervisor = next(
        (item for item in sessions if item.parent_session_id is None), None
    )
    if supervisor is None:
        raise NotFoundError(
            f"No supervisor session found for campaign '{campaign_id}'",
            code="agent_session_not_found",
        )
    try:
        return drive_capability_supervisor_session(
            db,
            settings=settings,
            campaign=campaign,
            agent_session=supervisor,
            actor_id=actor_id,
            provider=provider,
            child_provider=child_provider,
            max_loop_steps=max_loop_steps,
            resume_suspended=True,
        )
    except BroskiError as exc:
        if exc.code in (
            "agent_session_not_resumable",
            "approval_pending",
            "await_pending",
            "review_acknowledgement_required",
            "agent_session_not_claimable",
        ):
            raise
        raise
