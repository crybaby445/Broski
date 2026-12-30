"""Agent base classes, context, and run recording."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.skills import Skill, get_skill
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import AgentRun, AssessmentProject, utcnow
from broski.domain.audit import record_audit_event

logger = logging.getLogger("broski.agents")


@dataclass
class AgentContext:
    session: Session
    settings: Settings
    project: AssessmentProject
    actor_id: str
    provider: LLMProvider | None
    skill: Skill | None = None
    intel_provider: Any = None
    intel_result: Any = None


@dataclass
class AgentExecution:
    output_summary: dict[str, Any]
    status: str = "succeeded"
    provider: str | None = None
    model: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class AgentOutcome:
    agent_name: str
    run_id: str
    status: str
    output_summary: dict[str, Any]
    provider: str | None = None
    model: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class BaseAgent(ABC):
    agent_name: str = "base"
    default_skill_id: str | None = None

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        return {}

    @abstractmethod
    def execute(self, context: AgentContext) -> AgentExecution:
        raise NotImplementedError

    def run(self, context: AgentContext) -> AgentOutcome:
        started_at = utcnow()
        input_summary = self.input_summary(context)
        context.skill = None
        skill: Skill | None = None
        skill_id = self.default_skill_id
        skill_version: str | None = None
        skill_error: str | None = None
        if skill_id is not None:
            try:
                skill = get_skill(context.settings, skill_id)
                skill_version = skill.manifest.version
            except BroskiError as exc:
                skill_error = exc.message
        if skill_error is not None:
            execution = AgentExecution(
                output_summary={},
                status="failed",
                error=f"Skill error: {skill_error}",
            )
        else:
            context.skill = skill
            try:
                execution = self.execute(context)
            except Exception as exc:
                logger.exception("Agent %s failed", self.agent_name)
                execution = AgentExecution(
                    output_summary={},
                    status="failed",
                    error=f"{type(exc).__name__}: {exc}",
                )
        finished_at = utcnow()
        run_row = AgentRun(
            project_id=context.project.id,
            agent_name=self.agent_name,
            status=execution.status,
            input_summary=input_summary,
            output_summary=execution.output_summary,
            provider=execution.provider,
            model=execution.model,
            skill_id=skill_id,
            skill_version=skill_version,
            usage=execution.usage,
            error=execution.error,
            started_at=started_at,
            finished_at=finished_at,
        )
        context.session.add(run_row)
        context.session.flush()
        record_audit_event(
            context.session,
            actor_id=context.actor_id,
            action="agent.run",
            entity_type="agent_run",
            entity_id=run_row.id,
            project_id=context.project.id,
            details={
                "agent_name": self.agent_name,
                "status": execution.status,
                "skill_id": skill_id,
                "skill_version": skill_version,
                "provider": execution.provider,
                "model": execution.model,
                "usage": execution.usage,
                "error": execution.error,
            },
        )
        context.session.commit()
        return AgentOutcome(
            agent_name=self.agent_name,
            run_id=run_row.id,
            status=execution.status,
            output_summary=execution.output_summary,
            provider=execution.provider,
            model=execution.model,
            usage=execution.usage,
            error=execution.error,
        )


def llm_failure_code(error: str | None) -> str:
    if not error:
        return "llm_unavailable"
    lowered = error.lower()
    if "budget exceeded" in lowered:
        return "llm_budget_exhausted"
    if (
        "no llm provider" in lowered
        or "llmconfigurationerror" in lowered
        or "api key environment variable" in lowered
    ):
        return "llm_unavailable"
    return "llm_call_failed"


def call_llm(
    context: AgentContext, *, system: str, user: str
) -> tuple[LLMResponse | None, str | None]:
    if context.provider is None:
        return None, "No LLM provider configured"
    try:
        response = context.provider.chat(
            [LLMMessage(role="user", content=user)],
            system=system,
            max_tokens=context.settings.llm.max_tokens,
        )
        return response, None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
