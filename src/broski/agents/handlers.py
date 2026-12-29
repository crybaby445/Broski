"""Shared types for runtime action handlers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from broski.agents.contracts import AgentAction
from broski.core.config import Settings
from broski.db.models import AgentCampaign, AgentSession

HANDLER_STATUSES: frozenset[str] = frozenset(
    {"succeeded", "failed", "denied", "unavailable", "awaiting_approval"}
)


@dataclass
class ActionHandlerContext:
    db: Session
    settings: Settings
    campaign: AgentCampaign
    agent_session: AgentSession
    action: AgentAction
    actor_id: str = "agent-runtime"


@dataclass
class ActionHandlerResult:
    status: str = "succeeded"
    result: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    tool_job_id: str | None = None
    approval_request_id: str | None = None


ActionHandler = Callable[[ActionHandlerContext], ActionHandlerResult]
