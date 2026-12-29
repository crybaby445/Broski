"""Structured schema for task results returned by plan task execution."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class TaskResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: Literal[
        "completed",
        "failed",
        "blocked",
        "awaiting_approval",
        "cancelled",
    ]
    output_summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    loop_run_id: str | None = None
    report_id: str | None = None
    agent_session_id: str | None = None
    retryable: bool = True
