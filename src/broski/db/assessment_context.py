"""Per-request/per-worker assessment runtime context."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AssessmentContext:
    assessment_id: str
    project_id: str
    authorization: dict[str, Any] | None = None
    scope_rules: tuple[dict[str, Any], ...] = ()
    restrictions: dict[str, Any] = field(default_factory=dict)
    exploitation_mode: str = "copilot"
    recon_approval_policy: str = "auto"
    exploitation_requires_validation: bool = True
    lab_allow_llm_poc: bool = False
    objective: str | None = None
    goals: tuple[str, ...] = ()


_CURRENT_ASSESSMENT: ContextVar[AssessmentContext | None] = ContextVar(
    "broski_current_assessment", default=None
)


def current_assessment_context() -> AssessmentContext | None:
    return _CURRENT_ASSESSMENT.get()


def current_assessment_id() -> str | None:
    context = _CURRENT_ASSESSMENT.get()
    return context.assessment_id if context is not None else None


@contextmanager
def use_assessment_context(context: AssessmentContext | None) -> Iterator[None]:
    token = _CURRENT_ASSESSMENT.set(context)
    try:
        yield
    finally:
        _CURRENT_ASSESSMENT.reset(token)


def set_assessment_context(context: AssessmentContext | None) -> Any:
    return _CURRENT_ASSESSMENT.set(context)


def reset_assessment_context(token: Any) -> None:
    _CURRENT_ASSESSMENT.reset(token)
