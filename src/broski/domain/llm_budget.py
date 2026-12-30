"""Per-assessment LLM budget configuration and shared budget ledger."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.providers.budget import LLMBudgetExceededError
from broski.core.config import Settings
from broski.core.errors import ValidationError

ALLOWED_PHASES = (
    "planning",
    "recon",
    "research",
    "validation",
    "analysis",
    "exploitation",
    "report",
    "other",
)
DEFAULT_MAX_CALLS = 40
DEFAULT_MAX_TOKENS = 200_000


def _optional_positive_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(
            f"{field_name} must be a positive integer or null",
            code="invalid_llm_budget",
        )
    return value


@dataclass(frozen=True)
class AssessmentLLMBudget:
    max_calls: int | None = DEFAULT_MAX_CALLS
    max_total_tokens: int | None = DEFAULT_MAX_TOKENS
    phase_max_calls: dict[str, int] = field(default_factory=dict)
    unlimited_confirmed: bool = False

    @property
    def has_unlimited_dimension(self) -> bool:
        return self.max_calls is None or self.max_total_tokens is None

    def snapshot(self) -> dict[str, Any]:
        return {
            "max_calls": self.max_calls,
            "max_total_tokens": self.max_total_tokens,
            "phase_max_calls": dict(self.phase_max_calls),
            "unlimited_confirmed": self.unlimited_confirmed,
        }

    @classmethod
    def from_payload(
        cls,
        raw: Any,
        *,
        settings: Settings | None = None,
        default_max_calls: int | None = None,
        default_max_tokens: int | None = None,
    ) -> AssessmentLLMBudget:
        if raw is None:
            calls = (
                default_max_calls
                if default_max_calls is not None
                else (
                    settings.llm.max_calls_per_analysis
                    if settings is not None
                    else DEFAULT_MAX_CALLS
                )
            )
            tokens = (
                default_max_tokens
                if default_max_tokens is not None
                else (
                    settings.llm.max_total_tokens_per_analysis
                    if settings is not None
                    else DEFAULT_MAX_TOKENS
                )
            )
            return cls(max_calls=calls, max_total_tokens=tokens)
        if isinstance(raw, AssessmentLLMBudget):
            return raw
        if not isinstance(raw, dict):
            raise ValidationError(
                "llm_budget must be an object", code="invalid_llm_budget"
            )
        allowed = {
            "max_calls",
            "max_total_tokens",
            "phase_max_calls",
            "unlimited_confirmed",
        }
        unknown = set(raw) - allowed
        if unknown:
            raise ValidationError(
                f"Unknown llm_budget field(s): {sorted(unknown)}",
                code="invalid_llm_budget",
            )
        default_calls = (
            default_max_calls
            if default_max_calls is not None
            else (
                settings.llm.max_calls_per_analysis
                if settings is not None
                else DEFAULT_MAX_CALLS
            )
        )
        default_tokens = (
            default_max_tokens
            if default_max_tokens is not None
            else (
                settings.llm.max_total_tokens_per_analysis
                if settings is not None
                else DEFAULT_MAX_TOKENS
            )
        )
        max_calls = _optional_positive_int(
            raw.get("max_calls", default_calls),
            "max_calls",
        )
        max_total_tokens = _optional_positive_int(
            raw.get("max_total_tokens", default_tokens),
            "max_total_tokens",
        )
        raw_phase = raw.get("phase_max_calls")
        phase_max_calls: dict[str, int] = {}
        if raw_phase is not None:
            if not isinstance(raw_phase, dict):
                raise ValidationError(
                    "phase_max_calls must be an object", code="invalid_llm_budget"
                )
            for phase, value in raw_phase.items():
                if not isinstance(phase, str) or phase not in ALLOWED_PHASES:
                    raise ValidationError(
                        f"Unknown LLM budget phase '{phase}'; allowed: "
                        f"{', '.join(ALLOWED_PHASES)}",
                        code="invalid_llm_budget",
                    )
                parsed = _optional_positive_int(
                    value, f"phase_max_calls.{phase}"
                )
                if parsed is not None:
                    phase_max_calls[phase] = parsed
        unlimited_confirmed = bool(raw.get("unlimited_confirmed", False))
        budget = cls(
            max_calls=max_calls,
            max_total_tokens=max_total_tokens,
            phase_max_calls=phase_max_calls,
            unlimited_confirmed=unlimited_confirmed,
        )
        if budget.has_unlimited_dimension and not unlimited_confirmed:
            raise ValidationError(
                "Unlimited LLM budget requires explicit confirmation.",
                code="budget_unlimited_confirmation_required",
            )
        return budget


def normalize_assessment_llm_budget(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    budget = AssessmentLLMBudget.from_payload(raw)
    return budget.snapshot()


def resolve_assessment_llm_budget(
    assessment: Any, settings: Settings
) -> AssessmentLLMBudget:
    snapshot = assessment.config_snapshot or {}
    raw = snapshot.get("llm_budget")
    if raw is None:
        return AssessmentLLMBudget.from_payload(None, settings=settings)
    return AssessmentLLMBudget.from_payload(raw)


class LLMBudgetLedger:
    """Thread-safe shared call/token ledger for one assessment budget."""

    def __init__(
        self,
        budget: AssessmentLLMBudget,
        *,
        initial_calls: int = 0,
        initial_tokens: int = 0,
        initial_phase_calls: dict[str, int] | None = None,
    ) -> None:
        self.budget = budget
        self.max_calls = budget.max_calls
        self.max_total_tokens = budget.max_total_tokens
        self.phase_max_calls = dict(budget.phase_max_calls)
        self.calls = max(0, int(initial_calls))
        self.total_tokens = max(0, int(initial_tokens))
        self.phase_calls: dict[str, int] = {
            str(key): max(0, int(value))
            for key, value in (initial_phase_calls or {}).items()
            if isinstance(key, str)
            and isinstance(value, int)
            and not isinstance(value, bool)
        }
        self._lock = threading.Lock()

    def _check_capacity_locked(self, phase: str) -> None:
        if self.max_calls is not None and self.calls >= self.max_calls:
            raise LLMBudgetExceededError(
                f"LLM call budget exceeded (assessment limit {self.max_calls})"
            )
        if (
            self.max_total_tokens is not None
            and self.total_tokens >= self.max_total_tokens
        ):
            raise LLMBudgetExceededError(
                f"LLM token budget exceeded (assessment limit "
                f"{self.max_total_tokens})"
            )
        phase_limit = self.phase_max_calls.get(phase)
        if (
            phase_limit is not None
            and self.phase_calls.get(phase, 0) >= phase_limit
        ):
            raise LLMBudgetExceededError(
                f"LLM call budget exceeded for phase '{phase}' "
                f"({phase_limit} calls)"
            )

    def has_capacity(self, phase: str = "other") -> bool:
        with self._lock:
            try:
                self._check_capacity_locked(phase)
            except LLMBudgetExceededError:
                return False
            return True

    def chat(
        self,
        phase: str,
        call: Callable[[], LLMResponse],
    ) -> LLMResponse:
        with self._lock:
            self._check_capacity_locked(phase)
            response = call()
            self.calls += 1
            self.phase_calls[phase] = self.phase_calls.get(phase, 0) + 1
            total_tokens = response.usage.get("total_tokens")
            if isinstance(total_tokens, int) and not isinstance(total_tokens, bool):
                self.total_tokens += total_tokens
            return response


class AssessmentBudgetProvider(LLMProvider):
    """Provider wrapper that draws calls from a shared assessment ledger."""

    budget_managed = True

    def __init__(
        self,
        inner: LLMProvider,
        ledger: LLMBudgetLedger,
        *,
        phase: str = "other",
    ) -> None:
        self.inner = inner
        self.ledger = ledger
        self.phase = phase
        self.name = inner.name
        self.model = inner.model

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        return self.ledger.chat(
            self.phase,
            lambda: self.inner.chat(
                messages, system=system, max_tokens=max_tokens
            ),
        )


def ledger_for_assessment(assessment: Any, settings: Settings) -> LLMBudgetLedger:
    budget = resolve_assessment_llm_budget(assessment, settings)
    return LLMBudgetLedger(
        budget,
        initial_calls=int(getattr(assessment, "llm_calls", 0) or 0),
        initial_tokens=int(getattr(assessment, "llm_total_tokens", 0) or 0),
        initial_phase_calls=dict(getattr(assessment, "llm_phase_calls", {}) or {}),
    )


def save_assessment_budget_usage(
    assessment: Any, ledger: LLMBudgetLedger
) -> None:
    assessment.llm_calls = ledger.calls
    assessment.llm_total_tokens = ledger.total_tokens
    assessment.llm_phase_calls = dict(ledger.phase_calls)
