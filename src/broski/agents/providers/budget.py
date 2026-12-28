"""Per-analysis LLM call and token budget wrapper."""

from __future__ import annotations

import threading

from broski.agents.providers.base import (
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)


class LLMBudgetExceededError(LLMProviderError):
    """Raised when a configured per-analysis LLM budget is exhausted."""


class BudgetedProvider(LLMProvider):
    def __init__(
        self,
        inner: LLMProvider,
        *,
        max_calls: int | None = None,
        max_total_tokens: int | None = None,
    ) -> None:
        self.inner = inner
        self.name = inner.name
        self.model = inner.model
        self.max_calls = max_calls
        self.max_total_tokens = max_total_tokens
        self.calls = 0
        self.total_tokens = 0
        self._lock = threading.Lock()

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        with self._lock:
            if self.max_calls is not None and self.calls >= self.max_calls:
                raise LLMBudgetExceededError(
                    f"LLM call budget exceeded ({self.max_calls} calls per analysis)"
                )
            if (
                self.max_total_tokens is not None
                and self.total_tokens >= self.max_total_tokens
            ):
                raise LLMBudgetExceededError(
                    f"LLM token budget exceeded ({self.max_total_tokens} tokens per analysis)"
                )
            response = self.inner.chat(messages, system=system, max_tokens=max_tokens)
            self.calls += 1
            total_tokens = response.usage.get("total_tokens")
            if isinstance(total_tokens, int) and not isinstance(total_tokens, bool):
                self.total_tokens += total_tokens
            return response
