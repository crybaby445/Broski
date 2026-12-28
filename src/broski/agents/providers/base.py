"""LLM provider contract and common response/error types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class LLMMessage:
    role: str
    content: str


@dataclass(frozen=True)
class LLMResponse:
    text: str
    provider: str
    model: str
    usage: dict[str, Any] = field(default_factory=dict)


class LLMError(RuntimeError):
    """Base class for provider errors."""


class LLMConfigurationError(LLMError):
    """Raised when a provider is misconfigured or missing credentials."""


class LLMProviderError(LLMError):
    """Raised when a provider request fails."""


class LLMProvider(ABC):
    name: str
    model: str

    @abstractmethod
    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        raise NotImplementedError
