"""Provider factory configured from application settings."""

from __future__ import annotations

from broski.agents.providers.anthropic import AnthropicProvider
from broski.agents.providers.base import (
    LLMConfigurationError,
    LLMError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)
from broski.agents.providers.budget import BudgetedProvider, LLMBudgetExceededError
from broski.agents.providers.cli_bridge import CLIBridgeProvider
from broski.agents.providers.openai_compatible import OpenAICompatibleProvider
from broski.core.config import Settings

__all__ = [
    "AnthropicProvider",
    "BudgetedProvider",
    "CLIBridgeProvider",
    "LLMBudgetExceededError",
    "LLMConfigurationError",
    "LLMError",
    "LLMMessage",
    "LLMProvider",
    "LLMProviderError",
    "LLMResponse",
    "OpenAICompatibleProvider",
    "build_provider",
]


def build_provider(settings: Settings) -> LLMProvider:
    cfg = settings.llm
    provider = cfg.provider.strip().lower()
    if provider == "anthropic":
        provider = "claude"

    if provider == "deepseek":
        return OpenAICompatibleProvider(
            name="deepseek",
            model=cfg.model,
            base_url=cfg.base_url or "https://api.deepseek.com/v1",
            api_key_env=cfg.api_key_env or "DEEPSEEK_API_KEY",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=True,
        )
    if provider == "litellm":
        return OpenAICompatibleProvider(
            name="litellm",
            model=cfg.model,
            base_url=cfg.base_url or "http://localhost:4000/v1",
            api_key_env=cfg.api_key_env or "LITELLM_API_KEY",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=False,
        )
    if provider == "claude":
        return AnthropicProvider(
            name="claude",
            model=cfg.model,
            api_key_env=cfg.api_key_env or "ANTHROPIC_API_KEY",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    if provider == "codex":
        return CLIBridgeProvider(
            name="codex",
            model=cfg.model,
            command=cfg.command or ["codex", "exec"],
            timeout_seconds=cfg.timeout_seconds,
        )
    if provider == "opencode":
        return CLIBridgeProvider(
            name="opencode",
            model=cfg.model,
            command=cfg.command or ["opencode", "run"],
            timeout_seconds=cfg.timeout_seconds,
        )
    raise LLMConfigurationError(
        f"Unsupported LLM provider '{cfg.provider}'; configure one of: "
        "deepseek, litellm, claude, codex, opencode"
    )
