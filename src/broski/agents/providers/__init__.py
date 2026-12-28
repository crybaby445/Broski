"""Provider factory configured from application settings."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from broski.agents.providers.anthropic import AnthropicProvider
from broski.agents.providers.base import (
    LLMConfigurationError,
    LLMError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)
from broski.agents.providers.bedrock import BedrockProvider
from broski.agents.providers.budget import BudgetedProvider, LLMBudgetExceededError
from broski.agents.providers.cli_bridge import CLIBridgeProvider
from broski.agents.providers.openai_compatible import OpenAICompatibleProvider
from broski.core.config import Settings

__all__ = [
    "AnthropicProvider",
    "BedrockProvider",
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


DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com/v1"


def _provider_base_url(cfg: Any, provider: str, default: str) -> str:
    base_url = cfg.base_url
    if base_url and not (
        provider != "deepseek" and base_url.rstrip("/") == DEFAULT_DEEPSEEK_BASE_URL
    ):
        return str(base_url)
    return default


def _provider_api_key_env(cfg: Any, provider: str, default: str) -> str:
    api_key_env = cfg.api_key_env
    if api_key_env and not (
        provider != "deepseek" and api_key_env == "DEEPSEEK_API_KEY"
    ):
        return str(api_key_env)
    return default


def build_provider(settings: Settings) -> LLMProvider:
    cfg = settings.llm
    provider = cfg.provider.strip().lower()
    if provider == "anthropic":
        provider = "claude"

    if provider == "deepseek":
        return OpenAICompatibleProvider(
            name="deepseek",
            model=cfg.model,
            base_url=_provider_base_url(
                cfg, "deepseek", DEFAULT_DEEPSEEK_BASE_URL
            ),
            api_key_env=_provider_api_key_env(
                cfg, "deepseek", "DEEPSEEK_API_KEY"
            ),
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=True,
        )
    if provider == "openai":
        return OpenAICompatibleProvider(
            name="openai",
            model=cfg.model,
            base_url=_provider_base_url(
                cfg, "openai", "https://api.openai.com/v1"
            ),
            api_key_env=_provider_api_key_env(cfg, "openai", "OPENAI_API_KEY"),
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=True,
        )
    if provider == "openrouter":
        return OpenAICompatibleProvider(
            name="openrouter",
            model=cfg.model,
            base_url=_provider_base_url(
                cfg, "openrouter", "https://openrouter.ai/api/v1"
            ),
            api_key_env=_provider_api_key_env(
                cfg, "openrouter", "OPENROUTER_API_KEY"
            ),
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=True,
        )
    if provider == "litellm":
        return OpenAICompatibleProvider(
            name="litellm",
            model=cfg.model,
            base_url=_provider_base_url(
                cfg, "litellm", "http://localhost:4000/v1"
            ),
            api_key_env=_provider_api_key_env(
                cfg, "litellm", "LITELLM_API_KEY"
            ),
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            require_api_key=False,
        )
    if provider == "claude":
        return AnthropicProvider(
            name="claude",
            model=cfg.model,
            api_key_env=_provider_api_key_env(
                cfg, "claude", "ANTHROPIC_API_KEY"
            ),
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    if provider == "bedrock":
        return BedrockProvider(
            name="bedrock",
            model=cfg.model,
            region=cfg.region,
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
        custom_base_url = (
            cfg.base_url
            and cfg.base_url.rstrip("/") != DEFAULT_DEEPSEEK_BASE_URL
        )
        if custom_base_url:
            return OpenAICompatibleProvider(
                name="opencode",
                model=cfg.model,
                base_url=str(cfg.base_url),
                api_key_env=cfg.api_key_env or "OPENCODE_API_KEY",
                max_tokens=cfg.max_tokens,
                timeout_seconds=cfg.timeout_seconds,
                require_api_key=True,
                extra_headers={
                    "User-Agent": "broski-ai/0.1.0",
                    "x-opencode-session": f"broski-{uuid4().hex}",
                },
            )
        return CLIBridgeProvider(
            name="opencode",
            model=cfg.model,
            command=cfg.command or ["opencode", "run"],
            timeout_seconds=cfg.timeout_seconds,
        )
    raise LLMConfigurationError(
        f"Unsupported LLM provider '{cfg.provider}'; configure one of: "
        "deepseek, openai, openrouter, litellm, claude, bedrock, codex, opencode"
    )
