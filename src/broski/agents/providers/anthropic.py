"""Anthropic (Claude) provider using the optional anthropic SDK."""

from __future__ import annotations

import importlib
import os
from typing import Any

from broski.agents.providers.base import (
    LLMConfigurationError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)


class AnthropicProvider(LLMProvider):
    def __init__(
        self,
        *,
        name: str = "claude",
        model: str,
        api_key_env: str = "ANTHROPIC_API_KEY",
        max_tokens: int = 4096,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.name = name
        self.model = model
        self.api_key_env = api_key_env
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        api_key = os.environ.get(self.api_key_env)
        if not api_key:
            raise LLMConfigurationError(
                f"API key environment variable '{self.api_key_env}' is not set "
                f"for provider '{self.name}'"
            )
        try:
            anthropic_module: Any = importlib.import_module("anthropic")
        except ImportError as exc:
            raise LLMConfigurationError(
                "The anthropic package is not installed; run `uv sync --extra anthropic`"
            ) from exc
        client = anthropic_module.Anthropic(api_key=api_key, timeout=self.timeout_seconds)
        sdk_messages = [
            {
                "role": message.role if message.role in ("user", "assistant") else "user",
                "content": message.content,
            }
            for message in messages
        ]
        try:
            response = client.messages.create(
                model=self.model,
                max_tokens=max_tokens or self.max_tokens,
                system=system or "",
                messages=sdk_messages,
            )
        except Exception as exc:
            raise LLMProviderError(f"{self.name} request failed: {exc}") from exc

        text_parts: list[str] = []
        content = getattr(response, "content", [])
        if isinstance(content, list):
            for block in content:
                text = getattr(block, "text", None)
                if isinstance(text, str):
                    text_parts.append(text)
        usage: dict[str, Any] = {}
        raw_usage = getattr(response, "usage", None)
        if raw_usage is not None:
            input_tokens = getattr(raw_usage, "input_tokens", None)
            output_tokens = getattr(raw_usage, "output_tokens", None)
            if isinstance(input_tokens, int):
                usage["prompt_tokens"] = input_tokens
            if isinstance(output_tokens, int):
                usage["completion_tokens"] = output_tokens
            if "prompt_tokens" in usage and "completion_tokens" in usage:
                usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
        response_model = getattr(response, "model", None)
        return LLMResponse(
            text="\n".join(part for part in text_parts if part),
            provider=self.name,
            model=response_model if isinstance(response_model, str) else self.model,
            usage=usage,
        )
