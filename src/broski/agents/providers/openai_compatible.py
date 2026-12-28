"""OpenAI-compatible chat-completions provider (DeepSeek, LiteLLM, etc.)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from broski.agents.providers.base import (
    LLMConfigurationError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)


class OpenAICompatibleProvider(LLMProvider):
    def __init__(
        self,
        *,
        name: str,
        model: str,
        base_url: str | None,
        api_key_env: str | None,
        max_tokens: int = 4096,
        timeout_seconds: float = 30.0,
        require_api_key: bool = False,
        http_client: httpx.Client | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.model = model
        self.base_url = (base_url or "").rstrip("/")
        self.api_key_env = api_key_env
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds
        self.require_api_key = require_api_key
        self._http_client = http_client
        self.extra_headers = dict(extra_headers or {})

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        if not self.base_url:
            raise LLMConfigurationError(
                f"base_url is required for provider '{self.name}'"
            )
        api_key = os.environ.get(self.api_key_env) if self.api_key_env else None
        if self.require_api_key and not api_key:
            raise LLMConfigurationError(
                f"API key environment variable '{self.api_key_env}' is not set "
                f"for provider '{self.name}'"
            )
        payload_messages: list[dict[str, str]] = []
        if system:
            payload_messages.append({"role": "system", "content": system})
        payload_messages.extend(
            {"role": message.role, "content": message.content} for message in messages
        )
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": payload_messages,
            "max_tokens": max_tokens or self.max_tokens,
        }
        headers = {"Content-Type": "application/json", **self.extra_headers}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        url = f"{self.base_url}/chat/completions"
        try:
            if self._http_client is not None:
                response = self._http_client.post(
                    url, json=payload, headers=headers, timeout=self.timeout_seconds
                )
            else:
                response = httpx.post(
                    url, json=payload, headers=headers, timeout=self.timeout_seconds
                )
        except httpx.HTTPError as exc:
            raise LLMProviderError(f"{self.name} request failed: {exc}") from exc

        if response.status_code >= 400:
            raise LLMProviderError(
                f"{self.name} returned HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise LLMProviderError(f"{self.name} returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise LLMProviderError(f"{self.name} response must be a JSON object")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMProviderError(f"{self.name} response contained no choices")
        first_choice = choices[0]
        message = first_choice.get("message") if isinstance(first_choice, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise LLMProviderError(f"{self.name} response contained no text content")

        usage: dict[str, Any] = {}
        raw_usage = data.get("usage")
        if isinstance(raw_usage, dict):
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = raw_usage.get(key)
                if isinstance(value, int):
                    usage[key] = value
        response_model = data.get("model")
        return LLMResponse(
            text=content,
            provider=self.name,
            model=response_model if isinstance(response_model, str) else self.model,
            usage=usage,
        )
