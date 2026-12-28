"""AWS Bedrock provider using the optional boto3 SDK (Converse API)."""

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


class BedrockProvider(LLMProvider):
    def __init__(
        self,
        *,
        name: str = "bedrock",
        model: str,
        region: str | None = None,
        max_tokens: int = 4096,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.name = name
        self.model = model
        self.region = region
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        try:
            boto3: Any = importlib.import_module("boto3")
            botocore_config: Any = importlib.import_module("botocore.config")
        except ImportError as exc:
            raise LLMConfigurationError(
                "The boto3 package is not installed; run `uv sync --extra bedrock`"
            ) from exc
        region = (
            self.region
            or os.environ.get("AWS_REGION")
            or os.environ.get("AWS_DEFAULT_REGION")
        )
        client_kwargs: dict[str, Any] = {
            "config": botocore_config.Config(
                read_timeout=self.timeout_seconds,
                connect_timeout=self.timeout_seconds,
            )
        }
        if region:
            client_kwargs["region_name"] = region
        try:
            client = boto3.client("bedrock-runtime", **client_kwargs)
        except Exception as exc:
            raise LLMProviderError(
                f"{self.name} client configuration failed: {exc}"
            ) from exc

        sdk_messages = [
            {
                "role": message.role if message.role in ("user", "assistant") else "user",
                "content": [{"text": message.content}],
            }
            for message in messages
        ]
        request: dict[str, Any] = {
            "modelId": self.model,
            "messages": sdk_messages,
            "inferenceConfig": {"maxTokens": max_tokens or self.max_tokens},
        }
        if system:
            request["system"] = [{"text": system}]
        try:
            response = client.converse(**request)
        except Exception as exc:
            raise LLMProviderError(f"{self.name} request failed: {exc}") from exc
        if not isinstance(response, dict):
            raise LLMProviderError(f"{self.name} response must be a mapping")

        output = response.get("output")
        message = output.get("message") if isinstance(output, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        text_parts: list[str] = []
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    text_parts.append(block["text"])
        usage: dict[str, Any] = {}
        raw_usage = response.get("usage")
        if isinstance(raw_usage, dict):
            input_tokens = raw_usage.get("inputTokens")
            output_tokens = raw_usage.get("outputTokens")
            total_tokens = raw_usage.get("totalTokens")
            if isinstance(input_tokens, int):
                usage["prompt_tokens"] = input_tokens
            if isinstance(output_tokens, int):
                usage["completion_tokens"] = output_tokens
            if isinstance(total_tokens, int):
                usage["total_tokens"] = total_tokens
        response_model = response.get("modelId")
        return LLMResponse(
            text="\n".join(text_parts),
            provider=self.name,
            model=response_model if isinstance(response_model, str) else self.model,
            usage=usage,
        )
