from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from broski.agents.providers import (
    AnthropicProvider,
    BedrockProvider,
    CLIBridgeProvider,
    LLMConfigurationError,
    LLMMessage,
    OpenAICompatibleProvider,
    build_provider,
)
from broski.core.config import LLMSettings, Settings


def test_provider_factory_defaults_and_aliases() -> None:
    default_provider = build_provider(Settings())
    assert isinstance(default_provider, OpenAICompatibleProvider)
    assert default_provider.name == "deepseek"
    assert default_provider.model == "deepseek-chat"
    assert default_provider.require_api_key is True

    litellm = build_provider(Settings(llm=LLMSettings(provider="litellm", model="m")))
    assert isinstance(litellm, OpenAICompatibleProvider)
    assert litellm.name == "litellm"
    assert litellm.require_api_key is False

    openai = build_provider(
        Settings(llm=LLMSettings(provider="openai", model="gpt-4o-mini"))
    )
    assert isinstance(openai, OpenAICompatibleProvider)
    assert openai.name == "openai"
    assert openai.base_url == "https://api.openai.com/v1"
    assert openai.api_key_env == "OPENAI_API_KEY"
    assert openai.require_api_key is True

    openrouter = build_provider(
        Settings(llm=LLMSettings(provider="openrouter", model="openai/gpt-4o-mini"))
    )
    assert isinstance(openrouter, OpenAICompatibleProvider)
    assert openrouter.name == "openrouter"
    assert openrouter.base_url == "https://openrouter.ai/api/v1"
    assert openrouter.api_key_env == "OPENROUTER_API_KEY"

    claude = build_provider(Settings(llm=LLMSettings(provider="claude", model="c")))
    assert isinstance(claude, AnthropicProvider)
    assert claude.api_key_env == "ANTHROPIC_API_KEY"

    anthropic_alias = build_provider(
        Settings(llm=LLMSettings(provider="anthropic", model="c"))
    )
    assert isinstance(anthropic_alias, AnthropicProvider)

    bedrock = build_provider(
        Settings(
            llm=LLMSettings(
                provider="bedrock",
                model="anthropic.claude-3-5-sonnet-20241022-v2:0",
                region="us-east-1",
            )
        )
    )
    assert isinstance(bedrock, BedrockProvider)
    assert bedrock.region == "us-east-1"

    custom_openai = build_provider(
        Settings(
            llm=LLMSettings(
                provider="openai",
                model="my-model",
                base_url="https://proxy.example/v1",
                api_key_env="MY_KEY",
            )
        )
    )
    assert custom_openai.base_url == "https://proxy.example/v1"
    assert custom_openai.api_key_env == "MY_KEY"

    codex = build_provider(Settings(llm=LLMSettings(provider="codex", model="x")))
    assert isinstance(codex, CLIBridgeProvider)
    assert codex.command == ["codex", "exec"]

    opencode = build_provider(Settings(llm=LLMSettings(provider="opencode", model="o")))
    assert isinstance(opencode, CLIBridgeProvider)
    assert opencode.command == ["opencode", "run"]

    opencode_http = build_provider(
        Settings(
            llm=LLMSettings(
                provider="OpenCode",
                model="deepseek-v4.1-flash",
                base_url="https://opencode.ai/inference/openai/v1",
                api_key_env="DEEPSEEK_API_KEY",
            )
        )
    )
    assert isinstance(opencode_http, OpenAICompatibleProvider)
    assert opencode_http.name == "opencode"
    assert opencode_http.base_url == "https://opencode.ai/inference/openai/v1"
    assert opencode_http.api_key_env == "DEEPSEEK_API_KEY"
    assert opencode_http.extra_headers["User-Agent"] == "broski-ai/0.1.0"
    assert opencode_http.extra_headers["x-opencode-session"].startswith("broski-")

    with pytest.raises(LLMConfigurationError):
        build_provider(Settings(llm=LLMSettings(provider="unsupported", model="x")))


def test_openai_compatible_provider_request_and_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_PROVIDER_KEY", "secret-key")
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["authorization"] = request.headers.get("authorization")
        captured["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "model": "deepseek-chat",
                "choices": [{"message": {"content": "hello back"}}],
                "usage": {
                    "prompt_tokens": 3,
                    "completion_tokens": 2,
                    "total_tokens": 5,
                },
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        name="deepseek",
        model="deepseek-chat",
        base_url="https://api.deepseek.com/v1",
        api_key_env="TEST_PROVIDER_KEY",
        require_api_key=True,
        max_tokens=512,
        http_client=http_client,
    )
    response = provider.chat(
        [LLMMessage(role="user", content="ping")], system="system prompt", max_tokens=123
    )
    assert response.text == "hello back"
    assert response.provider == "deepseek"
    assert response.model == "deepseek-chat"
    assert response.usage == {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
    assert captured["url"] == "https://api.deepseek.com/v1/chat/completions"
    assert captured["authorization"] == "Bearer secret-key"
    payload = captured["payload"]
    assert payload["model"] == "deepseek-chat"
    assert payload["max_tokens"] == 123
    assert payload["messages"] == [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "ping"},
    ]


def test_openai_compatible_provider_missing_key_fails_fast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MISSING_PROVIDER_KEY", raising=False)
    provider = OpenAICompatibleProvider(
        name="deepseek",
        model="deepseek-chat",
        base_url="https://api.deepseek.com/v1",
        api_key_env="MISSING_PROVIDER_KEY",
        require_api_key=True,
    )
    with pytest.raises(LLMConfigurationError):
        provider.chat([LLMMessage(role="user", content="ping")])


def test_bedrock_provider_handles_missing_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib

    provider = BedrockProvider(model="test-model")
    original_import = importlib.import_module

    def fake_import(name: str, package: str | None = None) -> Any:
        if name in ("boto3", "botocore.config"):
            raise ImportError(name)
        return original_import(name, package)

    monkeypatch.setattr("broski.agents.providers.bedrock.importlib.import_module", fake_import)
    with pytest.raises(LLMConfigurationError):
        provider.chat([LLMMessage(role="user", content="ping")])


def test_openai_compatible_provider_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="server error")

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        name="litellm",
        model="m",
        base_url="http://localhost:4000/v1",
        api_key_env=None,
        require_api_key=False,
        http_client=http_client,
    )
    from broski.agents.providers import LLMProviderError

    with pytest.raises(LLMProviderError):
        provider.chat([LLMMessage(role="user", content="ping")])


def test_cli_bridge_provider_reads_prompt_and_returns_stdout(tmp_path: Path) -> None:
    script = tmp_path / "fake_cli"
    script.write_text("#!/bin/sh\ncat\n", encoding="utf-8")
    script.chmod(0o755)
    provider = CLIBridgeProvider(
        name="codex", model="codex-model", command=[str(script)], timeout_seconds=5
    )
    response = provider.chat([LLMMessage(role="user", content="hello cli")], system="sys")
    assert "sys" in response.text
    assert "hello cli" in response.text
    assert response.provider == "codex"
    assert response.usage == {}
