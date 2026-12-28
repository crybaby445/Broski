"""Generic CLI bridge provider for Codex/OpenCode-style command-line tools."""

from __future__ import annotations

import subprocess

from broski.agents.providers.base import (
    LLMConfigurationError,
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)


class CLIBridgeProvider(LLMProvider):
    def __init__(
        self,
        *,
        name: str,
        model: str,
        command: list[str],
        timeout_seconds: float = 60.0,
    ) -> None:
        self.name = name
        self.model = model
        self.command = command
        self.timeout_seconds = timeout_seconds

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        if not self.command:
            raise LLMConfigurationError(f"No command configured for provider '{self.name}'")
        parts: list[str] = []
        if system:
            parts.append(system)
        parts.extend(message.content for message in messages)
        prompt = "\n\n".join(parts)
        try:
            completed = subprocess.run(
                list(self.command),
                input=prompt,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise LLMConfigurationError(
                f"CLI provider executable not found: {self.command[0]}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise LLMProviderError(
                f"CLI provider '{self.name}' timed out after {self.timeout_seconds}s"
            ) from exc
        if completed.returncode != 0:
            raise LLMProviderError(
                f"CLI provider '{self.name}' exited with {completed.returncode}: "
                f"{completed.stderr[:300]}"
            )
        text = completed.stdout.strip()
        if not text:
            raise LLMProviderError(f"CLI provider '{self.name}' returned empty output")
        return LLMResponse(text=text, provider=self.name, model=self.model, usage={})
