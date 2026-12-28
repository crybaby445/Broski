from __future__ import annotations

from pathlib import Path

import pytest

from broski.core.config import AppSettings, load_settings


def test_default_bind_is_loopback() -> None:
    assert AppSettings().host == "127.0.0.1"


def test_default_provider_is_deepseek(tmp_path: Path) -> None:
    settings = load_settings(tmp_path)
    assert settings.llm.provider == "deepseek"
    assert settings.llm.model == "deepseek-chat"


def test_repo_config_defaults() -> None:
    settings = load_settings(Path(__file__).resolve().parents[1] / "config")
    assert settings.app.host == "127.0.0.1"
    assert settings.llm.provider == "deepseek"
    assert settings.scope.require_structured_authorization is True


def test_yaml_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "default.yaml").write_text("app:\n  port: 9000\nllm:\n  provider: claude\n")
    monkeypatch.setenv("BROSKI_LLM__MODEL", "claude-sonnet-4-20250514")
    monkeypatch.setenv("BROSKI_SCOPE__ALLOW_AUTHORIZATION_DOCUMENT_UPLOAD", "false")

    settings = load_settings(tmp_path)

    assert settings.app.port == 9000
    assert settings.llm.provider == "claude"
    assert settings.llm.model == "claude-sonnet-4-20250514"
    assert settings.scope.allow_authorization_document_upload is False
